"""Live attack session against a RUNNING system (like the evaluation).

    pip install requests
    python scripts/attack_demo.py                       # http://localhost:5000
    python scripts/attack_demo.py --base http://10.0.0.5:5000

Every check prints PASS when the attack is blocked (or the rule holds).
It registers fresh buyers each run, so you can run it many times.
The default admin's credentials are changed on the first run to
--admin-email / --admin-password (defaults below); later runs log in with those.
"""
import argparse
import re
import sys
import threading
import uuid

import requests

PASS, FAIL = "\033[32mPASS\033[0m", "\033[31mFAIL\033[0m"
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{PASS if ok else FAIL}] {name}" + (f"  ({detail})" if detail else ""))


class Web:
    """A browser-like client that handles CSRF tokens."""

    def __init__(self, base):
        self.base = base
        self.s = requests.Session()

    def csrf(self, path="/login"):
        html = self.s.get(self.base + path).text
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return m.group(1) if m else ""

    def login(self, email, password):
        token = self.csrf("/login")
        return self.s.post(self.base + "/login", data={"csrf_token": token, "email": email, "password": password},
                           allow_redirects=False)

    def post(self, path, data=None, page="/checkout", with_csrf=True):
        data = dict(data or {})
        if with_csrf:
            data["csrf_token"] = self.csrf(page)
        return self.s.post(self.base + path, data=data, allow_redirects=False)

    def checkout_form(self):
        html = self.s.get(self.base + "/checkout").text
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
        key = re.search(r'name="idempotency_key" value="([^"]+)"', html).group(1)
        return csrf, key

    def checkout(self, items, coupon="", card="TEST-APPROVE", key=None, extra=None):
        csrf, page_key = self.checkout_form()
        data = {"csrf_token": csrf, "product_id": [str(p) for p, _ in items], "quantity": [str(q) for _, q in items],
                "shipping_address": "Bliss Street, Beirut", "coupon_code": coupon, "card_label": card,
                "idempotency_key": key or page_key}
        data.update(extra or {})
        return self.s.post(self.base + "/checkout", data=data, allow_redirects=False)

    def order_page(self, resp):
        m = re.search(r"/orders/([0-9a-f\-]{36})", resp.headers.get("Location", ""))
        if not m:
            return None, None
        html = self.s.get(self.base + f"/orders/{m.group(1)}").text
        status = re.search(r'class="badge [a-z]+">(\w+)<', html)
        total = re.search(r"Total: \$([\d,]+\.\d\d)", html)
        return m.group(1), (status.group(1) if status else None, total.group(1) if total else None)


def new_buyer(base):
    w = Web(base)
    email = f"attacker-{uuid.uuid4().hex[:8]}@marketplace.lb"
    token = w.csrf("/register")
    w.s.post(base + "/register", data={"csrf_token": token, "full_name": "Test Attacker", "email": email,
                                       "phone": "+961 70 555555", "password": "Attack-Pass-2026"})
    assert w.login(email, "Attack-Pass-2026").status_code == 302, "could not log in new buyer"
    return w


def products(base):
    return {p["name"]: p for p in requests.get(base + "/api/products").json()}


def api_login(base, email, password):
    r = requests.post(base + "/api/auth/login", json={"email": email, "password": password})
    return r.json().get("token") if r.ok else None, r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:5000")
    ap.add_argument("--admin-email", default="sara.admin@marketplace.lb")
    ap.add_argument("--admin-password", default="New-Admin-Pass-2026")
    args = ap.parse_args()
    base = args.base.rstrip("/")
    cat = products(base)
    oil, book, mug = cat["Olive Oil 1L"]["id"], cat.get("Last Copy Book", {}).get("id"), cat["Hybrid Mug"]["id"]

    print("\n== Server-side calculation & valid inputs ==")
    a = new_buyer(base)
    oid, (status, total) = a.order_page(a.checkout([(oil, 2)], extra={"price": "0.01", "total": "0.01",
                                                                       "discount": "24.99", "status": "Paid"}))
    check("Tampered price/total fields are ignored", total == "25.00", f"total charged = {total}")
    for bad in ["-1", "0", "1.5", "1e3", "999999"]:
        r = a.checkout([(oil, bad)])
        check(f"Quantity {bad!r} rejected", "/orders/" not in r.headers.get("Location", ""))
    draft_html = requests.get(base + "/?q=Secret").text
    check("Draft products are not listed", "Secret Draft Item" not in draft_html)

    print("\n== Idempotency / no double charging ==")
    csrf, key = a.checkout_form()
    r1 = a.checkout([(oil, 1)], key=key)
    r2 = a.checkout([(oil, 1)], key=key)
    check("Replay with the same idempotency key returns the same order",
          r1.headers.get("Location") == r2.headers.get("Location"))
    r3 = a.checkout([(oil, 7)], key=key)
    check("Same key with a different cart is rejected", "/orders/" not in r3.headers.get("Location", ""))

    print("\n== Coupons ==")
    b = new_buyer(base)
    _, (st, total) = b.order_page(b.checkout([(oil, 1)], coupon="WELCOME10"))
    check("WELCOME10 gives 10% (12.50 -> 11.25)", total == "11.25", f"total={total}")
    r = b.checkout([(oil, 1)], coupon="WELCOME10")
    check("Same buyer cannot reuse a coupon", "/orders/" not in r.headers.get("Location", ""))
    for code in ("EXPIRED20", "FUTURE10"):
        csrf, _ = b.checkout_form()
        q = b.s.post(base + "/checkout/quote", data={"csrf_token": csrf, "product_id": [oil], "quantity": ["1"],
                                                     "coupon_code": code}, headers={"X-CSRFToken": csrf})
        check(f"{code} rejected", q.status_code == 400)
    _, (st, total) = b.order_page(b.checkout([(cat["Zaatar Mix 250g"]["id"], 1)], coupon="BIGFIXED"))
    check("Discount never exceeds the total (BIGFIXED on $4.99)", total == "0.00", f"total={total}")

    print("\n== Declined payment leaves stock and coupon unchanged ==")
    c = new_buyer(base)
    before = products(base)["Olive Oil 1L"]["stock"]
    _, (st, _) = c.order_page(c.checkout([(oil, 3)], coupon="WELCOME10", card="TEST-DECLINE"))
    after = products(base)["Olive Oil 1L"]["stock"]
    check("TEST-DECLINE -> order Failed", st == "Failed", st)
    check("Stock unchanged after decline", before == after, f"{before} -> {after}")
    _, (st, total) = c.order_page(c.checkout([(oil, 1)], coupon="WELCOME10"))
    check("Coupon still usable after the declined attempt", total == "11.25", f"total={total}")

    print("\n== Race: two buyers, last item ==")
    seller = Web(base)
    seller.login("seller.verified@marketplace.lb", "Seller1-Pass-2026")
    html = seller.s.get(base + "/seller/products").text
    book_id = book or int(re.search(r'/seller/products/(\d+)/edit">Edit</a>\s*\n?\s*<form[^>]*>[^<]*'
                                    r'<input[^>]*><button type="submit">Unpublish', html).group(1))
    seller.post(f"/seller/products/{book_id}/edit", {"name": "Last Copy Book", "description": "race test",
                                                     "price": "20.00", "stock": "1"},
                page=f"/seller/products/{book_id}/edit")
    seller.post(f"/seller/products/{book_id}/publish", page="/seller/products")
    racers = [new_buyer(base) for _ in range(5)]
    forms = [r.checkout_form() for r in racers]
    out = []
    barrier = threading.Barrier(len(racers))

    def go(i):
        barrier.wait()
        csrf, key = forms[i]
        out.append(racers[i].s.post(base + "/checkout", allow_redirects=False, data={
            "csrf_token": csrf, "product_id": [book_id], "quantity": ["1"], "shipping_address": "Race street 1",
            "card_label": "TEST-APPROVE", "idempotency_key": key}))

    threads = [threading.Thread(target=go, args=(i,)) for i in range(len(racers))]
    [t.start() for t in threads]
    [t.join() for t in threads]
    paid = sum(1 for i, r in enumerate(out) if "/orders/" in r.headers.get("Location", ""))
    check("Only one of 5 simultaneous buyers gets the last item", paid == 1, f"{paid} orders created")

    print("\n== Access control (RBAC + ABAC) ==")
    d = new_buyer(base)
    r = d.s.get(base + f"/orders/{oid}", allow_redirects=False)
    check("P1: buyer cannot view another buyer's order (IDOR)", r.status_code == 403, r.status_code)
    r = a.post(f"/orders/{oid}/confirm-delivery", page=f"/orders/{oid}")
    check("P4: cannot confirm delivery of a Paid (not Shipped) order", r.status_code == 403, r.status_code)
    hybrid = Web(base)
    hybrid.login("hybrid@marketplace.lb", "Hybrid1-Pass-2026")
    r = hybrid.checkout([(mug, 1)])
    check("P3: user cannot buy their own product", r.status_code == 403, r.status_code)
    r = hybrid.post(f"/seller/orders/{oid}/ship", {"tracking_number": "TRK-000001"}, page="/seller/orders")
    check("P1: seller cannot ship another seller's order", r.status_code == 403, r.status_code)
    unv = Web(base)
    unv.login("seller.unverified@marketplace.lb", "Seller2-Pass-2026")
    r = unv.post("/seller/products/new", {"name": "Sneaky", "price": "1.00", "stock": "1", "status": "Published"},
                 page="/seller/products/new")
    check("P2: unverified seller cannot create a Published product", r.status_code == 403, r.status_code)
    r = d.s.get(base + "/seller/products", allow_redirects=False)
    check("RBAC: buyer cannot open seller pages", r.status_code == 403, r.status_code)
    r = seller.post(f"/seller/orders/{oid}/ship", {"tracking_number": "TRK-123456"}, page="/seller/orders")
    r2 = seller.post(f"/seller/orders/{oid}/ship", {"tracking_number": "TRK-654321"}, page="/seller/orders")
    check("P4: an order cannot be shipped twice", r.status_code == 302 and r2.status_code == 403,
          f"{r.status_code}, {r2.status_code}")
    r = a.post(f"/checkout", {"product_id": [oil], "quantity": ["1"]}, with_csrf=False)
    check("CSRF: form without token is rejected", r.status_code == 400, r.status_code)

    print("\n== Admin & Finance (API) ==")
    fin, _ = api_login(base, "finance1@marketplace.lb", "Finance1-Pass-2026")
    h = {"Authorization": f"Bearer {fin}"}
    r = requests.post(base + "/api/finance/coupons", headers=h, json={
        "code": f"DEMO{uuid.uuid4().hex[:6].upper()}", "type": "percentage", "value": "15",
        "valid_from": "2026-01-01T00:00:00", "valid_until": "2027-12-31T00:00:00", "max_uses": 5})
    check("Finance can create a coupon", r.status_code == 201, r.status_code)
    check("Finance cannot list users (admin only)",
          requests.get(base + "/api/admin/users", headers=h).status_code == 403)

    tok, resp = api_login(base, "admin@marketplace.lb", "Admin-Default-2026")
    if tok and resp.json().get("must_change_credentials"):
        r = requests.get(base + "/api/admin/users", headers={"Authorization": f"Bearer {tok}"})
        check("Default admin is blocked until credentials change", r.status_code == 403, r.status_code)
        r = requests.post(base + "/api/admin/credentials", headers={"Authorization": f"Bearer {tok}"},
                          json={"current_password": "Admin-Default-2026", "new_email": args.admin_email,
                                "new_password": args.admin_password})
        check("Admin changes default email + password", r.status_code == 200, r.status_code)
    admin, _ = api_login(base, args.admin_email, args.admin_password)
    ah = {"Authorization": f"Bearer {admin}"}
    check("Admin cannot create coupons",
          requests.post(base + "/api/finance/coupons", headers=ah, json={}).status_code == 403)
    check("Admin cannot view payments", requests.get(base + "/api/finance/payments", headers=ah).status_code == 403)
    users = requests.get(base + "/api/admin/users", headers=ah).json()
    me = requests.get(base + "/api/me", headers=ah).json()["id"]
    check("SOD: admin cannot suspend self",
          requests.post(base + f"/api/admin/users/{me}/suspend", headers=ah).status_code == 403)
    victim = [u for u in users if u["email"].startswith("attacker-")][-1]
    v = Web(base)
    v.login(victim["email"], "Attack-Pass-2026")
    requests.post(base + f"/api/admin/users/{victim['id']}/suspend", headers=ah)
    r = v.s.get(base + "/orders", allow_redirects=False)
    check("Suspended user's open session stops working immediately", r.status_code == 302, r.status_code)

    print("\n== Rate limiting ==")
    codes = [requests.post(base + "/api/auth/login", json={"email": "nobody@marketplace.lb",
                                                           "password": f"guess-{i}"}).status_code for i in range(8)]
    check("Password guessing gets HTTP 429", 429 in codes, str(codes))

    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
