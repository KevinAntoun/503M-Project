"""Business-logic attacks from the project brief, run against the real app."""
import re
import threading
import uuid

from conftest import api_token, bearer, checkout, order_id_from, product_id, web_login

from app.extensions import db
from app.models import Coupon, CouponRedemption, Order, Payment, Product


def _stock(app, name):
    with app.app_context():
        return Product.query.filter_by(name=name).one().stock


def _order(app, public_id):
    with app.app_context():
        o = Order.query.filter_by(public_id=public_id).one()
        db.session.expunge(o)
        return o


def _coupon_used(app, code):
    with app.app_context():
        return Coupon.query.filter_by(code=code).one().used_count


# --- Server-side calculation ---------------------------------------------------------

def test_client_price_and_total_fields_are_ignored(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    r = checkout(c, [(oil, 2)], extra={"price": "0.01", "total": "0.01", "discount": "999", "status": "Paid"})
    o = _order(app, order_id_from(r))
    assert o.status == "Paid"
    assert o.total_cents == 2 * 1250  # from the DB, not from the request


def test_quote_shows_server_total(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    r = c.post("/checkout/quote", data={"product_id": [oil], "quantity": ["2"], "coupon_code": "WELCOME10",
                                        "price": "0.01"})
    assert r.status_code == 200
    assert r.json["subtotal"] == "25.00" and r.json["discount"] == "2.50" and r.json["total"] == "22.50"


def test_checkout_rechecks_displayed_quote(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    pid = product_id(app, "Olive Oil 1L")
    key = str(uuid.uuid4())
    quote = buyer.post("/checkout/quote", data={"product_id": pid, "quantity": "1", "idempotency_key": key})
    assert quote.json["total"] == "12.50"
    with app.app_context():
        db.session.get(Product, pid).price_cents = 1300
        db.session.commit()

    result = checkout(buyer, [(pid, 1)], key=key)
    assert result.location == "/checkout"
    assert "Check the updated total before paying" in buyer.get(result.location).text
    with app.app_context():
        assert Order.query.count() == Payment.query.count() == 0


def test_checkout_enforces_gateway_ceiling(app):
    from gateway_app import MAX_AMOUNT_CENTS
    from app.gateway_client import MAX_CHARGE_CENTS

    assert MAX_CHARGE_CENTS == MAX_AMOUNT_CENTS
    buyer = web_login(app, "buyer@marketplace.lb")
    pid = product_id(app, "Olive Oil 1L")
    with app.app_context():
        db.session.get(Product, pid).price_cents = MAX_CHARGE_CENTS // 2
        db.session.commit()

    assert buyer.post("/checkout/quote", data={"product_id": pid, "quantity": 2}).status_code == 200
    assert buyer.post("/checkout/quote", data={"product_id": pid, "quantity": 3}).status_code == 400
    assert checkout(buyer, [(pid, 3)]).location == "/checkout"
    with app.app_context():
        assert Order.query.count() == Payment.query.count() == 0


def test_stale_product_edit_preserves_stock(app):
    pid = product_id(app, "Last Copy Book")
    seller = web_login(app, "seller.verified@marketplace.lb")
    buyer = web_login(app, "buyer@marketplace.lb")
    path = f"/seller/products/{pid}/edit"
    revision = re.search(r'name="revision" value="([^"]+)"', seller.get(path).text)[1]
    assert order_id_from(checkout(buyer, [(pid, 1)]))

    fields = {"name": "Last Copy Book", "description": "Revised description",
              "price": "20.00", "stock": "1", "revision": revision}
    assert seller.post(path, data=fields).status_code == 409
    assert _stock(app, "Last Copy Book") == 0

    fields["revision"] = re.search(r'name="revision" value="([^"]+)"', seller.get(path).text)[1]
    fields["stock"] = "0"
    assert seller.post(path, data=fields).status_code == 302
    assert _stock(app, "Last Copy Book") == 0


# --- Valid inputs -------------------------------------------------------------------------

def test_invalid_quantities_rejected(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    for bad in ["-1", "0", "1.5", "1e2", "abc", "", "51"]:  # 51 > stock 50
        before = _stock(app, "Olive Oil 1L")
        r = checkout(c, [(oil, bad)])
        assert order_id_from(r) is None, bad
        assert _stock(app, "Olive Oil 1L") == before
    with app.app_context():
        assert Order.query.count() == 0


def test_duplicate_lines_and_multi_seller_rejected(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil, mug = product_id(app, "Olive Oil 1L"), product_id(app, "Hybrid Mug")
    assert order_id_from(checkout(c, [(oil, 1), (oil, 1)])) is None
    assert order_id_from(checkout(c, [(oil, 1), (mug, 1)])) is None  # two sellers


def test_draft_product_not_visible_or_buyable(app, client):
    draft = product_id(app, "Secret Draft Item")
    assert client.get(f"/products/{draft}").status_code == 404
    assert client.get(f"/api/products/{draft}").status_code == 404
    assert "Secret Draft Item" not in client.get("/?q=Secret").get_data(as_text=True)
    c = web_login(app, "buyer@marketplace.lb")
    assert order_id_from(checkout(c, [(draft, 1)])) is None


def test_negative_price_rejected_for_products(app):
    c = web_login(app, "seller.verified@marketplace.lb")
    for bad in ["-5", "0", "1e3", "12.345", "NaN"]:
        r = c.post("/seller/products/new", data={"name": "Bad", "description": "", "price": bad, "stock": "1",
                                                 "status": "Draft"})
        assert r.status_code == 400, bad


# --- Money handling -----------------------------------------------------------------------

def test_percentage_rounds_half_up(app):
    # 3 x 3.33 = 9.99 ; 15% = 1.4985 -> 1.50 (half up) ; total 8.49
    c = web_login(app, "buyer@marketplace.lb")
    item = product_id(app, "Rounding Test Item")
    o = _order(app, order_id_from(checkout(c, [(item, 3)], coupon="SINGLEUSE")))
    assert (o.subtotal_cents, o.discount_cents, o.total_cents) == (999, 150, 849)


def test_discount_never_exceeds_total(app):
    c = web_login(app, "buyer@marketplace.lb")
    zaatar = product_id(app, "Zaatar Mix 250g")
    o = _order(app, order_id_from(checkout(c, [(zaatar, 1)], coupon="BIGFIXED")))  # $1000 off a $4.99 item
    assert o.discount_cents == 499 and o.total_cents == 0 and o.status == "Paid"


# --- Coupons ----------------------------------------------------------------------------------

def test_coupon_once_per_buyer(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    assert _order(app, order_id_from(checkout(c, [(oil, 1)], coupon="WELCOME10"))).discount_cents == 125
    assert order_id_from(checkout(c, [(oil, 1)], coupon="WELCOME10")) is None
    r = c.post("/checkout/quote", data={"product_id": [oil], "quantity": ["1"], "coupon_code": "WELCOME10"})
    assert r.status_code == 400


def test_coupon_max_uses_across_buyers(app):
    oil = product_id(app, "Olive Oil 1L")
    checkout(web_login(app, "buyer@marketplace.lb"), [(oil, 1)], coupon="SINGLEUSE")
    assert order_id_from(checkout(web_login(app, "buyer2@marketplace.lb"), [(oil, 1)], coupon="SINGLEUSE")) is None
    assert _coupon_used(app, "SINGLEUSE") == 1


def test_expired_and_future_coupons_rejected(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    for code in ("EXPIRED20", "FUTURE10", "NOSUCHCODE"):
        r = c.post("/checkout/quote", data={"product_id": [oil], "quantity": ["1"], "coupon_code": code})
        assert r.status_code == 400 and r.json["error"] == "This coupon cannot be applied."


# --- Atomic checkout -------------------------------------------------------------------------

def test_declined_payment_changes_nothing(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    declined = checkout(c, [(oil, 3)], coupon="SINGLEUSE", card="TEST-DECLINE")
    assert 'id="clear-cart"' not in c.get(declined.location).text
    o = _order(app, order_id_from(declined))
    assert o.status == "Failed"
    assert _stock(app, "Olive Oil 1L") == 50
    assert _coupon_used(app, "SINGLEUSE") == 0
    with app.app_context():
        assert CouponRedemption.query.count() == 0
    # The coupon is still usable afterwards
    paid = checkout(c, [(oil, 1)], coupon="SINGLEUSE")
    assert _order(app, order_id_from(paid)).status == "Paid"
    assert 'id="clear-cart"' in c.get(paid.location).text
    assert 'id="clear-cart"' not in c.get(paid.location).text


def _parallel(fns):
    results = [None] * len(fns)
    start = threading.Barrier(len(fns))

    def run(i, fn):
        start.wait()
        results[i] = fn()

    threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_two_buyers_race_for_the_last_item(app):
    book = product_id(app, "Last Copy Book")
    c1, c2 = web_login(app, "buyer@marketplace.lb"), web_login(app, "buyer2@marketplace.lb")
    results = _parallel([lambda: checkout(c1, [(book, 1)]), lambda: checkout(c2, [(book, 1)])])
    paid = [r for r in results if order_id_from(r) and _order(app, order_id_from(r)).status == "Paid"]
    assert len(paid) == 1
    assert _stock(app, "Last Copy Book") == 0


def test_two_buyers_race_for_last_coupon_use(app):
    oil = product_id(app, "Olive Oil 1L")
    c1, c2 = web_login(app, "buyer@marketplace.lb"), web_login(app, "buyer2@marketplace.lb")
    _parallel([lambda: checkout(c1, [(oil, 1)], coupon="SINGLEUSE"),
               lambda: checkout(c2, [(oil, 1)], coupon="SINGLEUSE")])
    assert _coupon_used(app, "SINGLEUSE") == 1
    with app.app_context():
        assert Order.query.filter(Order.coupon_id.isnot(None)).count() == 1


# --- No double charging -------------------------------------------------------------------------

def test_same_idempotency_key_charges_once(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    key = str(uuid.uuid4())
    first = order_id_from(checkout(c, [(oil, 1)], key=key))
    second = order_id_from(checkout(c, [(oil, 1)], key=key))
    assert first == second
    with app.app_context():
        assert Payment.query.count() == 1
    assert _stock(app, "Olive Oil 1L") == 49


def test_same_idempotency_key_parallel(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    key = str(uuid.uuid4())
    _parallel([lambda: checkout(c, [(oil, 1)], key=key) for _ in range(4)])
    with app.app_context():
        assert Payment.query.count() == 1 and Order.query.count() == 1


def test_idempotency_key_reuse_with_other_cart_rejected(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    key = str(uuid.uuid4())
    checkout(c, [(oil, 1)], key=key)
    r = checkout(c, [(oil, 5)], key=key)
    assert order_id_from(r) is None
    assert _stock(app, "Olive Oil 1L") == 49


def test_missing_idempotency_key_rejected(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    r = c.post("/checkout", data={"product_id": [oil], "quantity": ["1"], "shipping_address": "Beirut street 1",
                                  "card_label": "TEST-APPROVE"})
    assert order_id_from(r) is None


# --- Workflow / state machine --------------------------------------------------------------------

def test_order_workflow_cannot_skip_or_repeat(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    seller = web_login(app, "seller.verified@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    oid = order_id_from(checkout(buyer, [(oil, 1)]))

    assert buyer.post(f"/orders/{oid}/confirm-delivery").status_code == 403  # skip Shipped
    assert seller.post(f"/seller/orders/{oid}/ship", data={"tracking_number": "TRK-123456"}).status_code == 302
    assert _order(app, oid).status == "Shipped"
    assert seller.post(f"/seller/orders/{oid}/ship", data={"tracking_number": "TRK-999999"}).status_code == 403
    assert buyer.post(f"/orders/{oid}/confirm-delivery").status_code == 302
    assert _order(app, oid).status == "Delivered"
    assert buyer.post(f"/orders/{oid}/confirm-delivery").status_code == 403  # repeat


def test_failed_order_cannot_be_shipped(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    seller = web_login(app, "seller.verified@marketplace.lb")
    oid = order_id_from(checkout(buyer, [(product_id(app, "Olive Oil 1L"), 1)], card="TEST-DECLINE"))
    assert seller.post(f"/seller/orders/{oid}/ship", data={"tracking_number": "TRK-123456"}).status_code == 403


def test_finance_sees_payments_including_failed(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    checkout(buyer, [(oil, 1)])
    checkout(buyer, [(oil, 1)], card="TEST-DECLINE")
    token = api_token(app, "finance1@marketplace.lb")
    rows = app.test_client().get("/api/finance/payments", headers=bearer(token)).json
    assert sorted(r["status"] for r in rows) == ["Approved", "Declined"]


def test_finance_can_follow_links_to_older_payments(app, monkeypatch):
    from app.api import routes

    monkeypatch.setattr(routes, "PAYMENT_PAGE_SIZE", 2)
    buyer = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    for _ in range(3):
        checkout(buyer, [(oil, 1)])
    finance = app.test_client()
    headers = bearer(api_token(app, "finance1@marketplace.lb"))
    newest = finance.get("/api/finance/payments", headers=headers)
    next_page = newest.headers["Link"].split(">")[0][1:]
    older = finance.get(next_page, headers=headers)
    assert len(newest.json) == 2 and len(older.json) == 1
    assert newest.json[-1]["id"] > older.json[0]["id"]
    assert "Link" not in older.headers
