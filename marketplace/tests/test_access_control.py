"""Access control through the real routes (RBAC + ABAC + admin rules)."""
import uuid

from conftest import api_token, bearer, checkout, order_id_from, product_id, web_login

from app.extensions import db
from app.models import ROLE_BUYER, ROLE_FINANCE, Order, Payment, Product, RoleConflictError, User
from app.security.authz import POLICY_ATTR


def test_every_route_goes_through_the_policy_module(app):
    engine = app.extensions["policy_engine"]
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        action = getattr(app.view_functions[rule.endpoint], POLICY_ATTR, None)
        assert action in engine.actions, f"{rule.rule} has no policy"


def test_anonymous_limited_to_browse_register_login(client):
    assert client.get("/").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.get("/login").status_code == 200
    for path in ("/orders", "/checkout", "/seller/products", "/account/password"):
        assert client.get(path).status_code == 302  # redirected to login (401)
    assert client.get("/api/finance/payments").status_code == 401
    assert client.get("/api/admin/users").status_code == 401
    assert client.get("/api/openapi.yaml").status_code == 401
    assert client.get("/api/docs").location == "/login?next=/api/docs"


def test_swagger_docs_require_a_staff_web_session(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    assert buyer.get("/api/docs").status_code == 403

    admin = web_login(app, "admin@marketplace.lb")
    for path in ("/api/docs", "/api/openapi.yaml", "/api/docs/init.js", "/api/docs/swagger-ui-bundle.js"):
        assert admin.get(path).status_code == 200, path
    assert admin.get("/api/admin/users").status_code == 401


def test_catalog_search_can_reach_later_pages(app, client):
    with app.app_context():
        seller = User.query.filter_by(email="seller.verified@marketplace.lb").one()
        db.session.add_all(Product(seller_id=seller.id, name=f"Pagination product {i:02}", price_cents=100,
                                   stock=1, status="Published") for i in range(1, 52))
        db.session.commit()

    first = client.get("/api/products", query_string={"q": "Pagination product"})
    assert len(first.json) == 50
    next_url = first.headers["Link"].split(">")[0][1:]
    assert client.get(next_url).json[0]["name"] == "Pagination product 51"
    first_html = client.get("/", query_string={"q": "Pagination product"})
    assert 'rel="next"' in first_html.text
    assert "Pagination product 51" in client.get("/", query_string={
        "q": "Pagination product", "after": first.json[-1]["id"]
    }).text


def test_finance_can_reach_oldest_payment(app, client):
    with app.app_context():
        buyer = User.query.filter_by(email="buyer@marketplace.lb").one()
        seller = User.query.filter_by(email="seller.verified@marketplace.lb").one()
        for _ in range(501):
            charge = "ch_" + uuid.uuid4().hex
            order = Order(buyer_id=buyer.id, seller_id=seller.id, status="Paid", subtotal_cents=100,
                          total_cents=100, shipping_address="Sample shipping address", charge_id=charge,
                          idempotency_key=str(uuid.uuid4()), request_fingerprint="a" * 64)
            db.session.add(Payment(order=order, charge_id=charge, status="Approved",
                                   amount_cents=100, currency="USD", signature_valid=True))
        db.session.commit()
        oldest = Payment.query.order_by(Payment.id).first().id

    auth = bearer(api_token(app, "finance1@marketplace.lb"))
    first = client.get("/api/finance/payments", headers=auth)
    assert len(first.json) == 500
    next_url = first.headers["Link"].split(">")[0][1:]
    second = client.get(next_url, headers=auth)
    assert [row["id"] for row in second.json] == [oldest]
    assert "Link" not in second.headers


def test_buyer_cannot_view_another_buyers_order(app):
    oid = order_id_from(checkout(web_login(app, "buyer@marketplace.lb"), [(product_id(app, "Olive Oil 1L"), 1)]))
    other = web_login(app, "buyer2@marketplace.lb")
    assert other.get(f"/orders/{oid}").status_code == 403
    assert other.post(f"/orders/{oid}/confirm-delivery").status_code == 403


def test_missing_order_gets_an_audited_policy_decision(app, monkeypatch):
    from app.security import authz

    events = []
    monkeypatch.setattr(authz, "audit", lambda event, **fields: events.append((event, fields)))
    buyer = web_login(app, "buyer@marketplace.lb")
    assert buyer.get(f"/orders/{uuid.uuid4()}").status_code == 403
    event, decision = events[-1]
    assert event == "authz.decision"
    assert decision["action"] == "order.view"
    assert decision["policy"] == "P1"
    assert not decision["allowed"]


def test_seller_cannot_ship_another_sellers_order(app):
    oid = order_id_from(checkout(web_login(app, "buyer@marketplace.lb"), [(product_id(app, "Olive Oil 1L"), 1)]))
    hybrid = web_login(app, "hybrid@marketplace.lb")  # verified seller, but not this order's seller
    assert hybrid.post(f"/seller/orders/{oid}/ship", data={"tracking_number": "TRK-123456"}).status_code == 403


def test_seller_cannot_edit_another_sellers_product(app):
    oil = product_id(app, "Olive Oil 1L")
    hybrid = web_login(app, "hybrid@marketplace.lb")
    r = hybrid.post(f"/seller/products/{oil}/edit", data={"name": "Hacked", "price": "0.01", "stock": "9"})
    assert r.status_code == 403
    assert hybrid.post(f"/seller/products/{oil}/unpublish").status_code == 403


def test_p3_user_cannot_buy_own_product(app):
    hybrid = web_login(app, "hybrid@marketplace.lb")
    r = checkout(hybrid, [(product_id(app, "Hybrid Mug"), 1)])
    assert r.status_code == 403
    # ...but can buy from another seller (Buyer + Seller roles)
    assert order_id_from(checkout(hybrid, [(product_id(app, "Olive Oil 1L"), 1)]))


def test_unverified_seller_drafts_only_until_verified(app):
    seller = web_login(app, "seller.unverified@marketplace.lb")
    draft = product_id(app, "Unverified Draft")
    assert seller.post(f"/seller/products/{draft}/publish").status_code == 403
    r = seller.post("/seller/products/new", data={"name": "X1", "price": "5.00", "stock": "3", "status": "Published"})
    assert r.status_code == 403
    r = seller.post("/seller/products/new", data={"name": "X2", "price": "5.00", "stock": "3", "status": "Draft"})
    assert r.status_code == 302

    admin_token = _admin_after_first_login(app)
    with app.app_context():
        uid = User.query.filter_by(email="seller.unverified@marketplace.lb").one().id
    r = app.test_client().post(f"/api/admin/sellers/{uid}/verify", headers=bearer(admin_token))
    assert r.status_code == 200 and r.json["seller"]["verification"] == "Verified"
    assert seller.post(f"/seller/products/{draft}/publish").status_code == 302
    with app.app_context():
        from app.extensions import db
        assert db.session.get(Product, draft).status == "Published"


def test_buyer_cannot_use_seller_pages(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    assert buyer.get("/seller/products").status_code == 403
    assert buyer.post("/seller/products/new", data={"name": "X", "price": "1", "stock": "1"}).status_code == 403


def test_finance_and_admin_rbac(app):
    fin = api_token(app, "finance1@marketplace.lb")
    c = app.test_client()
    body = {"code": "NEWCODE1", "type": "percentage", "value": "12.5", "valid_from": "2026-01-01T00:00:00",
            "valid_until": "2027-01-01T00:00:00", "max_uses": 10}
    assert c.post("/api/finance/coupons", json=body, headers=bearer(fin)).status_code == 201
    assert c.get("/api/admin/users", headers=bearer(fin)).status_code == 403

    admin = _admin_after_first_login(app)
    assert c.post("/api/finance/coupons", json={**body, "code": "ADMINCODE"}, headers=bearer(admin)).status_code == 403
    assert c.get("/api/finance/payments", headers=bearer(admin)).status_code == 403

    buyer = api_token(app, "buyer@marketplace.lb")
    assert c.get("/api/finance/payments", headers=bearer(buyer)).status_code == 403


def test_coupon_creation_validation(app):
    fin = api_token(app, "finance1@marketplace.lb")
    c = app.test_client()
    base = {"code": "OKCODE", "type": "fixed", "value": "5", "valid_from": "2026-01-01T00:00:00",
            "valid_until": "2027-01-01T00:00:00", "max_uses": 10}
    for bad in [{"value": "-5"}, {"value": "0"}, {"type": "percentage", "value": "150"}, {"max_uses": 0},
                {"max_uses": "10"}, {"valid_until": "2025-01-01T00:00:00"}, {"code": "bad code!"}]:
        assert c.post("/api/finance/coupons", json={**base, **bad}, headers=bearer(fin)).status_code == 400, bad


# --- Admin first login / suspension / separation of duties ------------------------------

def _admin_after_first_login(app):
    c = app.test_client()
    token = api_token(app, "admin@marketplace.lb")
    r = c.post("/api/admin/credentials", headers=bearer(token),
               json={"current_password": "Admin-Default-2026", "new_email": f"root-{uuid.uuid4().hex[:6]}@marketplace.lb",
                     "new_password": "Brand-New-Admin-Pass-1"})
    assert r.status_code == 200, r.json
    return r.json["token"]


def test_default_admin_blocked_until_credentials_changed(app):
    c = app.test_client()
    token = api_token(app, "admin@marketplace.lb")
    assert c.get("/api/me", headers=bearer(token)).status_code == 403
    r = c.get("/api/admin/users", headers=bearer(token))
    assert r.status_code == 403 and "must change" in r.json["error"]
    r = c.post("/api/admin/credentials", headers=bearer(token),
               json={"current_password": "Admin-Default-2026", "new_email": "admin@marketplace.lb",
                     "new_password": "Admin-Default-2026"})
    assert r.status_code == 400  # same email/password refused
    new = _admin_after_first_login(app)
    assert c.get("/api/admin/users", headers=bearer(new)).status_code == 200
    assert c.get("/api/admin/users", headers=bearer(token)).status_code == 401  # old token is dead


def test_suspension_kills_existing_sessions_immediately(app):
    buyer_web = web_login(app, "buyer@marketplace.lb")
    buyer_api = api_token(app, "buyer@marketplace.lb")
    assert buyer_web.get("/orders").status_code == 200
    admin = _admin_after_first_login(app)
    with app.app_context():
        uid = User.query.filter_by(email="buyer@marketplace.lb").one().id
    c = app.test_client()
    assert c.post(f"/api/admin/users/{uid}/suspend", headers=bearer(admin)).status_code == 200
    assert buyer_web.get("/orders").status_code == 302  # session no longer valid
    assert c.get("/api/me", headers=bearer(buyer_api)).status_code == 401
    r = app.test_client().post("/login", data={"email": "buyer@marketplace.lb", "password": "Buyer1-Pass-2026"})
    assert r.status_code == 403
    assert c.post(f"/api/admin/users/{uid}/reactivate", headers=bearer(admin)).status_code == 200
    web_login(app, "buyer@marketplace.lb")


def test_admin_cannot_suspend_self(app):
    admin = _admin_after_first_login(app)
    me = app.test_client().get("/api/me", headers=bearer(admin)).json["id"]
    assert app.test_client().post(f"/api/admin/users/{me}/suspend", headers=bearer(admin)).status_code == 403


def test_staff_roles_cannot_be_buyer_or_seller(app):
    with app.app_context():
        fin = User.query.filter_by(email="finance1@marketplace.lb").one()
        try:
            fin.add_role(ROLE_BUYER)
            raised = False
        except RoleConflictError:
            raised = True
        assert raised
        buyer = User.query.filter_by(email="buyer@marketplace.lb").one()
        try:
            buyer.add_role(ROLE_FINANCE)
            raised = False
        except RoleConflictError:
            raised = True
        assert raised
    fin_web = web_login(app, "finance1@marketplace.lb")
    assert fin_web.post("/account/become-seller", data={"store_name": "Finance Shop"}).status_code == 403


def test_registration_creates_buyer_only(app):
    c = app.test_client()
    r = c.post("/api/auth/register", json={"full_name": "New Person", "email": "new@marketplace.lb",
                                           "phone": "+961 71 111111", "password": "Good-Password-1",
                                           "roles": ["admin"]})  # extra field ignored
    assert r.status_code == 201 and r.json["roles"] == ["buyer"]


def test_upgrade_replaces_legacy_credentials_and_revokes_tokens(app, monkeypatch, tmp_path):
    import json
    import secrets

    from seed import USERS, seed

    email = "finance1@marketplace.lb"
    token = api_token(app, email)
    initial = {row[0]: secrets.token_hex(24) for row in USERS}
    provision = tmp_path / "bootstrap.json"
    provision.write_text(json.dumps(initial), encoding="utf-8")
    monkeypatch.setenv("BOOTSTRAP_CREDENTIALS_FILE", str(provision))
    with app.app_context():
        seed()

    client = app.test_client()
    assert client.get("/api/finance/payments", headers=bearer(token)).status_code == 401
    assert client.post("/api/auth/login", json={"email": email, "password": "Finance1-Pass-2026"}).status_code == 401
    assert client.get("/api/finance/payments", headers=bearer(api_token(app, email, initial[email]))).status_code == 200


def test_password_change_logs_out_other_sessions(app):
    other_device = web_login(app, "buyer2@marketplace.lb")
    this_device = web_login(app, "buyer2@marketplace.lb")
    r = this_device.post("/account/password", data={"current_password": "Buyer2-Pass-2026",
                                                    "new_password": "Another-Pass-2026"})
    assert r.status_code == 302
    assert this_device.get("/orders").status_code == 200
    assert other_device.get("/orders").status_code == 302


def test_openapi_documents_every_endpoint(app, tmp_path):
    import os
    import re

    import yaml
    from conftest import REQ_SECRET, RESP_SECRET
    from gateway_app import create_app as create_gateway

    spec = yaml.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "openapi.yaml"), encoding="utf-8"))
    gateway = create_gateway({"DB_PATH": str(tmp_path / "docs.db"), "REQUEST_SECRET": REQ_SECRET,
                              "RESPONSE_SECRET": RESP_SECRET})
    for service in (app, gateway):
        for rule in service.url_map.iter_rules():
            path = re.sub(r"<(?:[a-z]+:)?([a-z_]+)>", r"{\1}", rule.rule)
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                assert method.lower() in spec["paths"].get(path, {}), f"{method} {path} not in openapi.yaml"


def test_suspended_sellers_products_disappear(app):
    admin = _admin_after_first_login(app)
    with app.app_context():
        uid = User.query.filter_by(email="hybrid@marketplace.lb").one().id
    app.test_client().post(f"/api/admin/users/{uid}/suspend", headers=bearer(admin))
    c = app.test_client()
    assert "Hybrid Mug" not in c.get("/").get_data(as_text=True)
    assert c.get(f"/products/{product_id(app, 'Hybrid Mug')}").status_code == 404
    buyer = web_login(app, "buyer@marketplace.lb")
    assert order_id_from(checkout(buyer, [(product_id(app, "Hybrid Mug"), 1)])) is None
