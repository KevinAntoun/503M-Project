"""Classic web vulnerabilities: CSRF, rate limiting, injection, XSS,
open redirect, user enumeration, security headers, logging."""
import json
import os
import re

import pytest

from conftest import (PASSWORDS, REQ_SECRET, RESP_SECRET, checkout, gateway_transport_factory, order_id_from, product_id,
                      web_login)

from app import create_app
from app.extensions import db, limiter


@pytest.fixture
def strict_app(tmp_path):
    """App with CSRF and rate limiting switched ON (like production)."""
    a = create_app({
        "TESTING": True, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 's.db'}", "LOG_DIR": str(tmp_path),
        "WTF_CSRF_ENABLED": True, "RATELIMIT_ENABLED": True,
        "GATEWAY_REQUEST_SECRET": REQ_SECRET, "GATEWAY_RESPONSE_SECRET": RESP_SECRET,
        "GATEWAY_TRANSPORT": gateway_transport_factory(tmp_path),
    })
    limiter.enabled = True
    with a.app_context():
        limiter.reset()
        from seed import seed
        seed(PASSWORDS)
    yield a
    with a.app_context():
        limiter.reset()
        db.session.remove()
        db.engine.dispose()
    if handler := a.extensions.get("audit_file"):
        handler.close()


def test_csrf_token_required_on_web_forms(strict_app):
    c = strict_app.test_client()
    r = c.post("/login", data={"email": "buyer@marketplace.lb", "password": "Buyer1-Pass-2026"})
    assert r.status_code == 400  # no CSRF token -> rejected


def test_https_form_login_and_secure_cookie(strict_app):
    strict_app.config.update(SESSION_COOKIE_SECURE=True, HSTS_MAX_AGE=31536000)
    client = strict_app.test_client()
    origin = "https://localhost:5000"
    form = client.get("/login", base_url=origin)
    assert form.headers["Referrer-Policy"] == "same-origin"
    assert form.headers["Strict-Transport-Security"] == "max-age=31536000"
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', form.text).group(1)
    login = client.post("/login", base_url=origin, headers={"Referer": origin + "/login"},
                        data={"email": "buyer@marketplace.lb", "password": PASSWORDS["buyer@marketplace.lb"],
                              "csrf_token": csrf})
    assert login.status_code == 302
    assert any("Secure" in cookie and "HttpOnly" in cookie for cookie in login.headers.getlist("Set-Cookie"))
    assert client.get("/orders", base_url=origin).status_code == 200


def test_login_is_rate_limited(strict_app):
    c = strict_app.test_client()
    codes = [c.post("/api/auth/login", json={"email": "buyer@marketplace.lb", "password": f"wrong-{i}"}).status_code
             for i in range(7)]
    assert 429 in codes


def test_login_limits_share_a_budget(strict_app):
    strict_app.config["WTF_CSRF_ENABLED"] = False
    client = strict_app.test_client()
    credentials = {"email": "unregistered@marketplace.lb", "password": "wrong-password"}
    for i in range(5):
        result = (client.post("/login", data=credentials) if i % 2
                  else client.post("/api/auth/login", json=credentials))
        assert result.status_code == 401
    assert client.post("/login", data=credentials).status_code == 429
    assert client.post("/api/auth/login", json=credentials).status_code == 429


def test_coupon_check_is_rate_limited(strict_app):
    # Log in through the API-free path: disable CSRF only for this client by using the session directly.
    strict_app.config["WTF_CSRF_ENABLED"] = False
    c = strict_app.test_client()
    c.post("/login", data={"email": "buyer@marketplace.lb", "password": "Buyer1-Pass-2026"})
    pid = product_id(strict_app, "Olive Oil 1L")
    codes = [c.post("/checkout/quote", data={"product_id": [pid], "quantity": ["1"],
                                             "coupon_code": f"GUESS{i:03d}"}).status_code for i in range(12)]
    assert codes[-1] == 429


def test_sql_injection_in_search_is_harmless(app, client):
    r = client.get("/?q=' OR 1=1 --")
    assert r.status_code == 200
    assert "Secret Draft Item" not in r.get_data(as_text=True)
    r = client.get("/api/products?q=%25")  # LIKE wildcard is escaped
    assert r.status_code == 200 and r.json == []


def test_stored_xss_is_escaped(app):
    seller = web_login(app, "seller.verified@marketplace.lb")
    seller.post("/seller/products/new", data={"name": "<script>alert(1)</script>", "description": "<img src=x onerror=alert(1)>",
                                              "price": "1.00", "stock": "1", "status": "Published"})
    html = app.test_client().get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_no_open_redirect_after_login(app):
    c = app.test_client()
    r = c.post("/login?next=//evil.example/steal", data={"email": "buyer@marketplace.lb", "password": "Buyer1-Pass-2026"})
    assert r.headers["Location"] == "/"


def test_login_errors_do_not_reveal_accounts(app):
    c = app.test_client()
    a = c.post("/api/auth/login", json={"email": "nobody@marketplace.lb", "password": "x" * 12})
    b = c.post("/api/auth/login", json={"email": "buyer@marketplace.lb", "password": "x" * 12})
    assert a.status_code == b.status_code == 401 and a.json == b.json


def test_account_lockout_after_repeated_failures(app):
    c = app.test_client()
    for _ in range(5):
        c.post("/api/auth/login", json={"email": "buyer2@marketplace.lb", "password": "wrong-password-1"})
    r = c.post("/api/auth/login", json={"email": "buyer2@marketplace.lb", "password": "Buyer2-Pass-2026"})
    unknown = c.post("/api/auth/login", json={"email": "nobody@marketplace.lb", "password": "wrong-password"})
    assert r.status_code == unknown.status_code == 401 and r.json == unknown.json


def test_logout_revokes_only_current_web_session(app):
    from app.models import WebSession

    browser = web_login(app, "buyer@marketplace.lb")
    other = web_login(app, "buyer@marketplace.lb")
    with app.app_context():
        assert WebSession.query.count() == 2
    assert browser.post("/logout").status_code == 302
    with app.app_context():
        assert WebSession.query.count() == 1
    assert browser.get("/orders").status_code == 302
    assert other.get("/orders").status_code == 200


def test_security_headers(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    r = client.post("/login", data={"email": "buyer@marketplace.lb", "password": "Buyer1-Pass-2026"})
    session_cookie = [c for c in r.headers.getlist("Set-Cookie") if c.startswith("session=")][0]
    assert "HttpOnly" in session_cookie and "SameSite=Lax" in session_cookie


def test_api_ignores_session_cookie(app):
    c = web_login(app, "buyer@marketplace.lb")  # has a session cookie
    assert c.get("/api/me").status_code == 401  # API wants a Bearer token -> no CSRF possible


def test_passwords_are_hashed_with_argon2(app):
    from app.models import User
    with app.app_context():
        h = User.query.filter_by(email="buyer@marketplace.lb").one().password_hash
    assert h.startswith("$argon2id$")


def test_required_events_are_logged(app):
    c = web_login(app, "buyer@marketplace.lb")
    app.test_client().post("/login", data={"email": "buyer@marketplace.lb", "password": "bad-password-123"})
    oid = order_id_from(checkout(c, [(product_id(app, "Olive Oil 1L"), 1)]))
    c.get(f"/orders/{oid}")
    web_login(app, "buyer2@marketplace.lb").get(f"/orders/{oid}")  # denied
    log_path = os.path.join(app.config["LOG_DIR"], "audit.log")
    import logging
    for h in logging.getLogger("marketplace.audit").handlers:
        h.flush()
        if hasattr(h, "baseFilename"):
            log_path = h.baseFilename
    events = [json.loads(line) for line in open(log_path, encoding="utf-8")]
    kinds = {e["event"] for e in events}
    assert {"auth.login.success", "auth.login.failure", "authz.decision", "payment.charge",
            "order.state_change"} <= kinds
    denied = [e for e in events if e["event"] == "authz.decision" and e["action"] == "order.view" and not e["allowed"]]
    assert denied and denied[-1]["policy"] == "P1"
    assert not any("Buyer1-Pass-2026" in line for line in open(log_path, encoding="utf-8"))
