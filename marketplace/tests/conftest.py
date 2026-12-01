import os
import re
import sys
import uuid

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
GATEWAY_DIR = os.path.join(HERE, "..", "..", "gateway")
if os.path.isdir(GATEWAY_DIR):
    sys.path.insert(0, GATEWAY_DIR)

REQ_SECRET = b"q" * 48
RESP_SECRET = b"w" * 48

for name, value in {"MARKETPLACE_SECRET_KEY": "t" * 64, "GATEWAY_REQUEST_SECRET": REQ_SECRET.decode(),
                    "GATEWAY_RESPONSE_SECRET": RESP_SECRET.decode()}.items():
    os.environ.setdefault(name, value)

from app import create_app  # noqa: E402
from app.extensions import db, limiter  # noqa: E402


def gateway_transport_factory(tmp_path):
    """Runs the real gateway app in-process (no network needed in tests)."""
    from gateway_app import create_app as create_gateway

    gw = create_gateway({"DB_PATH": str(tmp_path / "gateway.db"), "REQUEST_SECRET": REQ_SECRET,
                         "RESPONSE_SECRET": RESP_SECRET, "MERCHANT_ID": "marketplace-001"})
    gw_client = gw.test_client()

    def transport(url, body, headers):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        r = gw_client.post(path, data=body, headers=headers)
        return r.status_code, r.data, dict(r.headers)

    return transport


@pytest.fixture
def app(tmp_path):
    test_app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
        "LOG_DIR": str(tmp_path / "logs"),
        "GATEWAY_REQUEST_SECRET": REQ_SECRET,
        "GATEWAY_RESPONSE_SECRET": RESP_SECRET,
        "GATEWAY_MERCHANT_ID": "marketplace-001",
        "GATEWAY_URL": "http://gateway:6000",
        "GATEWAY_TRANSPORT": gateway_transport_factory(tmp_path),
    })
    limiter.enabled = False
    with test_app.app_context():
        from seed import seed
        seed(PASSWORDS)
    yield test_app
    limiter.enabled = True
    with test_app.app_context():
        db.session.remove()
        db.engine.dispose()
    if handler := test_app.extensions.get("audit_file"):
        handler.close()


@pytest.fixture
def client(app):
    return app.test_client()


# --- helpers -------------------------------------------------------------------

PASSWORDS = {
    "admin@marketplace.lb": "Admin-Default-2026",
    "finance1@marketplace.lb": "Finance1-Pass-2026",
    "finance2@marketplace.lb": "Finance2-Pass-2026",
    "buyer@marketplace.lb": "Buyer1-Pass-2026",
    "buyer2@marketplace.lb": "Buyer2-Pass-2026",
    "seller.verified@marketplace.lb": "Seller1-Pass-2026",
    "seller.unverified@marketplace.lb": "Seller2-Pass-2026",
    "hybrid@marketplace.lb": "Hybrid1-Pass-2026",
}


def web_login(app, email):
    c = app.test_client()
    r = c.post("/login", data={"email": email, "password": PASSWORDS[email]})
    assert r.status_code == 302, r.data
    return c


def api_token(app, email, password=None):
    c = app.test_client()
    r = c.post("/api/auth/login", json={"email": email, "password": password or PASSWORDS[email]})
    assert r.status_code == 200, r.json
    return r.json["token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def product_id(app, name):
    from app.models import Product
    with app.app_context():
        return Product.query.filter_by(name=name).one().id


def checkout(c, items, coupon="", card="TEST-APPROVE", key=None, address="Hamra Street, Beirut", extra=None):
    data = {
        "product_id": [str(pid) for pid, _ in items],
        "quantity": [str(q) for _, q in items],
        "shipping_address": address,
        "coupon_code": coupon,
        "card_label": card,
        "idempotency_key": key or str(uuid.uuid4()),
    }
    if extra:
        data.update(extra)
    return c.post("/checkout", data=data)


def order_id_from(resp):
    m = re.search(r"/orders/([0-9a-f\-]{36})", resp.headers.get("Location", ""))
    return m.group(1) if m else None
