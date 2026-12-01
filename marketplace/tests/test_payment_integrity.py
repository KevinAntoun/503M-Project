"""The marketplace must only mark an order Paid when the gateway's answer is
genuine (valid HMAC) and matches what the server asked for."""
import hashlib
import hmac
import json
import time
import uuid

from conftest import RESP_SECRET, checkout, order_id_from, product_id, web_login

from app.models import Order, Product


def signed(payload: dict, secret=RESP_SECRET, ts=None):
    body = json.dumps(payload).encode()
    ts = ts or str(int(time.time()))
    sig = hmac.new(secret, f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
    return 200, body, {"X-Gateway-Timestamp": ts, "X-Gateway-Signature": sig}


def fake_gateway(app, make_response):
    """Replace the gateway with an attacker-controlled one."""
    def transport(url, body, headers):
        sent = json.loads(body)
        return make_response(sent)
    app.config["GATEWAY_TRANSPORT"] = transport


def approved(sent, **override):
    data = {"charge_id": "ch_" + uuid.uuid4().hex, "status": "Approved", "amount": sent["amount"],
            "currency": sent["currency"], "idempotency_key": sent["idempotency_key"],
            "merchant_id": sent["merchant_id"]}
    data.update(override)
    return data


def _buy(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    oid = order_id_from(checkout(c, [(oil, 1)]))
    with app.app_context():
        order = Order.query.filter_by(public_id=oid).one()
        stock = Product.query.filter_by(name="Olive Oil 1L").one().stock
        return order.status, order.failure_reason, stock


def test_forged_signature_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent), secret=b"attacker-guess" * 4))
    status, reason, stock = _buy(app)
    assert (status, stock) == ("Failed", 50) and "signature" in reason


def test_missing_signature_is_rejected(app):
    fake_gateway(app, lambda sent: (200, json.dumps(approved(sent)).encode(), {}))
    assert _buy(app)[0] == "Failed"


def test_amount_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, amount=1)))
    status, reason, stock = _buy(app)
    assert (status, stock) == ("Failed", 50) and "amount" in reason


def test_currency_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, currency="LBP")))
    assert _buy(app)[0] == "Failed"


def test_idempotency_key_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, idempotency_key="someone-elses-key")))
    assert _buy(app)[0] == "Failed"


def test_replayed_old_response_is_rejected(app):
    old = str(int(time.time()) - 3600)
    fake_gateway(app, lambda sent: signed(approved(sent), ts=old))
    assert _buy(app)[0] == "Failed"


def test_charge_id_attached_to_one_order_only(app):
    reused = "ch_" + "a" * 32
    fake_gateway(app, lambda sent: signed(approved(sent, charge_id=reused)))
    first = _buy(app)
    second = _buy(app)
    assert first[0] == "Paid" and second[0] == "Failed"


def test_browser_cannot_mark_order_paid(app):
    """There is no endpoint that accepts a payment result from the client."""
    rules = {r.rule for r in app.url_map.iter_rules()}
    assert not any("paid" in r.lower() or "callback" in r.lower() or "webhook" in r.lower() for r in rules)
