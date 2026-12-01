"""The marketplace must only mark an order Paid when the gateway's answer is
genuine (valid HMAC) and matches what the server asked for."""
import hashlib
import hmac
import json
import time
import uuid

import requests
from conftest import RESP_SECRET, checkout, order_id_from, product_id, web_login

from app.extensions import db
from app.models import CheckoutAttempt, Order, Payment, Product, utcnow
from app.services.checkout import recover_pending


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
    fields = {key: sent[key] for key in ("card_label", "amount", "currency", "merchant_id")}
    data = {"charge_id": "ch_" + uuid.uuid4().hex, "status": "Approved", "amount": sent["amount"],
            "currency": sent["currency"], "idempotency_key": sent["idempotency_key"],
            "merchant_id": sent["merchant_id"],
            "request_hash": hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()}
    data.update(override)
    return data


def _buy(app):
    c = web_login(app, "buyer@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    response = checkout(c, [(oil, 1)])
    oid = order_id_from(response)
    with app.app_context():
        stock = Product.query.filter_by(name="Olive Oil 1L").one().stock
        if oid is None:
            attempt = db.session.get(CheckoutAttempt, response.headers["Location"].rsplit("/", 1)[-1])
            assert attempt and Order.query.count() == 0
            return "Pending", attempt.last_issue, stock
        order = Order.query.filter_by(public_id=oid).one()
        return order.status, order.failure_reason, stock


def test_forged_signature_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent), secret=b"attacker-guess" * 4))
    status, reason, stock = _buy(app)
    assert (status, stock) == ("Pending", 49) and "signature" in reason


def test_missing_signature_is_rejected(app):
    fake_gateway(app, lambda sent: (200, json.dumps(approved(sent)).encode(), {}))
    assert _buy(app)[0] == "Pending"


def test_amount_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, amount=1)))
    status, reason, stock = _buy(app)
    assert (status, stock) == ("Pending", 49) and "amount" in reason


def test_currency_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, currency="LBP")))
    assert _buy(app)[0] == "Pending"


def test_receipt_requires_instruction_fingerprint(app):
    fake_gateway(app, lambda sent: signed(approved(sent, request_hash=None)))
    status, reason, _ = _buy(app)
    assert status == "Pending" and "fingerprint" in reason


def test_checkout_rejects_unsupported_simulator_label(app):
    buyer = web_login(app, "buyer@marketplace.lb")
    product = product_id(app, "Olive Oil 1L")
    response = checkout(buyer, [(product, 1)], card="UNRECOGNIZED")
    assert response.headers["Location"] == "/checkout"
    with app.app_context():
        assert CheckoutAttempt.query.count() == Order.query.count() == 0
        assert db.session.get(Product, product).stock == 50


def test_idempotency_key_mismatch_is_rejected(app):
    fake_gateway(app, lambda sent: signed(approved(sent, idempotency_key="someone-elses-key")))
    assert _buy(app)[0] == "Pending"


def test_replayed_old_response_is_rejected(app):
    old = str(int(time.time()) - 3600)
    fake_gateway(app, lambda sent: signed(approved(sent), ts=old))
    assert _buy(app)[0] == "Pending"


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


def test_recovery_after_gateway_commits_and_reply_is_lost(app):
    gateway = app.config["GATEWAY_TRANSPORT"]
    requests_sent = []
    gateway_receipts = []

    def transport(url, body, headers):
        requests_sent.append(body)
        result = gateway(url, body, headers)
        gateway_receipts.append(json.loads(result[1])["charge_id"])
        if len(requests_sent) == 1:
            # A separate write can complete while our checkout awaits its reply.
            with app.app_context():
                db.session.get(Product, unrelated).stock += 1
                db.session.commit()
            raise requests.Timeout()
        return result

    buyer = web_login(app, "buyer@marketplace.lb")
    other_buyer = web_login(app, "buyer2@marketplace.lb")
    oil = product_id(app, "Olive Oil 1L")
    unrelated = product_id(app, "Hybrid Mug")
    key = str(uuid.uuid4())
    app.config["GATEWAY_TRANSPORT"] = transport
    pending_url = checkout(buyer, [(oil, 1)], key=key, coupon="SINGLEUSE").headers["Location"]
    assert buyer.get(pending_url).status_code == 202
    assert other_buyer.get(pending_url).status_code == 404
    assert checkout(buyer, [(oil, 1)], key=key, coupon="SINGLEUSE").headers["Location"] == pending_url
    with app.app_context():
        attempt = CheckoutAttempt.query.one()
        assert Order.query.count() == 0 and Payment.query.count() == 0
        attempt.next_retry_at = utcnow()
        db.session.commit()
    recover_pending(app)
    assert requests_sent[0] == requests_sent[1]
    assert gateway_receipts[0] == gateway_receipts[1]
    assert order_id_from(buyer.get(pending_url))
    with app.app_context():
        assert CheckoutAttempt.query.count() == 0
        order = Order.query.one()
        assert order.status == "Paid" and order.charge_id == gateway_receipts[0]
        assert Payment.query.one().status == "Approved"
        assert db.session.get(Product, oil).stock == 49
