import json
import os
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import signing  # noqa: E402
from gateway_app import create_app  # noqa: E402

REQ = b"r" * 40
RESP = b"s" * 40


@pytest.fixture
def client(tmp_path):
    app = create_app({"DB_PATH": str(tmp_path / "gw.db"), "REQUEST_SECRET": REQ, "RESPONSE_SECRET": RESP,
                      "MERCHANT_ID": "m1"})
    return app.test_client()


def post(client, payload, secret=REQ, ts=None):
    body = json.dumps(payload).encode()
    ts = ts or str(int(time.time()))
    sig = signing.sign_request(secret, "POST", "/v1/charges", body, ts)
    return client.post("/v1/charges", data=body, headers={"X-Timestamp": ts, "X-Signature": sig,
                                                          "Content-Type": "application/json"})


def payload(**kw):
    base = {"card_label": "TEST-APPROVE", "amount": 1000, "currency": "USD", "idempotency_key": "key-12345678",
            "merchant_id": "m1"}
    base.update(kw)
    return base


def test_approve_and_response_signature(client):
    r = post(client, payload())
    assert r.status_code == 200
    assert r.json["status"] == "Approved"
    expected = signing.sign_response(RESP, r.data, r.headers["X-Gateway-Timestamp"])
    assert r.headers["X-Gateway-Signature"] == expected


def test_decline(client):
    assert post(client, payload(card_label="TEST-DECLINE")).json["status"] == "Declined"


def test_bad_signature_rejected(client):
    assert post(client, payload(), secret=b"x" * 40).status_code == 401


def test_stale_timestamp_rejected(client):
    assert post(client, payload(), ts=str(int(time.time()) - 3600)).status_code == 401


def test_idempotent_replay_returns_same_charge(client):
    a = post(client, payload()).json
    b = post(client, payload()).json
    assert a["charge_id"] == b["charge_id"]
    assert a["request_hash"] == b["request_hash"]


def test_gateway_adds_fingerprint_to_older_receipts(client):
    result = post(client, payload()).json
    stored = dict(result)
    del stored["request_hash"]
    db_path = client.application.config["DB_PATH"]
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE charges SET response_body = ? WHERE charge_id = ?",
                     (json.dumps(stored), result["charge_id"]))
    assert post(client, payload()).json == result


def test_gateway_instances_share_idempotency(client):
    other = create_app({key: client.application.config[key]
                        for key in ("DB_PATH", "REQUEST_SECRET", "RESPONSE_SECRET", "MERCHANT_ID")})
    with ThreadPoolExecutor() as pool:
        first = pool.submit(post, client, payload())
        second = pool.submit(post, other.test_client(), payload())
        responses = first.result(), second.result()
    assert all(response.status_code == 200 for response in responses)
    assert responses[0].json["charge_id"] == responses[1].json["charge_id"]


def test_idempotency_key_reuse_with_other_amount_conflicts(client):
    post(client, payload())
    assert post(client, payload(amount=1)).status_code == 409


@pytest.mark.parametrize("bad", [-1, 1.5, "10", True, None])
def test_invalid_amounts(client, bad):
    assert post(client, payload(amount=bad, idempotency_key="key-bad-amount")).status_code == 400
