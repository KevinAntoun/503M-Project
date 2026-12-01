"""Payment Gateway Simulator.

A separate service with its own SQLite database. It has exactly one business
endpoint:  POST /v1/charges

Security properties:
  * Requests must carry a valid HMAC signature using the shared request key
    and a fresh timestamp.
  * Responses are signed with a different secret, so the marketplace can prove
    the answer really came from the gateway.
  * Idempotency: the same idempotency key always returns the same charge.
    Reusing a key with a different amount/card/currency is rejected (409).
  * Card labels: TEST-APPROVE -> Approved, anything else -> Declined.
"""
import hashlib
import json
import logging
import os
import re
import sqlite3
import time
import uuid

from flask import Flask, Response, g, request

import signing

APPROVE_LABEL = "TEST-APPROVE"
DECLINE_LABEL = "TEST-DECLINE"
ALLOWED_CURRENCIES = {"USD"}
MAX_AMOUNT_CENTS = 100_000_000  # Must match marketplace's MAX_CHARGE_CENTS.
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_\-:]{8,128}$")
CARD_LABEL_RE = re.compile(r"^[A-Z0-9\-]{1,32}$")
EXPECTED_FIELDS = {"card_label", "amount", "currency", "idempotency_key", "merchant_id"}

log = logging.getLogger("gateway")


def _json_log(event: str, **fields):
    fields.update({"event": event, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    log.info(json.dumps(fields, sort_keys=True))


SCHEMA = """
CREATE TABLE IF NOT EXISTS charges (
    charge_id        TEXT PRIMARY KEY,
    idempotency_key  TEXT NOT NULL UNIQUE,
    merchant_id      TEXT NOT NULL,
    request_hash     TEXT NOT NULL,
    amount           INTEGER NOT NULL CHECK (amount >= 0),
    currency         TEXT NOT NULL,
    card_label       TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('Approved', 'Declined')),
    created_at       TEXT NOT NULL,
    response_body    TEXT NOT NULL
);
"""


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config.update(
        DB_PATH=os.environ.get("GATEWAY_DB_PATH", "/data/gateway.db"),
        MERCHANT_ID=os.environ.get("GATEWAY_MERCHANT_ID", "marketplace-001"),
        MAX_CONTENT_LENGTH=4096,
        PROVIDE_AUTOMATIC_OPTIONS=False,
        TRUSTED_HOSTS=["gateway", "127.0.0.1", "localhost"],
    )
    if test_config:
        app.config.update(test_config)
    if "REQUEST_SECRET" not in app.config:
        app.config["REQUEST_SECRET"] = signing.load_secret("GATEWAY_REQUEST_SECRET")
    if "RESPONSE_SECRET" not in app.config:
        app.config["RESPONSE_SECRET"] = signing.load_secret("GATEWAY_RESPONSE_SECRET")
    if app.config["REQUEST_SECRET"] == app.config["RESPONSE_SECRET"]:
        raise RuntimeError("Gateway request and response secrets must differ.")

    logging.basicConfig(level=logging.INFO, format="%(message)s")

    db_dir = os.path.dirname(app.config["DB_PATH"])
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    with sqlite3.connect(app.config["DB_PATH"]) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        # Retained receipts bind the original instruction via request_hash.
        conn.execute("UPDATE charges SET card_label = ? WHERE status = 'Declined' AND card_label <> ?",
                     (DECLINE_LABEL, DECLINE_LABEL))

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"], timeout=15)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def signed_json(payload: dict, status: int = 200) -> Response:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ts = str(int(time.time()))
        sig = signing.sign_response(app.config["RESPONSE_SECRET"], body, ts)
        resp = Response(body, status=status, mimetype="application/json")
        resp.headers["X-Gateway-Timestamp"] = ts
        resp.headers["X-Gateway-Signature"] = sig
        return resp

    def error(status: int, message: str) -> Response:
        return signed_json({"error": message}, status)

    @app.errorhandler(413)
    def content_too_large(_err):
        return error(413, "request body too large")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/v1/charges")
    def charge():
        ts = request.headers.get("X-Timestamp", "")
        received_sig = request.headers.get("X-Signature")

        # 1. Authenticate the caller (HMAC over timestamp, method, path, body).
        if not signing.timestamp_is_fresh(ts):
            _json_log("gateway.reject", reason="stale_or_missing_timestamp")
            return error(401, "invalid timestamp")
        raw = request.get_data(cache=True)
        expected_sig = signing.sign_request(app.config["REQUEST_SECRET"], "POST", request.path, raw, ts)
        if not signing.signatures_match(expected_sig, received_sig):
            _json_log("gateway.reject", reason="bad_signature")
            return error(401, "invalid signature")

        # 2. Strict input validation.
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return error(400, "body must be JSON")
        if not isinstance(data, dict) or set(data.keys()) != EXPECTED_FIELDS:
            return error(400, f"body must contain exactly: {sorted(EXPECTED_FIELDS)}")
        amount = data["amount"]
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0 or amount > MAX_AMOUNT_CENTS:
            return error(400, "amount must be a non-negative integer number of cents")
        if not isinstance(data["currency"], str) or data["currency"] not in ALLOWED_CURRENCIES:
            return error(400, "unsupported currency")
        if not isinstance(data["idempotency_key"], str) or not IDEMPOTENCY_RE.fullmatch(data["idempotency_key"]):
            return error(400, "invalid idempotency key")
        if not isinstance(data["card_label"], str) or not CARD_LABEL_RE.fullmatch(data["card_label"]):
            return error(400, "invalid card label")
        if data["merchant_id"] != app.config["MERCHANT_ID"]:
            return error(403, "unknown merchant")

        request_hash = hashlib.sha256(
            json.dumps(
                {k: data[k] for k in ("card_label", "amount", "currency", "merchant_id")}, sort_keys=True
            ).encode()
        ).hexdigest()

        db = get_db()
        with db:
            db.execute("BEGIN IMMEDIATE")
            # 3. Idempotency: same key -> same answer, never a second charge.
            row = db.execute(
                "SELECT * FROM charges WHERE idempotency_key = ?", (data["idempotency_key"],)
            ).fetchone()
            if row is not None:
                if row["request_hash"] != request_hash:
                    _json_log("gateway.idempotency_conflict", idempotency_key=data["idempotency_key"])
                    return error(409, "idempotency key reused with different parameters")
                _json_log("gateway.idempotent_replay", charge_id=row["charge_id"])
                receipt = json.loads(row["response_body"])
                # Add the fingerprint to receipts stored before it was part of the response.
                receipt["request_hash"] = row["request_hash"]
                return signed_json(receipt)

            status = "Approved" if data["card_label"] == APPROVE_LABEL else "Declined"
            charge_id = "ch_" + uuid.uuid4().hex
            payload = {
                "charge_id": charge_id,
                "status": status,
                "amount": amount,
                "currency": data["currency"],
                "idempotency_key": data["idempotency_key"],
                "merchant_id": data["merchant_id"],
                "request_hash": request_hash,
            }
            db.execute(
                "INSERT INTO charges (charge_id, idempotency_key, merchant_id, request_hash, amount, currency,"
                " card_label, status, created_at, response_body) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    charge_id,
                    data["idempotency_key"],
                    data["merchant_id"],
                    request_hash,
                    amount,
                    data["currency"],
                    APPROVE_LABEL if status == "Approved" else DECLINE_LABEL,
                    status,
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    json.dumps(payload, sort_keys=True),
                ),
            )
        _json_log("gateway.charge", charge_id=charge_id, status=status, amount=amount, currency=data["currency"])
        return signed_json(payload)

    return app


if __name__ == "__main__":  # pragma: no cover - local debugging only
    create_app().run(host="127.0.0.1", port=6000)
