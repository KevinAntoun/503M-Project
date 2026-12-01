"""Client for the Payment Gateway Simulator.

The marketplace trusts a payment ONLY if all of these hold:
  1. HTTP 200 from the gateway
  2. the response HMAC signature is valid (gateway response secret)
  3. the response timestamp is fresh (replay window)
  4. idempotency_key, merchant_id, amount and currency in the response are
     exactly what the server sent, and the request hash binds the card label
  5. status is Approved and the charge_id has never been used before
Uncertain outcomes leave the payment instruction available for reconciliation.
The browser is never involved in this exchange.
"""
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass

import requests
from flask import current_app

CHARGE_PATH = "/v1/charges"
CHARGE_ID_RE = re.compile(r"^ch_[a-f0-9]{32}$")
SIGNATURE_RE = re.compile(r"[a-f0-9]{64}")
TIMESTAMP_RE = re.compile(r"[0-9]{1,12}")
MAX_CLOCK_SKEW_SECONDS = 300
# Must match the gateway's per-charge limit.
MAX_CHARGE_CENTS = 100_000_000


@dataclass
class ChargeResult:
    approved: bool
    verified: bool
    charge_id: str | None
    status: str  # Approved | Declined | Rejected
    detail: str


def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _default_transport(url: str, body: bytes, headers: dict):
    if not url.startswith("https://"):
        raise RuntimeError("Gateway transport requires HTTPS.")
    with requests.Session() as client:
        client.trust_env = False
        with client.post(url, data=body, headers=headers, timeout=(2, 3), allow_redirects=False,
                         verify=current_app.config.get("GATEWAY_CA_FILE") or True, stream=True) as resp:
            response = bytearray()
            for chunk in resp.iter_content(chunk_size=4096):
                response.extend(chunk)
                if len(response) > 4096:
                    raise requests.RequestException("Gateway response exceeds the size limit.")
            return resp.status_code, bytes(response), dict(resp.headers)


def charge(card_label: str, amount_cents: int, currency: str, idempotency_key: str,
           merchant_id: str) -> ChargeResult:
    cfg = current_app.config
    payload = {
        "card_label": card_label,
        "amount": amount_cents,
        "currency": currency,
        "idempotency_key": idempotency_key,
        "merchant_id": merchant_id,
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    message = f"{ts}.POST.{CHARGE_PATH}.{_sha(body)}".encode()
    signature = hmac.new(cfg["GATEWAY_REQUEST_SECRET"], message, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "X-Timestamp": ts, "X-Signature": signature}

    transport = cfg.get("GATEWAY_TRANSPORT") or _default_transport
    try:
        status_code, resp_body, resp_headers = transport(cfg["GATEWAY_URL"].rstrip("/") + CHARGE_PATH, body, headers)
    except requests.RequestException:
        return ChargeResult(False, False, None, "Rejected", "gateway unreachable")
    return verify_response(status_code, resp_body, resp_headers, payload)


def verify_response(status_code: int, resp_body: bytes, resp_headers: dict, sent: dict) -> ChargeResult:
    cfg = current_app.config
    headers = {k.lower(): v for k, v in resp_headers.items()}
    ts = headers.get("x-gateway-timestamp", "")
    received = headers.get("x-gateway-signature", "")
    if not isinstance(ts, str) or not TIMESTAMP_RE.fullmatch(ts):
        return ChargeResult(False, False, None, "Rejected", "bad gateway timestamp")
    if not isinstance(received, str) or not SIGNATURE_RE.fullmatch(received):
        return ChargeResult(False, False, None, "Rejected", "invalid gateway signature")
    expected = hmac.new(cfg["GATEWAY_RESPONSE_SECRET"], f"{ts}.{_sha(resp_body)}".encode(),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received):
        return ChargeResult(False, False, None, "Rejected", "invalid gateway signature")
    if abs(time.time() - int(ts)) > MAX_CLOCK_SKEW_SECONDS:
        return ChargeResult(False, False, None, "Rejected", "stale gateway response")
    if status_code != 200:
        return ChargeResult(False, True, None, "Rejected", f"gateway error {status_code}")
    try:
        data = json.loads(resp_body)
    except ValueError:
        return ChargeResult(False, True, None, "Rejected", "gateway response not JSON")
    if not isinstance(data, dict):
        return ChargeResult(False, True, None, "Rejected", "gateway response must be an object")

    amount = data.get("amount")
    fingerprint_fields = {key: sent[key] for key in ("card_label", "amount", "currency", "merchant_id")}
    request_hash = _sha(json.dumps(fingerprint_fields, sort_keys=True).encode())
    checks = [
        (data.get("idempotency_key") == sent["idempotency_key"], "idempotency key mismatch"),
        (data.get("merchant_id") == sent["merchant_id"], "merchant mismatch"),
        (isinstance(amount, int) and not isinstance(amount, bool) and amount == sent["amount"], "amount mismatch"),
        (data.get("currency") == sent["currency"], "currency mismatch"),
        (data.get("request_hash") == request_hash, "request fingerprint mismatch"),
        (data.get("status") in ("Approved", "Declined"), "unknown status"),
        (isinstance(data.get("charge_id"), str) and CHARGE_ID_RE.fullmatch(data["charge_id"]), "bad charge id"),
    ]
    for ok, reason in checks:
        if not ok:
            return ChargeResult(False, True, None, "Rejected", reason)

    if data["status"] == "Approved":
        return ChargeResult(True, True, data["charge_id"], "Approved", "approved")
    return ChargeResult(False, True, data["charge_id"], "Declined", "declined by gateway")
