"""HMAC signing helpers for the marketplace <-> gateway channel.

Why HMAC?  Both services share a secret.  Whoever does not know the secret
cannot produce a valid signature, so:
  * nobody can send fake charge requests to the gateway, and
  * nobody (for example a malicious browser or a man-in-the-middle) can forge
    an "Approved" response that the marketplace would accept.

Two different secrets are used, one per direction, so a captured request
signature can never be replayed as a response signature.

What is signed:
  request : "<timestamp>.<METHOD>.<path>.<sha256(body)>"
  response: "<timestamp>.<sha256(body)>"
The timestamp is checked against a short window to block old replays.
"""
import hashlib
import hmac
import os
import re
import time

MAX_CLOCK_SKEW_SECONDS = 300
TIMESTAMP_RE = re.compile(r"[0-9]{1,12}")
SIGNATURE_RE = re.compile(r"[a-f0-9]{64}")


def load_secret(name: str) -> bytes:
    """Read a secret from NAME or from the file pointed to by NAME_FILE."""
    file_path = os.environ.get(f"{name}_FILE")
    if file_path:
        with open(file_path, "r", encoding="utf-8") as fh:
            value = fh.read().strip()
    else:
        value = os.environ.get(name, "")
    if len(value) < 32:
        raise RuntimeError(f"Secret {name} is missing or too short (need >= 32 chars)")
    return value.encode()


def _sha256_hex(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign_request(secret: bytes, method: str, path: str, body: bytes, timestamp: str) -> str:
    message = f"{timestamp}.{method.upper()}.{path}.{_sha256_hex(body)}".encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def sign_response(secret: bytes, body: bytes, timestamp: str) -> str:
    message = f"{timestamp}.{_sha256_hex(body)}".encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def timestamp_is_fresh(timestamp: str, now: float | None = None) -> bool:
    if not isinstance(timestamp, str) or not TIMESTAMP_RE.fullmatch(timestamp):
        return False
    now = time.time() if now is None else now
    return abs(now - int(timestamp)) <= MAX_CLOCK_SKEW_SECONDS


def signatures_match(expected: str, received: str | None) -> bool:
    # compare_digest takes the same time whatever the input, so an attacker
    # cannot guess the signature byte by byte from response timing.
    if not isinstance(received, str) or not SIGNATURE_RE.fullmatch(received):
        return False
    return hmac.compare_digest(expected, received)
