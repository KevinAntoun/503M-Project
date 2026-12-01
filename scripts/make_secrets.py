"""Runs once at `docker compose up`. Creates random secrets on a private
Docker volume the first time, and reuses them afterwards. No secret is ever
committed to the repository.

/secrets/marketplace/secret_key      -> marketplace only (Flask session signing)
/secrets/shared/gateway_request      -> marketplace + gateway (HMAC, requests)
/secrets/shared/gateway_response     -> marketplace + gateway (HMAC, responses)
"""
import os
import secrets

MARKETPLACE_UID = 10001
GATEWAY_GID = 10002  # the gateway runs as uid/gid 10002
FILES = {
    "/secrets/marketplace/secret_key": 64,
    "/secrets/shared/gateway_request": 48,
    "/secrets/shared/gateway_response": 48,
}

for path, size in FILES.items():
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(secrets.token_hex(size))
        print(f"created {path}")
    if path.startswith("/secrets/shared/"):
        os.chown(path, MARKETPLACE_UID, GATEWAY_GID)  # marketplace (owner) + gateway (group)
        os.chmod(path, 0o440)
    else:
        os.chown(path, MARKETPLACE_UID, MARKETPLACE_UID)  # marketplace only
        os.chmod(path, 0o400)
os.chown("/secrets/marketplace", MARKETPLACE_UID, MARKETPLACE_UID)
os.chmod("/secrets/marketplace", 0o500)
os.chown("/secrets/shared", MARKETPLACE_UID, GATEWAY_GID)
os.chmod("/secrets/shared", 0o550)
print("secrets ready")
