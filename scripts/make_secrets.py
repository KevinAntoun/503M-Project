"""Create installation-specific credentials, signing keys, and TLS certificates."""
import argparse
import ipaddress
import json
import os
import re
import secrets
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

MARKETPLACE_UID = 10001
GATEWAY_UID = 10002
DEMO_ACCOUNTS = (
    "admin", "finance1", "finance2", "buyer", "buyer2", "seller.verified", "seller.unverified", "hybrid",
)


def private_dir(path: Path, uid=0, gid=0, mode=0o700):
    path.mkdir(exist_ok=True, parents=True)
    os.chown(path, uid, gid)
    path.chmod(mode)


def install(source: Path, destination: Path, uid: int, gid: int, mode: int):
    os.chown(source, uid, gid)
    source.chmod(mode)
    source.replace(destination)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def subject_alt_names(hosts):
    entries = set()
    for raw in hosts:
        host = raw.strip().removeprefix("[").removesuffix("]")
        try:
            entries.add(f"IP:{ipaddress.ip_address(host)}")
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
                raise ValueError("TLS hosts must be explicit DNS names or IP addresses.") from None
            entries.add(f"DNS:{host}")
    return ",".join(sorted(entries))


def issue_certificate(work, authorities, purpose, hostname, hosts, directory, uid, gid, ca_readers):
    authority = authorities / f"{purpose}.pem"
    if not authority.exists():
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", work / "ca.key", "-out", work / "ca.crt", "-days", "3650",
                "-subj", f"/CN=Marketplace Local {purpose} CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        bundle = work / "ca.pem"
        bundle.write_bytes((work / "ca.crt").read_bytes() + (work / "ca.key").read_bytes())
        install(bundle, authority, 0, 0, 0o600)

    extensions = work / "leaf.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName={subject_alt_names(hosts)}\n",
        encoding="ascii",
    )
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", work / "leaf.key", "-out", work / "leaf.csr", "-subj", f"/CN={hostname}")
    openssl("x509", "-req", "-in", work / "leaf.csr", "-CA", authority, "-CAkey", authority,
            "-set_serial", f"0x{secrets.token_hex(16)}", "-out", work / "leaf.crt", "-days", "365",
            "-extfile", extensions)
    bundle = work / "leaf.pem"
    bundle.write_bytes((work / "leaf.crt").read_bytes() + (work / "leaf.key").read_bytes())
    install(bundle, directory / "tls.pem", uid, gid, 0o400)
    ca_copy = work / "public-ca.crt"
    openssl("x509", "-in", authority, "-out", ca_copy)
    ca_dir, ca_uid, ca_gid = ca_readers
    install(ca_copy, ca_dir / f"{purpose}-ca.crt", ca_uid, ca_gid, 0o440)


def initialize(secrets_dir, bootstrap_dir, browser_hosts, rotate=False):
    market = secrets_dir / "marketplace"
    gateway = secrets_dir / "gateway"
    shared = secrets_dir / "shared"
    authorities = secrets_dir / "authorities"
    private_dir(market, MARKETPLACE_UID, MARKETPLACE_UID, 0o500)
    private_dir(gateway, GATEWAY_UID, GATEWAY_UID, 0o500)
    private_dir(shared, MARKETPLACE_UID, GATEWAY_UID, 0o550)
    private_dir(authorities)
    private_dir(bootstrap_dir, MARKETPLACE_UID, MARKETPLACE_UID, 0o500)
    with TemporaryDirectory(dir=secrets_dir) as temp:
        work = Path(temp)
        for path, size, gid, mode in (
            (market / "secret_key", 64, MARKETPLACE_UID, 0o400),
            (shared / "gateway_request", 48, GATEWAY_UID, 0o440),
            (shared / "gateway_response", 48, GATEWAY_UID, 0o440),
        ):
            if rotate or not path.exists():
                staged = work / "secret"
                staged.write_text(secrets.token_hex(size), encoding="ascii")
                install(staged, path, MARKETPLACE_UID, gid, mode)
            else:
                # Preserve and normalize permissions for pre-upgrade volumes.
                os.chown(path, MARKETPLACE_UID, gid)
                path.chmod(mode)
        issue_certificate(work, authorities, "browser", "localhost", browser_hosts,
                          market, MARKETPLACE_UID, MARKETPLACE_UID, (market, MARKETPLACE_UID, MARKETPLACE_UID))
        issue_certificate(work, authorities, "gateway", "gateway", ["gateway", "127.0.0.1"],
                          gateway, GATEWAY_UID, GATEWAY_UID, (shared, MARKETPLACE_UID, GATEWAY_UID))
    credentials = bootstrap_dir / "credentials.json"
    if not credentials.exists():
        with TemporaryDirectory(dir=bootstrap_dir) as temp:
            staged = Path(temp) / "credentials.json"
            passwords = {f"{label}@marketplace.lb": secrets.token_hex(24) for label in DEMO_ACCOUNTS}
            staged.write_text(json.dumps(passwords, indent=2) + "\n", encoding="utf-8")
            install(staged, credentials, MARKETPLACE_UID, MARKETPLACE_UID, 0o400)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rotate-signing-keys", action="store_true")
    options = parser.parse_args()
    os.umask(0o077)
    hosts = os.environ.get("TRUSTED_HOSTS", "localhost,127.0.0.1,[::1]").split(",")
    initialize(Path("/secrets"), Path("/bootstrap"), hosts, options.rotate_signing_keys)
    print("Installation credentials and TLS certificates are ready.")
