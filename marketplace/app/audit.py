"""Security logging. One JSON object per line, written to stdout and to
<LOG_DIR>/audit.log, so logs can be shown with `docker compose logs` or by
opening the file.

Logged events (as required by the project):
  auth.login.success / auth.login.failure ......... logins and failed logins
  authz.decision .................................. every allow/deny + deciding policy
  payment.charge .................................. every payment attempt and result
  order.state_change .............................. every order transition
  admin.* ......................................... admin operations
  security.alert .................................. suspicious events (forged gateway answer, ...)

Never logged: passwords, tokens, session cookies, full secrets.
"""
import json
import logging
import os
from datetime import datetime, timezone

from flask import has_request_context, request

_logger = logging.getLogger("marketplace.audit")


def init_audit_logging(app):
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    if _logger.handlers:
        return
    fmt = logging.Formatter("%(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    _logger.addHandler(stream)
    log_dir = app.config.get("LOG_DIR")
    if log_dir:
        try:
            os.makedirs(log_dir, exist_ok=True)
            fh = logging.FileHandler(os.path.join(log_dir, "audit.log"), encoding="utf-8")
            fh.setFormatter(fmt)
            _logger.addHandler(fh)
        except OSError:
            _logger.warning("could not open audit log file; logging to stdout only")


def _clean(value):
    """Strip control characters so attackers cannot forge fake log lines."""
    if isinstance(value, str):
        return "".join(ch if ch.isprintable() else "?" for ch in value)[:300]
    return value


def audit(event: str, **fields):
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event}
    if has_request_context():
        record["ip"] = request.remote_addr
        record["method"] = request.method
        record["path"] = _clean(request.path)
    for key, value in fields.items():
        record[key] = _clean(value)
    _logger.info(json.dumps(record, default=str, sort_keys=True))
