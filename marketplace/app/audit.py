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
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from uuid import uuid4

from flask import current_app, g, has_app_context, has_request_context, request
from werkzeug.local import LocalProxy

_logger = logging.getLogger("marketplace.audit")


class PrivateAuditFile(RotatingFileHandler):
    def _open(self):
        def private_open(path, flags):
            return os.open(path, flags, 0o600)

        return open(self.baseFilename, self.mode, encoding=self.encoding, opener=private_open)


def init_audit_logging(app):
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    fmt = logging.Formatter("%(message)s")
    if not _logger.handlers:
        stream = logging.StreamHandler(LocalProxy(lambda: sys.stdout))
        stream.setFormatter(fmt)
        _logger.addHandler(stream)
    log_dir = app.config.get("LOG_DIR")
    if log_dir:
        try:
            os.makedirs(log_dir, mode=0o700, exist_ok=True)
            if os.name == "posix":
                os.chmod(log_dir, 0o700)
            fh = PrivateAuditFile(os.path.join(log_dir, "audit.log"), maxBytes=4 * 1024 * 1024,
                                  backupCount=4, encoding="utf-8")
            if os.name == "posix":
                os.chmod(fh.baseFilename, 0o600)
            fh.setFormatter(fmt)
            app.extensions["audit_file"] = fh
        except OSError:
            audit("audit.file_unavailable")


def _clean(value):
    """Strip control characters so attackers cannot forge fake log lines."""
    if isinstance(value, str):
        return "".join(ch if ch.isprintable() else "?" for ch in value)[:300]
    return value


def _record(event: str, fields: dict) -> str:
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event}
    if has_request_context():
        if "audit_request_id" not in g:
            g.audit_request_id = uuid4().hex
        record["request_id"] = g.audit_request_id
        record["ip"] = request.remote_addr
        record["method"] = request.method
        record["path"] = request.url_rule.rule if request.url_rule else None
    for key, value in fields.items():
        record[key] = _clean(value)
    return json.dumps(record, default=str, sort_keys=True)


def _emit(record: str):
    _logger.info(record)
    handler = current_app.extensions.get("audit_file") if has_app_context() else None
    if handler:
        handler.handle(_logger.makeRecord(_logger.name, logging.INFO, __file__, 0, record, (), None))


def audit(event: str, **fields):
    _emit(_record(event, fields))


def commit_with_audit(*events: tuple[str, dict]):
    """Commit business changes together with durable copies of their audit events."""
    from .extensions import db
    from .models import AuditEvent

    records = [_record(event, fields) for event, fields in events]
    db.session.add_all(AuditEvent(record=record) for record in records)
    db.session.commit()
    for record in records:
        _emit(record)
