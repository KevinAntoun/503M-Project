"""Glue between Flask routes and the policy engine.

* @policy_required(action, load=...) wraps every view. It loads the resource
  from the database, asks the engine, logs the decision, and aborts with
  401/403 when denied.
* enforce_every_route() makes it impossible to forget the decorator:
  - at start-up the app refuses to boot if any route has no policy;
  - at request time a route without a policy is denied (defence in depth).
"""
from __future__ import annotations

import hashlib
from functools import wraps

from flask import abort, current_app, g, request
from flask_login import current_user
from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import HTTPException, NotFound

from ..audit import audit
from .policy import ANONYMOUS, Decision, resource_from, subject_from_user

POLICY_ATTR = "_policy_action"


def get_current_actor():
    """Web routes use the session cookie. API routes use ONLY the Bearer token
    (a cookie is never accepted by the API, so the API needs no CSRF token)."""
    if request.blueprint == "api":
        return g.get("api_user")
    if current_user and current_user.is_authenticated:
        return current_user._get_current_object()
    return None


def load_bearer_user():
    """Resolve 'Authorization: Bearer <token>' to a user (or None)."""
    from ..models import ApiToken, User, utcnow
    from ..extensions import db

    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    raw = header[7:].strip()
    if not raw or len(raw) > 200:
        return None
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    token = ApiToken.query.filter_by(token_hash=token_hash).first()
    if token is None or token.expires_at < utcnow():
        return None
    user = db.session.get(User, token.user_id)
    if user is None or user.status != "active" or user.session_version != token.session_version:
        return None
    g.api_token_id = token.id
    return user


def _subject():
    user = get_current_actor()
    return subject_from_user(user) if user else ANONYMOUS


def _enforce_decision(subject, decision, resource=None):
    audit(
        "authz.decision",
        action=decision.action,
        allowed=decision.allowed,
        policy=decision.policy,
        reason=decision.reason,
        evaluated=",".join(decision.evaluated),
        user_id=subject.user_id,
        roles=",".join(sorted(subject.roles)),
        resource=(f"{resource.kind}" if resource else None),
    )
    if not decision.allowed:
        if decision.policy == "RESOURCE-NOT-FOUND":
            abort(404)
        if subject.is_anonymous:
            abort(401)
        abort(403, description=decision.reason if decision.policy == "SYS-FIRST-LOGIN" else None)
    return decision


def authorize(action: str, resource_obj=None, context: dict | None = None):
    engine = current_app.extensions["policy_engine"]
    subject = _subject()
    resource = resource_from(resource_obj)
    return _enforce_decision(subject, engine.decide(action, subject, resource, context), resource)


def policy_required(action: str, load=None, context=None):
    """Decorator. `load(**view_kwargs)` returns the DB object(s) to check
    (or aborts 404). `context(**view_kwargs)` returns extra request context."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            engine = current_app.extensions["policy_engine"]
            subject = _subject()
            denial = engine.precheck(action, subject)
            if denial is not None:
                _enforce_decision(subject, denial)
            try:
                obj = load(**kwargs) if load else None
                resource = resource_from(obj)
                ctx = context(**kwargs) if context else None
            except NotFound:
                _enforce_decision(subject, engine.decide(action, subject, resource_missing=True))
                raise
            except (HTTPException, OperationalError):
                raise
            except Exception as exc:
                reason = f"policy attributes unavailable: {type(exc).__name__}"
                _enforce_decision(subject, Decision(False, action, "FAIL-CLOSED", reason))
                raise
            _enforce_decision(subject, engine.decide(action, subject, resource, ctx), resource)
            g.authz_resource = obj
            return view(*args, **kwargs)

        setattr(wrapper, POLICY_ATTR, action)
        return wrapper

    return decorator


def public_static(view):
    setattr(view, POLICY_ATTR, "static.asset")
    return view


def enforce_every_route(app):
    engine = app.extensions["policy_engine"]

    # 1) Boot-time check.
    missing, unknown = [], []
    for rule in app.url_map.iter_rules():
        view = app.view_functions[rule.endpoint]
        action = "static.asset" if rule.endpoint == "static" else getattr(view, POLICY_ATTR, None)
        if action is None:
            missing.append(rule.rule)
        elif action not in engine.actions:
            unknown.append(f"{rule.rule} -> {action}")
    if missing or unknown:
        raise RuntimeError(f"Routes without a valid policy. missing={missing} unknown={unknown}")

    # 2) Request-time check (defence in depth).
    @app.before_request
    def _every_request_has_a_policy():
        if request.endpoint is None:
            return None  # 404 – no route matched
        if request.endpoint == "static":
            authorize("static.asset")
            return None
        view = app.view_functions.get(request.endpoint)
        if getattr(view, POLICY_ATTR, None) is None:
            audit("authz.decision", action="unregistered-route", allowed=False, policy="DEFAULT-DENY",
                  reason="route has no policy")
            abort(403)
        return None
