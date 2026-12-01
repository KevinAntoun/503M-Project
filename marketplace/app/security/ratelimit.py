"""Rate-limit keys and limits (Flask-Limiter).

login            : FAILED attempts per IP (20/min) AND per target email (5/min),
                   so guessing one account from many IPs is also stopped
coupon check     : per user (stops brute-forcing coupon codes)
checkout         : per user
"""
import hashlib

from flask import current_app, request

from ..extensions import limiter
from ..services.accounts import normalize_email
from ..services.errors import ServiceError
from .authz import get_current_actor


def login_ip_limit():
    return current_app.config["RATE_LIMIT_LOGIN_IP"]


def login_email_limit():
    return current_app.config["RATE_LIMIT_LOGIN_EMAIL"]


def failed_login(response) -> bool:
    """Only failed logins use up the budget."""
    return response.status_code >= 400


def coupon_limit():
    return current_app.config["RATE_LIMIT_COUPON"]


def register_limit():
    return current_app.config["RATE_LIMIT_REGISTER"]


def checkout_limit():
    return current_app.config["RATE_LIMIT_CHECKOUT"]


def email_key():
    email = None
    if request.is_json:
        body = request.get_json(silent=True) or {}
        email = body.get("email") if isinstance(body, dict) else None
    else:
        email = request.form.get("email")
    try:
        email = normalize_email(email)
    except ServiceError:
        return f"invalid-email:{request.remote_addr}"
    return hashlib.sha256(email.encode()).hexdigest()


# Login budgets apply across both the browser and JSON endpoints.
limit_login_ip = limiter.shared_limit(login_ip_limit, "login-ip", methods=["POST"], deduct_when=failed_login)
limit_login_email = limiter.shared_limit(login_email_limit, "login-email", key_func=email_key,
                                         methods=["POST"], deduct_when=failed_login)


def user_key():
    actor = get_current_actor()
    return f"user:{actor.id}" if actor else f"ip:{request.remote_addr}"
