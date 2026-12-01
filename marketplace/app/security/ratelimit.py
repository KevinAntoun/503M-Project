"""Rate-limit keys and limits (Flask-Limiter).

login            : FAILED attempts per IP (20/min) AND per target email (5/min),
                   so guessing one account from many IPs is also stopped
coupon check     : per user (stops brute-forcing coupon codes)
checkout         : per user
"""
from flask import current_app, request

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
    return f"login-email:{str(email or '').strip().lower()[:254]}"


def user_key():
    actor = get_current_actor()
    return f"user:{actor.id}" if actor else f"ip:{request.remote_addr}"
