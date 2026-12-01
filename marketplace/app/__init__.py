"""Application factory for the Multi-Vendor Marketplace."""
import sqlite3
from urllib.parse import urlsplit

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_limiter.errors import RateLimitExceeded
from flask_wtf.csrf import CSRFError
from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import HTTPException

from .audit import audit, init_audit_logging
from .config import Config
from .extensions import csrf, db, limiter, login_manager
from .money import format_cents
from .security.authz import enforce_every_route
from .security.policy import PolicyEngine
from .services.errors import ServiceError


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    if test_config and test_config.get("SKIP_ENV_CONFIG"):
        app.config.update(test_config)
    else:
        app.config.from_object(Config())
        if test_config:
            app.config.update(test_config)

    if not app.config.get("GATEWAY_TRANSPORT") and not app.config.get("TESTING"):
        gateway_url = urlsplit(app.config["GATEWAY_URL"])
        if (gateway_url.scheme != "https" or not gateway_url.hostname or gateway_url.username
                or gateway_url.password or gateway_url.path.rstrip("/") or gateway_url.query or gateway_url.fragment):
            raise RuntimeError("GATEWAY_URL must be an HTTPS origin.")

    app.config["PROVIDE_AUTOMATIC_OPTIONS"] = False
    init_audit_logging(app)
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.session_protection = "strong"
    login_manager.login_view = "web.login"

    # Central policy engine; config is validated here (bad config -> no start).
    app.extensions["policy_engine"] = PolicyEngine(app.config.get("POLICY_CONFIG_PATH"))

    from .models import User, utcnow
    from .services.accounts import find_web_session

    @login_manager.user_loader
    def load_user(raw_id):
        try:
            user_id, version = (int(x) for x in str(raw_id).split(":"))
        except ValueError:
            return None
        web_session = find_web_session(session.get("web_session"))
        if web_session is None or web_session.user_id != user_id or web_session.expires_at <= utcnow():
            return None
        user = db.session.get(User, user_id)
        # Suspended users and old sessions (password changed) are rejected on
        # EVERY request, so suspension takes effect immediately.
        if user is None or user.status != "active" or user.session_version != version:
            return None
        return user

    from .api.routes import api_bp, docs_bp
    from .web.routes import web_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(docs_bp, url_prefix="/api")
    csrf.exempt(api_bp)  # API accepts Bearer tokens only, never cookies

    app.jinja_env.filters["money"] = format_cents
    enforce_every_route(app)
    _register_security_headers(app)
    _register_error_handlers(app)

    with app.app_context():
        db.create_all()
    return app


def _register_security_headers(app):
    @app.after_request
    def headers(resp):
        csp = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
               "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
        resp.headers["Content-Security-Policy"] = csp
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        # Flask-WTF checks the referrer on HTTPS form submissions.
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.is_secure and (max_age := app.config.get("HSTS_MAX_AGE", 0)):
            resp.headers["Strict-Transport-Security"] = f"max-age={max_age}"
        if not request.path.startswith("/static"):
            resp.headers["Cache-Control"] = "no-store"
        return resp


def _wants_json() -> bool:
    return (request.path.startswith("/api") or request.path == "/checkout/quote"
            or request.accept_mimetypes.best == "application/json"
            or request.headers.get("X-Requested-With") == "fetch")


def _register_error_handlers(app):
    @app.errorhandler(ServiceError)
    def service_error(err: ServiceError):
        if _wants_json():
            return jsonify(error=err.message), err.status
        return render_template("error.html", code=err.status, message=err.message), err.status

    @app.errorhandler(CSRFError)
    def csrf_error(err):
        audit("security.csrf_rejected", reason=err.description)
        if _wants_json():
            return jsonify(error="CSRF token missing or invalid"), 400
        return render_template("error.html", code=400, message="Your form expired. Please go back and retry."), 400

    @app.errorhandler(RateLimitExceeded)
    def rate_limited(err):
        audit("security.rate_limited", limit=str(err.description))
        if _wants_json():
            return jsonify(error="Too many requests. Slow down."), 429
        return render_template("error.html", code=429, message="Too many requests. Please wait a minute."), 429

    @app.errorhandler(HTTPException)
    def http_error(err: HTTPException):
        if err.code == 401 and request.endpoint == "docs.swagger_ui":
            return redirect(url_for("web.login", next=request.path))
        if err.code == 401 and not _wants_json():
            return redirect(url_for("web.login", next=request.path if request.method == "GET" else None))
        messages = {401: "Authentication required.", 403: "You are not allowed to do this.",
                    404: "Not found.", 405: "Method not allowed.", 413: "Request too large."}
        message = err.description if (err.code == 403 and err.description and
                                      "must change" in str(err.description)) else messages.get(err.code, err.name)
        if _wants_json():
            return jsonify(error=message), err.code
        return render_template("error.html", code=err.code, message=message), err.code

    @app.errorhandler(Exception)
    def unexpected(err):  # never leak stack traces
        app.logger.exception("unhandled error")
        audit("error.unhandled", kind=type(err).__name__)
        if _wants_json():
            return jsonify(error="Internal error"), 500
        return render_template("error.html", code=500, message="Something went wrong."), 500

    @app.errorhandler(OperationalError)
    def database_error(err):
        code = getattr(err.orig, "sqlite_errorcode", 0)
        if code & 255 not in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
            return unexpected(err)
        db.session.rollback()
        audit("database.busy")
        message = "The database is busy. Please try again shortly."
        body = jsonify(error=message) if _wants_json() else render_template("error.html", code=503, message=message)
        return body, 503, {"Retry-After": "2"}
