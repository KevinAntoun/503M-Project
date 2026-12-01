import os
from datetime import timedelta


def _read_secret(name: str) -> str:
    """Secrets come from NAME_FILE (docker secret volume) or NAME env var."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        with open(path, encoding="utf-8") as fh:
            value = fh.read().strip()
    else:
        value = os.environ.get(name, "").strip()
    if len(value) < 32:
        raise RuntimeError(f"Secret {name} is missing or too short (need at least 32 characters).")
    return value


class Config:
    def __init__(self):
        self.SECRET_KEY = _read_secret("MARKETPLACE_SECRET_KEY")
        self.SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:////data/marketplace.db")
        self.SQLALCHEMY_TRACK_MODIFICATIONS = False
        self.SQLALCHEMY_ENGINE_OPTIONS = {"hide_parameters": True}

        # Payment gateway
        self.GATEWAY_URL = os.environ.get("GATEWAY_URL", "https://gateway:6000")
        self.GATEWAY_CA_FILE = os.environ.get("GATEWAY_CA_FILE")
        self.GATEWAY_MERCHANT_ID = os.environ.get("GATEWAY_MERCHANT_ID", "marketplace-001")
        self.GATEWAY_REQUEST_SECRET = _read_secret("GATEWAY_REQUEST_SECRET").encode()
        self.GATEWAY_RESPONSE_SECRET = _read_secret("GATEWAY_RESPONSE_SECRET").encode()
        if self.GATEWAY_REQUEST_SECRET == self.GATEWAY_RESPONSE_SECRET:
            raise RuntimeError("Gateway request and response secrets must differ.")
        self.GATEWAY_TRANSPORT = None  # tests inject an in-process transport

        # Sessions / cookies
        self.SESSION_COOKIE_HTTPONLY = True
        self.SESSION_COOKIE_SAMESITE = "Lax"
        self.SESSION_REFRESH_EACH_REQUEST = False
        # Set COOKIE_SECURE=1 when served over HTTPS (production).
        self.SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
        self.HSTS_MAX_AGE = int(os.environ.get("HSTS_MAX_AGE", "0"))
        if self.HSTS_MAX_AGE < 0:
            raise RuntimeError("HSTS_MAX_AGE must be non-negative.")
        self.REMEMBER_COOKIE_HTTPONLY = True
        self.REMEMBER_COOKIE_SECURE = self.SESSION_COOKIE_SECURE
        self.REMEMBER_COOKIE_SAMESITE = "Lax"
        hosts = os.environ.get("TRUSTED_HOSTS", "localhost,127.0.0.1,[::1]")
        self.TRUSTED_HOSTS = [host.strip() for host in hosts.split(",") if host.strip()]
        if not self.TRUSTED_HOSTS:
            raise RuntimeError("At least one trusted host is required.")
        self.PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
        self.API_TOKEN_LIFETIME = timedelta(hours=2)

        # CSRF (Flask-WTF)
        self.WTF_CSRF_TIME_LIMIT = 3600

        # Rate limiting (Flask-Limiter)
        self.RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
        if self.RATELIMIT_STORAGE_URI.startswith("redis://"):
            self.RATELIMIT_STORAGE_OPTIONS = {"socket_connect_timeout": 1, "socket_timeout": 1}
        self.RATELIMIT_ENABLED = True
        # Login limits count FAILED attempts only, so many legitimate users
        # behind one IP (a classroom, the evaluators) are not blocked.
        self.RATE_LIMIT_LOGIN_IP = "20 per minute;100 per hour"
        self.RATE_LIMIT_LOGIN_EMAIL = "5 per minute;20 per hour"
        self.RATE_LIMIT_COUPON = "10 per minute;50 per hour"
        self.RATE_LIMIT_CHECKOUT = "20 per minute"
        self.RATE_LIMIT_REGISTER = "10 per minute;50 per hour"

        # Account lockout after repeated failures (on top of rate limiting)
        self.LOCKOUT_THRESHOLD = 5
        self.LOCKOUT_MINUTES = 5

        self.LOG_DIR = os.environ.get("LOG_DIR", "/data/logs")
        self.MAX_CONTENT_LENGTH = 64 * 1024  # 64 KB is plenty for any request here
        self.MAX_FORM_MEMORY_SIZE = 64 * 1024
        self.MAX_FORM_PARTS = 100
