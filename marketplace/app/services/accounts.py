"""Registration, login, passwords, seller applications, admin account actions."""
import hashlib
import re
import secrets
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from email_validator import EmailNotValidError, validate_email
from flask import current_app

from ..audit import audit
from ..extensions import db
from ..models import (ROLE_BUYER, ROLE_SELLER, SELLER_UNVERIFIED, SELLER_VERIFIED, ApiToken, SellerProfile, User,
                      utcnow)
from .errors import ServiceError

ph = PasswordHasher()  # Argon2id with library defaults (memory-hard)
_DUMMY_HASH = ph.hash("dummy-password-for-timing")
PHONE_RE = re.compile(r"^\+?[0-9][0-9 \-]{6,19}$")
NAME_RE = re.compile(r"^[^\x00-\x1f<>]{2,120}$")
STORE_RE = re.compile(r"^[A-Za-z0-9 '&.\-]{3,80}$")
GENERIC_LOGIN_ERROR = "Invalid email or password."


def normalize_email(raw) -> str:
    if not isinstance(raw, str):
        raise ServiceError("Email is required.")
    try:
        return validate_email(raw.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise ServiceError("Please enter a valid email address.") from exc


def check_password_strength(password, email: str | None = None):
    if not isinstance(password, str) or not 10 <= len(password) <= 128:
        raise ServiceError("Password must be 10 to 128 characters long.")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        raise ServiceError("Password must contain letters and digits.")
    if email and password.lower() == email.lower():
        raise ServiceError("Password must not be your email.")


def hash_password(password: str) -> str:
    return ph.hash(password)


def register_buyer(full_name, email, phone, password) -> User:
    if not isinstance(full_name, str) or not NAME_RE.match(full_name.strip()):
        raise ServiceError("Full name must be 2 to 120 characters.")
    email = normalize_email(email)
    if not isinstance(phone, str) or not PHONE_RE.match(phone.strip()):
        raise ServiceError("Phone number looks invalid.")
    check_password_strength(password, email)
    if User.query.filter_by(email=email).first():
        # Same message shape as other failures; does not confirm the account.
        raise ServiceError("Registration failed. Check your details or try another email.")
    user = User(full_name=full_name.strip(), email=email, phone=phone.strip(), password_hash=hash_password(password))
    user.add_role(ROLE_BUYER)  # self-registration always creates a Buyer only
    db.session.add(user)
    db.session.commit()
    audit("account.register", user_id=user.id)
    return user


def authenticate(email, password) -> User:
    """Generic error for every failure (no user enumeration), constant-ish time,
    lockout after repeated failures."""
    try:
        email = normalize_email(email)
    except ServiceError:
        email = None
    user = User.query.filter_by(email=email).first() if email else None
    now = utcnow()

    if user is None:
        try:
            ph.verify(_DUMMY_HASH, str(password))  # spend the same time as a real check
        except (VerificationError, InvalidHashError):
            pass
        audit("auth.login.failure", reason="unknown_user")
        raise ServiceError(GENERIC_LOGIN_ERROR, 401)

    if user.locked_until and user.locked_until > now:
        audit("auth.login.failure", user_id=user.id, reason="locked")
        raise ServiceError("Too many failed attempts. Try again in a few minutes.", 429)

    try:
        ph.verify(user.password_hash, str(password))
        ok = True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        ok = False

    if not ok:
        user.failed_logins += 1
        if user.failed_logins >= current_app.config["LOCKOUT_THRESHOLD"]:
            user.locked_until = now + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
            user.failed_logins = 0
            audit("auth.lockout", user_id=user.id)
        db.session.commit()
        audit("auth.login.failure", user_id=user.id, reason="bad_password")
        raise ServiceError(GENERIC_LOGIN_ERROR, 401)

    if user.status != "active":
        audit("auth.login.failure", user_id=user.id, reason="suspended")
        raise ServiceError("This account is suspended.", 403)

    if ph.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    db.session.commit()
    audit("auth.login.success", user_id=user.id, roles=",".join(sorted(user.roles)))
    return user


def issue_api_token(user: User) -> tuple[str, ApiToken]:
    raw = secrets.token_urlsafe(32)
    token = ApiToken(
        user_id=user.id,
        token_hash=hashlib.sha256(raw.encode()).hexdigest(),
        session_version=user.session_version,
        expires_at=utcnow() + current_app.config["API_TOKEN_LIFETIME"],
    )
    db.session.add(token)
    db.session.commit()
    return raw, token


def revoke_all_sessions(user: User):
    """Bumping session_version kills every cookie session; tokens are deleted."""
    user.session_version += 1
    ApiToken.query.filter_by(user_id=user.id).delete()


def change_password(user: User, current_password, new_password):
    try:
        ph.verify(user.password_hash, str(current_password))
    except (VerificationError, InvalidHashError) as exc:
        audit("account.password_change_failed", user_id=user.id)
        raise ServiceError("Current password is incorrect.", 400) from exc
    check_password_strength(new_password, user.email)
    if current_password == new_password:
        raise ServiceError("New password must be different.")
    user.password_hash = hash_password(new_password)
    revoke_all_sessions(user)  # log out every other device
    db.session.commit()
    audit("account.password_changed", user_id=user.id)


def admin_change_default_credentials(user: User, current_password, new_email, new_password):
    try:
        ph.verify(user.password_hash, str(current_password))
    except (VerificationError, InvalidHashError) as exc:
        audit("admin.change_credentials_failed", user_id=user.id)
        raise ServiceError("Current password is incorrect.", 400) from exc
    new_email = normalize_email(new_email)
    if new_email == user.email:
        raise ServiceError("You must choose a new email address.")
    if User.query.filter(User.email == new_email, User.id != user.id).first():
        raise ServiceError("That email cannot be used.")
    check_password_strength(new_password, new_email)
    if current_password == new_password:
        raise ServiceError("You must choose a new password.")
    user.email = new_email
    user.password_hash = hash_password(new_password)
    user.must_change_credentials = False
    revoke_all_sessions(user)
    db.session.commit()
    audit("admin.change_default_credentials", user_id=user.id)


def apply_as_seller(user: User, store_name) -> SellerProfile:
    if user.seller_profile is not None:
        raise ServiceError("You already have a seller account.")
    if not isinstance(store_name, str) or not STORE_RE.match(store_name.strip()):
        raise ServiceError("Store name must be 3-80 letters, digits, spaces or '&.-")
    store_name = store_name.strip()
    if SellerProfile.query.filter(db.func.lower(SellerProfile.store_name) == store_name.lower()).first():
        raise ServiceError("That store name is taken.")
    user.add_role(ROLE_SELLER)  # Buyer role is kept
    profile = SellerProfile(user_id=user.id, store_name=store_name, verification=SELLER_UNVERIFIED)
    db.session.add(profile)
    db.session.commit()
    audit("seller.applied", user_id=user.id)
    return profile


# --- Admin operations --------------------------------------------------------

def verify_seller(admin: User, target: User):
    if target.seller_profile is None:
        raise ServiceError("User has not applied as a seller.", 404)
    if target.seller_profile.verification == SELLER_VERIFIED:
        raise ServiceError("Seller is already verified.", 409)
    target.seller_profile.verification = SELLER_VERIFIED
    target.seller_profile.verified_at = utcnow()
    target.seller_profile.verified_by = admin.id
    db.session.commit()
    audit("admin.verify_seller", admin_id=admin.id, target_user_id=target.id)


def suspend_user(admin: User, target: User):
    if target.status == "suspended":
        raise ServiceError("Account is already suspended.", 409)
    target.status = "suspended"
    revoke_all_sessions(target)  # existing sessions stop working immediately
    db.session.commit()
    audit("admin.suspend_account", admin_id=admin.id, target_user_id=target.id)


def reactivate_user(admin: User, target: User):
    if target.status == "active":
        raise ServiceError("Account is already active.", 409)
    target.status = "active"
    target.failed_logins = 0
    target.locked_until = None
    db.session.commit()
    audit("admin.reactivate_account", admin_id=admin.id, target_user_id=target.id)


def user_to_dict(u: User) -> dict:
    return {
        "id": u.id,
        "full_name": u.full_name,
        "email": u.email,
        "phone": u.phone,
        "roles": sorted(u.roles),
        "status": u.status,
        "seller": (
            {"store_name": u.seller_profile.store_name, "verification": u.seller_profile.verification}
            if u.seller_profile
            else None
        ),
        "must_change_credentials": u.must_change_credentials,
    }
