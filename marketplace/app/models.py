"""Database models. Money columns are Integer cents (never Float)."""
import uuid
from datetime import datetime, timezone

from flask_login import UserMixin
from sqlalchemy import CheckConstraint, UniqueConstraint

from .extensions import db

ROLE_BUYER = "buyer"
ROLE_SELLER = "seller"
ROLE_FINANCE = "finance"
ROLE_ADMIN = "admin"
ALL_ROLES = {ROLE_BUYER, ROLE_SELLER, ROLE_FINANCE, ROLE_ADMIN}
STAFF_ROLES = {ROLE_FINANCE, ROLE_ADMIN}
CUSTOMER_ROLES = {ROLE_BUYER, ROLE_SELLER}

ORDER_PAID = "Paid"
ORDER_FAILED = "Failed"
ORDER_SHIPPED = "Shipped"
ORDER_DELIVERED = "Delivered"

PRODUCT_DRAFT = "Draft"
PRODUCT_PUBLISHED = "Published"

SELLER_UNVERIFIED = "Unverified"
SELLER_VERIFIED = "Verified"


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RoleConflictError(ValueError):
    pass


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), nullable=False, unique=True, index=True)
    phone = db.Column(db.String(32), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="active")  # active | suspended
    # Bumped on suspend / password change -> every old session and token dies.
    session_version = db.Column(db.Integer, nullable=False, default=1)
    must_change_credentials = db.Column(db.Boolean, nullable=False, default=False)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    roles_rel = db.relationship("UserRole", backref="user", cascade="all, delete-orphan", lazy="selectin")
    seller_profile = db.relationship("SellerProfile", uselist=False, backref="user", lazy="selectin",
                                     foreign_keys="SellerProfile.user_id")

    __table_args__ = (CheckConstraint("status IN ('active','suspended')", name="ck_user_status"),)

    @property
    def roles(self) -> set[str]:
        return {r.role for r in self.roles_rel}

    def has_role(self, role: str) -> bool:
        return role in self.roles

    @property
    def is_active(self) -> bool:  # Flask-Login uses this
        return self.status == "active"

    def get_id(self) -> str:
        # The session stores "<id>:<session_version>". When the version in the
        # DB changes (suspension, password change) old sessions stop matching.
        return f"{self.id}:{self.session_version}"

    def add_role(self, role: str):
        """Separation of duties: staff roles can never be mixed with Buyer/Seller."""
        if role not in ALL_ROLES:
            raise RoleConflictError("Unknown role")
        current = self.roles
        if role in current:
            return
        if role in STAFF_ROLES and current:
            raise RoleConflictError("Staff accounts cannot hold any other role")
        if role in CUSTOMER_ROLES and current & STAFF_ROLES:
            raise RoleConflictError("Admin/Finance accounts cannot be Buyers or Sellers")
        self.roles_rel.append(UserRole(role=role))

    @property
    def seller_verification(self) -> str | None:
        return self.seller_profile.verification if self.seller_profile else None


class UserRole(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    role = db.Column(db.String(16), nullable=False)
    __table_args__ = (
        UniqueConstraint("user_id", "role", name="uq_user_role"),
        CheckConstraint("role IN ('buyer','seller','finance','admin')", name="ck_role_name"),
    )


class SellerProfile(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    store_name = db.Column(db.String(80), nullable=False, unique=True)
    verification = db.Column(db.String(16), nullable=False, default=SELLER_UNVERIFIED)
    verified_at = db.Column(db.DateTime, nullable=True)
    verified_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    __table_args__ = (
        CheckConstraint("verification IN ('Unverified','Verified')", name="ck_seller_verification"),
    )


class ApiToken(db.Model):
    """Bearer tokens for the JSON API. Only the SHA-256 hash is stored."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    session_version = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)


class WebSession(db.Model):
    """Server-side record that lets logout revoke an individual browser session."""
    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.String(2000), nullable=False, default="")
    price_cents = db.Column(db.Integer, nullable=False)
    stock = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(16), nullable=False, default=PRODUCT_DRAFT)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    seller = db.relationship("User", lazy="joined")

    __table_args__ = (
        CheckConstraint("price_cents > 0", name="ck_product_price_positive"),
        CheckConstraint("stock >= 0", name="ck_product_stock_nonneg"),
        CheckConstraint("status IN ('Draft','Published')", name="ck_product_status"),
    )


class Coupon(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(32), nullable=False, unique=True, index=True)
    type = db.Column(db.String(16), nullable=False)  # percentage | fixed
    percent_bp = db.Column(db.Integer, nullable=True)  # basis points, 1000 = 10%
    amount_cents = db.Column(db.Integer, nullable=True)
    valid_from = db.Column(db.DateTime, nullable=False)
    valid_until = db.Column(db.DateTime, nullable=False)
    max_uses = db.Column(db.Integer, nullable=False)
    used_count = db.Column(db.Integer, nullable=False, default=0)
    created_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint("type IN ('percentage','fixed')", name="ck_coupon_type"),
        CheckConstraint(
            "(type = 'percentage' AND percent_bp BETWEEN 1 AND 10000 AND amount_cents IS NULL) OR "
            "(type = 'fixed' AND amount_cents > 0 AND percent_bp IS NULL)",
            name="ck_coupon_value",
        ),
        CheckConstraint("max_uses >= 1", name="ck_coupon_max_uses"),
        CheckConstraint("used_count >= 0 AND used_count <= max_uses", name="ck_coupon_used"),
        CheckConstraint("valid_from < valid_until", name="ck_coupon_dates"),
    )


class CouponRedemption(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    coupon_id = db.Column(db.Integer, db.ForeignKey("coupon.id"), nullable=False)
    buyer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # "Each buyer can use a coupon only once" enforced by the database itself.
    __table_args__ = (UniqueConstraint("coupon_id", "buyer_id", name="uq_coupon_once_per_buyer"),)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    # Random public identifier used in URLs (no guessable sequential IDs).
    public_id = db.Column(db.String(36), nullable=False, unique=True, default=lambda: str(uuid.uuid4()))
    buyer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False)
    subtotal_cents = db.Column(db.Integer, nullable=False)
    discount_cents = db.Column(db.Integer, nullable=False, default=0)
    total_cents = db.Column(db.Integer, nullable=False)
    currency = db.Column(db.String(3), nullable=False, default="USD")
    coupon_id = db.Column(db.Integer, db.ForeignKey("coupon.id"), nullable=True)
    shipping_address = db.Column(db.String(300), nullable=False)
    idempotency_key = db.Column(db.String(64), nullable=False)
    request_fingerprint = db.Column(db.String(64), nullable=False)
    # A charge ID can be attached to one order only (UNIQUE).
    charge_id = db.Column(db.String(64), nullable=True, unique=True)
    tracking_number = db.Column(db.String(40), nullable=True)
    failure_reason = db.Column(db.String(120), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    items = db.relationship("OrderItem", backref="order", cascade="all, delete-orphan", lazy="selectin")
    buyer = db.relationship("User", foreign_keys=[buyer_id])
    seller = db.relationship("User", foreign_keys=[seller_id])
    coupon = db.relationship("Coupon")

    __table_args__ = (
        UniqueConstraint("buyer_id", "idempotency_key", name="uq_order_idempotency"),
        CheckConstraint("status IN ('Paid','Failed','Shipped','Delivered')", name="ck_order_status"),
        CheckConstraint("subtotal_cents >= 0 AND discount_cents >= 0 AND total_cents >= 0", name="ck_order_amounts"),
        CheckConstraint("discount_cents <= subtotal_cents", name="ck_order_discount_cap"),
        CheckConstraint("total_cents = subtotal_cents - discount_cents", name="ck_order_total"),
        CheckConstraint("buyer_id <> seller_id", name="ck_order_no_self_dealing"),
    )


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    product_name = db.Column(db.String(120), nullable=False)
    unit_price_cents = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    line_total_cents = db.Column(db.Integer, nullable=False)
    __table_args__ = (
        CheckConstraint("quantity > 0", name="ck_item_qty"),
        CheckConstraint("unit_price_cents > 0", name="ck_item_price"),
        CheckConstraint("line_total_cents = unit_price_cents * quantity", name="ck_item_line_total"),
    )


class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False, index=True)
    charge_id = db.Column(db.String(64), nullable=True, unique=True)
    status = db.Column(db.String(16), nullable=False)  # Approved | Declined | Rejected
    amount_cents = db.Column(db.Integer, nullable=False)
    currency = db.Column(db.String(3), nullable=False)
    signature_valid = db.Column(db.Boolean, nullable=False, default=False)
    detail = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    order = db.relationship("Order", backref="payments")
    __table_args__ = (
        CheckConstraint("status IN ('Approved','Declined','Rejected')", name="ck_payment_status"),
        CheckConstraint("amount_cents >= 0", name="ck_payment_amount"),
    )


class CheckoutAttempt(db.Model):
    """Durable payment instruction and reservations awaiting a verified result."""
    public_id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    buyer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, unique=True)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    coupon_id = db.Column(db.Integer, db.ForeignKey("coupon.id"))
    idempotency_key = db.Column(db.String(64), nullable=False)
    request_fingerprint = db.Column(db.String(64), nullable=False)
    shipping_address = db.Column(db.String(300), nullable=False)
    card_label = db.Column(db.String(32), nullable=False)
    merchant_id = db.Column(db.String(128), nullable=False)
    currency = db.Column(db.String(3), nullable=False)
    subtotal_cents = db.Column(db.Integer, nullable=False)
    discount_cents = db.Column(db.Integer, nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    next_retry_at = db.Column(db.DateTime, nullable=False, index=True)
    last_issue = db.Column(db.String(120))
    lines = db.relationship("CheckoutReservation", cascade="all, delete-orphan", lazy="selectin")


class CheckoutReservation(db.Model):
    attempt_id = db.Column(db.String(36), db.ForeignKey("checkout_attempt.public_id"), primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), primary_key=True, index=True)
    product_name = db.Column(db.String(120), nullable=False)
    unit_price_cents = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    line_total_cents = db.Column(db.Integer, nullable=False)


class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    record = db.Column(db.Text, nullable=False)
