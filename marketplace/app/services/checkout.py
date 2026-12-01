"""Checkout: price calculation, coupon, stock, payment. All server-side.

What the client may send:   product IDs, quantities, shipping address,
                            optional coupon code, test card label,
                            idempotency key.
Everything else (prices, discounts, totals) comes from the database.

Persist the reservation and exact payment instruction before contacting the
gateway. A second transaction records a verified result and either keeps or
releases the reservation. Retries use the same gateway key and instruction.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import timedelta

from flask import current_app
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .. import gateway_client
from ..audit import audit, commit_with_audit
from ..extensions import db
from ..models import (ORDER_FAILED, ORDER_PAID, PRODUCT_PUBLISHED, CheckoutAttempt, CheckoutReservation, Coupon,
                      CouponRedemption, Order, OrderItem, Payment, Product, User, utcnow)
from ..money import format_cents
from .coupons import discount_for, find_usable_coupon, normalize_code
from .errors import ServiceError
from .products import MAX_STOCK

MAX_LINES = 20
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SIMULATOR_LABELS = {"TEST-APPROVE", "TEST-DECLINE"}
CURRENCY = "USD"
RETRY_DELAY = timedelta(seconds=30)


@dataclass
class CheckoutRequest:
    items: list[tuple[int, int]]
    shipping_address: str
    coupon_code: str | None
    card_label: str
    idempotency_key: str

    @property
    def fingerprint(self) -> str:
        canonical = json.dumps({
            "items": sorted(self.items),
            "address": self.shipping_address,
            "coupon": self.coupon_code,
            "card": self.card_label,
        }, sort_keys=True)
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class QuoteLine:
    product: Product
    quantity: int

    @property
    def line_total(self) -> int:
        return self.product.price_cents * self.quantity


@dataclass
class Quote:
    lines: list[QuoteLine]
    seller_id: int
    subtotal_cents: int
    discount_cents: int
    total_cents: int
    coupon: Coupon | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        def money(c):
            return f"{c // 100}.{c % 100:02d}"
        return {
            "lines": [{"product_id": ln.product.id, "name": ln.product.name, "quantity": ln.quantity,
                       "unit_price": money(ln.product.price_cents), "line_total": money(ln.line_total)}
                      for ln in self.lines],
            "subtotal": money(self.subtotal_cents),
            "discount": money(self.discount_cents),
            "total": money(self.total_cents),
            "coupon": self.coupon.code if self.coupon else None,
            "currency": CURRENCY,
        }

    def fingerprint(self) -> str:
        snapshot = self.to_dict()
        snapshot["lines"].sort(key=lambda line: line["product_id"])
        return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


# --- input parsing -----------------------------------------------------------

def _positive_int(raw, what: str, maximum: int) -> int:
    # Only plain digits: rejects "-1", "1.5", "1e3", " 0x10", True, None ...
    if isinstance(raw, bool):
        raise ServiceError(f"{what} must be a positive whole number.")
    text = str(raw).strip()
    if not re.fullmatch(r"\d{1,9}", text):
        raise ServiceError(f"{what} must be a positive whole number.")
    value = int(text)
    if value < 1 or value > maximum:
        raise ServiceError(f"{what} must be between 1 and {maximum}.")
    return value


def parse_items(product_ids: list, quantities: list) -> list[tuple[int, int]]:
    if not isinstance(product_ids, list) or not isinstance(quantities, list):
        raise ServiceError("Cart is malformed.")
    if not product_ids or len(product_ids) != len(quantities):
        raise ServiceError("Your cart is empty or malformed.")
    if len(product_ids) > MAX_LINES:
        raise ServiceError(f"At most {MAX_LINES} different products per order.")
    items, seen = [], set()
    for pid_raw, qty_raw in zip(product_ids, quantities):
        pid = _positive_int(pid_raw, "Product ID", 2_000_000_000)
        qty = _positive_int(qty_raw, "Quantity", MAX_STOCK)
        if pid in seen:
            raise ServiceError("Each product may appear only once in the cart.")
        seen.add(pid)
        items.append((pid, qty))
    return items


def parse_checkout_request(product_ids, quantities, shipping_address, coupon_code, card_label,
                           idempotency_key) -> CheckoutRequest:
    items = parse_items(product_ids, quantities)
    if not isinstance(shipping_address, str):
        raise ServiceError("Shipping address is required.")
    address = " ".join(shipping_address.split())
    if not 5 <= len(address) <= 300 or any(not ch.isprintable() for ch in address):
        raise ServiceError("Shipping address must be 5 to 300 characters.")
    if not isinstance(card_label, str) or card_label.strip() not in SIMULATOR_LABELS:
        raise ServiceError("Card label is invalid. Use TEST-APPROVE or TEST-DECLINE.")
    return CheckoutRequest(items=items, shipping_address=address, coupon_code=normalize_code(coupon_code),
                           card_label=card_label.strip(), idempotency_key=parse_idempotency_key(idempotency_key))


def parse_idempotency_key(raw: str | None) -> str:
    if not isinstance(raw, str) or not UUID_RE.fullmatch(raw.strip()):
        raise ServiceError("Missing or invalid idempotency key. Reload the checkout page.")
    return raw.strip().lower()


def load_products_for_policy(product_ids: list) -> list[Product]:
    """Used by the policy decorator (P3): seller IDs are read from the DB."""
    if not product_ids or len(product_ids) > MAX_LINES:
        return []  # The route returns its normal cart validation error.
    ids = set()
    for raw in product_ids:
        text = str(raw).strip()
        if re.fullmatch(r"\d{1,9}", text):
            ids.add(int(text))
    if not ids:
        return []
    return Product.query.filter(Product.id.in_(ids)).all()


# --- quote -------------------------------------------------------------------

def build_quote(buyer: User, items: list[tuple[int, int]], coupon_code: str | None) -> Quote:
    ids = [pid for pid, _ in items]
    products = {p.id: p for p in Product.query.filter(Product.id.in_(ids)).all()}
    lines = []
    for pid, qty in items:
        product = products.get(pid)
        if product is None or product.status != PRODUCT_PUBLISHED or product.seller.status != "active":
            raise ServiceError("One or more products are not available.", 404)
        if product.seller_id == buyer.id:  # P3 again, at the business layer
            raise ServiceError("You cannot buy your own products.", 403)
        if qty > product.stock:
            raise ServiceError(f"Only {product.stock} left of '{product.name}'.", 409)
        lines.append(QuoteLine(product, qty))
    sellers = {ln.product.seller_id for ln in lines}
    if len(sellers) != 1:
        raise ServiceError("All products in an order must come from one seller.")
    subtotal = sum(ln.line_total for ln in lines)
    coupon, discount = None, 0
    if coupon_code:
        coupon = find_usable_coupon(coupon_code, buyer.id)
        discount = discount_for(coupon, subtotal)
    total = subtotal - discount
    if subtotal <= 0 or total < 0:
        raise ServiceError("Invalid order total.")
    if total > gateway_client.MAX_CHARGE_CENTS:
        raise ServiceError(f"The total exceeds the payment limit of {format_cents(gateway_client.MAX_CHARGE_CENTS)}.")
    return Quote(lines=lines, seller_id=sellers.pop(), subtotal_cents=subtotal, discount_cents=discount,
                 total_cents=total, coupon=coupon)


# --- checkout ----------------------------------------------------------------

def _reserve(buyer: User, req: CheckoutRequest, quote: Quote) -> CheckoutAttempt:
    now = utcnow()
    attempt = CheckoutAttempt(
        buyer_id=buyer.id, seller_id=quote.seller_id, coupon_id=quote.coupon.id if quote.coupon else None,
        idempotency_key=req.idempotency_key, request_fingerprint=req.fingerprint,
        shipping_address=req.shipping_address, card_label=req.card_label,
        merchant_id=current_app.config["GATEWAY_MERCHANT_ID"], currency=CURRENCY,
        subtotal_cents=quote.subtotal_cents, discount_cents=quote.discount_cents, total_cents=quote.total_cents,
        next_retry_at=now + RETRY_DELAY,
    )
    for line in quote.lines:
        product = line.product
        updated = db.session.execute(
            update(Product)
            .where(Product.id == product.id, Product.stock >= line.quantity,
                   Product.status == PRODUCT_PUBLISHED, Product.updated_at == product.updated_at)
            .values(stock=Product.stock - line.quantity)
            .execution_options(synchronize_session=False)
        )
        if updated.rowcount != 1:
            raise ServiceError(f"'{product.name}' changed during checkout. Check your cart again.", 409)
        attempt.lines.append(CheckoutReservation(
            product_id=product.id, product_name=product.name, unit_price_cents=product.price_cents,
            quantity=line.quantity, line_total_cents=line.line_total,
        ))
    if attempt.coupon_id is not None:
        updated = db.session.execute(
            update(Coupon)
            .where(Coupon.id == attempt.coupon_id, Coupon.used_count < Coupon.max_uses,
                   Coupon.valid_from <= now, Coupon.valid_until >= now)
            .values(used_count=Coupon.used_count + 1)
            .execution_options(synchronize_session=False)
        )
        if updated.rowcount != 1:
            raise ServiceError("This coupon cannot be applied.", 409)
        db.session.add(CouponRedemption(coupon_id=attempt.coupon_id, buyer_id=buyer.id))
    db.session.add(attempt)
    db.session.flush()
    return attempt


def _record_order(attempt: CheckoutAttempt, result: gateway_client.ChargeResult) -> Order:
    paid = result.approved
    order = Order(
        public_id=attempt.public_id, buyer_id=attempt.buyer_id, seller_id=attempt.seller_id,
        status=ORDER_PAID if paid else ORDER_FAILED, subtotal_cents=attempt.subtotal_cents,
        discount_cents=attempt.discount_cents, total_cents=attempt.total_cents, currency=attempt.currency,
        coupon_id=attempt.coupon_id if paid else None, shipping_address=attempt.shipping_address,
        idempotency_key=attempt.idempotency_key, request_fingerprint=attempt.request_fingerprint,
        charge_id=result.charge_id, failure_reason=None if paid else result.detail[:120],
    )
    for line in attempt.lines:
        order.items.append(OrderItem(product_id=line.product_id, product_name=line.product_name,
                                     unit_price_cents=line.unit_price_cents, quantity=line.quantity,
                                     line_total_cents=line.line_total_cents))
        if not paid:
            db.session.execute(update(Product).where(Product.id == line.product_id)
                               .values(stock=Product.stock + line.quantity))
    db.session.add(order)
    db.session.flush()
    if attempt.coupon_id is not None:
        redemption = CouponRedemption.query.filter_by(coupon_id=attempt.coupon_id, buyer_id=attempt.buyer_id).one()
        if paid:
            redemption.order_id = order.id
        else:
            db.session.execute(update(Coupon).where(Coupon.id == attempt.coupon_id)
                               .values(used_count=Coupon.used_count - 1))
            db.session.delete(redemption)
    db.session.add(Payment(order_id=order.id, charge_id=result.charge_id, status=result.status,
                           amount_cents=order.total_cents, currency=order.currency,
                           signature_valid=result.verified, detail=result.detail))
    db.session.delete(attempt)
    commit_with_audit(
        ("payment.charge", dict(order=order.public_id, status=result.status, amount_cents=order.total_cents,
                                currency=order.currency, charge_id=result.charge_id, verified=result.verified,
                                detail=result.detail)),
        ("order.state_change", dict(order=order.public_id, from_state="Checkout", to_state=order.status,
                                    trigger=f"gateway.{result.status.lower()}", buyer_id=order.buyer_id)),
    )
    return order


def resolve_attempt(attempt_id: str) -> Order | CheckoutAttempt:
    attempt = db.session.get(CheckoutAttempt, attempt_id)
    if attempt is None:
        return Order.query.filter_by(public_id=attempt_id).one()
    charge_args = (attempt.card_label, attempt.total_cents, attempt.currency,
                   f"mkt-{attempt.buyer_id}-{attempt.idempotency_key}", attempt.merchant_id)
    db.session.commit()  # No marketplace transaction spans network I/O.
    result = gateway_client.charge(*charge_args)

    attempt = db.session.get(CheckoutAttempt, attempt_id, with_for_update=True)
    if attempt is None:  # Another request or the worker has already finalized this attempt.
        return Order.query.filter_by(public_id=attempt_id).one()
    if result.status == "Rejected":
        changed = attempt.last_issue != result.detail
        attempt.last_issue = result.detail
        attempt.next_retry_at = utcnow() + RETRY_DELAY
        if changed:
            commit_with_audit(("security.alert", dict(kind="gateway_response_rejected", attempt=attempt.public_id,
                                                      buyer_id=attempt.buyer_id, detail=result.detail)))
        else:
            db.session.commit()
        return attempt
    if (Order.query.filter_by(charge_id=result.charge_id).first() is not None
            or Payment.query.filter_by(charge_id=result.charge_id).first() is not None):
        audit("security.alert", kind="charge_id_reuse", buyer_id=attempt.buyer_id, charge_id=result.charge_id)
        result = gateway_client.ChargeResult(False, True, None, "Rejected", "charge id already used")
    return _record_order(attempt, result)


def checkout(buyer: User, req: CheckoutRequest, quoted_fingerprint: str | None = None
             ) -> tuple[Order | CheckoutAttempt, bool]:
    existing = Order.query.filter_by(buyer_id=buyer.id, idempotency_key=req.idempotency_key).first()
    if existing is not None:
        if existing.request_fingerprint != req.fingerprint:
            audit("security.alert", kind="idempotency_key_reuse", buyer_id=buyer.id)
            raise ServiceError("This checkout was already submitted with different details.", 409)
        audit("checkout.idempotent_replay", buyer_id=buyer.id, order=existing.public_id)
        return existing, True

    pending = CheckoutAttempt.query.filter_by(buyer_id=buyer.id).first()
    if pending is not None:
        if pending.idempotency_key != req.idempotency_key or pending.request_fingerprint != req.fingerprint:
            raise ServiceError("Your previous checkout is still being verified.", 409)
        return pending, True

    quote = build_quote(buyer, req.items, req.coupon_code)
    if quoted_fingerprint is not None and quote.fingerprint() != quoted_fingerprint:
        raise ServiceError("Your cart or prices changed. Check the updated total before paying.", 409)
    try:
        attempt = _reserve(buyer, req, quote)
        attempt_id = attempt.public_id
        commit_with_audit(("checkout.reserved", dict(attempt=attempt_id, buyer_id=buyer.id,
                                                      amount_cents=attempt.total_cents, currency=attempt.currency)))
    except (IntegrityError, ServiceError):
        db.session.rollback()
        raise
    return resolve_attempt(attempt_id), False


def recover_pending(app):
    with app.app_context(), db.engine.connect().execution_options(mvm_read_only=True) as conn:
        due = conn.scalars(select(CheckoutAttempt.public_id).where(CheckoutAttempt.next_retry_at <= utcnow())
                           .order_by(CheckoutAttempt.next_retry_at).limit(10)).all()
    for attempt_id in due:
        with app.app_context():
            try:
                resolve_attempt(attempt_id)
            except Exception as exc:
                db.session.rollback()
                audit("checkout.recovery_error", attempt=attempt_id, kind=type(exc).__name__)
