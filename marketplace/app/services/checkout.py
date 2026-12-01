"""Checkout: price calculation, coupon, stock, payment. All server-side.

What the client may send:   product IDs, quantities, shipping address,
                            optional coupon code, test card label,
                            idempotency key.
Everything else (prices, discounts, totals) comes from the database.

Atomicity (see `checkout`):
  BEGIN (write lock on SQLite)          <- one checkout at a time
    SAVEPOINT
      UPDATE product SET stock = stock - q WHERE id = ? AND stock >= q
      UPDATE coupon  SET used_count = used_count + 1 WHERE used_count < max_uses ...
      INSERT coupon_redemption (UNIQUE coupon_id, buyer_id)
      -> call gateway, verify signed answer
    approved & verified : RELEASE SAVEPOINT, insert Paid order, COMMIT
    otherwise           : ROLLBACK TO SAVEPOINT (stock/coupon untouched),
                          insert Failed order, COMMIT
"""
import hashlib
import json
import re
from dataclasses import dataclass, field

from flask import current_app
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from .. import gateway_client
from ..audit import audit
from ..extensions import db
from ..models import (ORDER_FAILED, ORDER_PAID, PRODUCT_PUBLISHED, Coupon, CouponRedemption, Order, OrderItem,
                      Payment, Product, User, utcnow)
from ..money import format_cents
from .coupons import discount_for, find_usable_coupon, normalize_code
from .errors import ServiceError
from .products import MAX_STOCK

MAX_LINES = 20
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
CARD_RE = re.compile(r"^[A-Z0-9\-]{1,32}$")
CURRENCY = "USD"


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
    if not isinstance(card_label, str) or not CARD_RE.match(card_label.strip()):
        raise ServiceError("Card label is invalid. Use TEST-APPROVE or TEST-DECLINE.")
    return CheckoutRequest(items=items, shipping_address=address, coupon_code=normalize_code(coupon_code),
                           card_label=card_label.strip(), idempotency_key=parse_idempotency_key(idempotency_key))


def parse_idempotency_key(raw: str | None) -> str:
    if not isinstance(raw, str) or not UUID_RE.fullmatch(raw.strip()):
        raise ServiceError("Missing or invalid idempotency key. Reload the checkout page.")
    return raw.strip().lower()


def load_products_for_policy(product_ids: list) -> list[Product]:
    """Used by the policy decorator (P3): seller IDs are read from the DB."""
    ids = []
    for raw in product_ids or []:
        text = str(raw).strip()
        if re.fullmatch(r"\d{1,9}", text):
            ids.append(int(text))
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

def _record_order(buyer, req, quote, status, charge_id, failure_reason, coupon_applied) -> Order:
    order = Order(
        buyer_id=buyer.id, seller_id=quote.seller_id, status=status,
        subtotal_cents=quote.subtotal_cents, discount_cents=quote.discount_cents, total_cents=quote.total_cents,
        currency=CURRENCY, coupon_id=quote.coupon.id if (quote.coupon and coupon_applied) else None,
        shipping_address=req.shipping_address, idempotency_key=req.idempotency_key,
        request_fingerprint=req.fingerprint, charge_id=charge_id, failure_reason=failure_reason,
    )
    for ln in quote.lines:
        order.items.append(OrderItem(product_id=ln.product.id, product_name=ln.product.name,
                                     unit_price_cents=ln.product.price_cents, quantity=ln.quantity,
                                     line_total_cents=ln.line_total))
    db.session.add(order)
    db.session.flush()
    return order


def _charge_id_already_used(charge_id: str) -> bool:
    return (Order.query.filter_by(charge_id=charge_id).first() is not None
            or Payment.query.filter_by(charge_id=charge_id).first() is not None)


def checkout(buyer: User, req: CheckoutRequest, quoted_fingerprint: str | None = None) -> tuple[Order, bool]:
    """Returns (order, replayed). replayed=True when the idempotency key was
    already used for the very same request (no second charge)."""
    existing = Order.query.filter_by(buyer_id=buyer.id, idempotency_key=req.idempotency_key).first()
    if existing is not None:
        if existing.request_fingerprint != req.fingerprint:
            audit("security.alert", kind="idempotency_key_reuse", buyer_id=buyer.id)
            raise ServiceError("This checkout was already submitted with different details.", 409)
        audit("checkout.idempotent_replay", buyer_id=buyer.id, order=existing.public_id)
        return existing, True

    quote = build_quote(buyer, req.items, req.coupon_code)
    if quoted_fingerprint is not None and quote.fingerprint() != quoted_fingerprint:
        raise ServiceError("Your cart or prices changed. Check the updated total before paying.", 409)
    now = utcnow()

    savepoint = db.session.begin_nested()
    try:
        # Reserve stock atomically. If another checkout took the last item,
        # this UPDATE matches 0 rows and we stop before charging anything.
        for ln in quote.lines:
            res = db.session.execute(
                update(Product)
                .where(Product.id == ln.product.id, Product.stock >= ln.quantity,
                       Product.status == PRODUCT_PUBLISHED, Product.updated_at == ln.product.updated_at)
                .values(stock=Product.stock - ln.quantity)
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:
                raise ServiceError(f"'{ln.product.name}' changed during checkout. Check your cart again.", 409)
        if quote.coupon is not None:
            res = db.session.execute(
                update(Coupon)
                .where(Coupon.id == quote.coupon.id, Coupon.used_count < Coupon.max_uses,
                       Coupon.valid_from <= now, Coupon.valid_until >= now)
                .values(used_count=Coupon.used_count + 1)
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:
                raise ServiceError("This coupon cannot be applied.", 409)
            redemption = CouponRedemption(coupon_id=quote.coupon.id, buyer_id=buyer.id)
            db.session.add(redemption)
            try:
                db.session.flush()  # UNIQUE(coupon_id, buyer_id) -> once per buyer
            except IntegrityError as exc:
                raise ServiceError("This coupon cannot be applied.", 409) from exc
        else:
            redemption = None
    except ServiceError:
        savepoint.rollback()
        db.session.rollback()
        raise

    gateway_key = f"mkt-{buyer.id}-{req.idempotency_key}"
    result = gateway_client.charge(req.card_label, quote.total_cents, CURRENCY, gateway_key)

    if result.charge_id is not None and _charge_id_already_used(result.charge_id):
        audit("security.alert", kind="charge_id_reuse", buyer_id=buyer.id, charge_id=result.charge_id)
        result = gateway_client.ChargeResult(False, True, None, "Rejected", "charge id already used")

    try:
        if result.approved:
            savepoint.commit()  # keep the stock and coupon changes
            order = _record_order(buyer, req, quote, ORDER_PAID, result.charge_id, None, True)
            if redemption is not None:
                redemption.order_id = order.id
            db.session.add(Payment(order_id=order.id, charge_id=result.charge_id, status="Approved",
                                   amount_cents=quote.total_cents, currency=CURRENCY, signature_valid=True,
                                   detail=result.detail))
        else:
            savepoint.rollback()  # stock and coupon are unchanged
            charge_id = result.charge_id if result.status == "Declined" else None
            order = _record_order(buyer, req, quote, ORDER_FAILED, charge_id, result.detail[:120], False)
            db.session.add(Payment(order_id=order.id, charge_id=charge_id, status=result.status,
                                   amount_cents=quote.total_cents, currency=CURRENCY,
                                   signature_valid=result.verified, detail=result.detail))
            if not result.verified or result.status == "Rejected":
                audit("security.alert", kind="gateway_response_rejected", buyer_id=buyer.id, detail=result.detail)
        db.session.commit()
    except IntegrityError:
        # Concurrent duplicate submit with the same idempotency key (other DBs).
        db.session.rollback()
        existing = Order.query.filter_by(buyer_id=buyer.id, idempotency_key=req.idempotency_key).first()
        if existing is not None:
            return existing, True
        raise

    audit("payment.charge", order=order.public_id, status=result.status, amount_cents=quote.total_cents,
          currency=CURRENCY, charge_id=order.charge_id, verified=result.verified, detail=result.detail)
    audit("order.state_change", order=order.public_id, from_state="Checkout", to_state=order.status,
          trigger=f"gateway.{result.status.lower()}", buyer_id=buyer.id)
    current_app.logger.debug("checkout finished %s", order.public_id)
    return order, False
