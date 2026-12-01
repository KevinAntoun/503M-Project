import re

from sqlalchemy import or_, update

from ..audit import audit
from ..extensions import db
from ..models import PRODUCT_DRAFT, PRODUCT_PUBLISHED, CheckoutReservation, Product, User
from ..money import MoneyError, parse_amount_to_cents
from .errors import ServiceError
from .pagination import parse_cursor

MAX_STOCK = 100_000
CATALOG_PAGE_SIZE = 50
NAME_RE = re.compile(r"^[^\x00-\x1f]{2,120}$")


def parse_stock(raw) -> int:
    text = str(raw).strip()
    if not re.fullmatch(r"\d{1,6}", text):
        raise ServiceError("Stock must be a whole number between 0 and 100000.")
    value = int(text)
    if value > MAX_STOCK:
        raise ServiceError("Stock must be a whole number between 0 and 100000.")
    return value


def _validate_fields(name, description, price, stock):
    if not isinstance(name, str) or not NAME_RE.match(name.strip()):
        raise ServiceError("Name must be 2 to 120 characters.")
    description = (description or "").strip()
    if len(description) > 2000:
        raise ServiceError("Description is too long (max 2000 characters).")
    try:
        price_cents = parse_amount_to_cents(price)
    except MoneyError as exc:
        raise ServiceError(str(exc)) from exc
    return name.strip(), description, price_cents, parse_stock(stock)


def requested_status(raw) -> str:
    return PRODUCT_PUBLISHED if raw == PRODUCT_PUBLISHED else PRODUCT_DRAFT


def create_product(seller, name, description, price, stock, status) -> Product:
    # P2 for the requested status has already been checked by the policy module.
    name, description, price_cents, stock = _validate_fields(name, description, price, stock)
    product = Product(seller_id=seller.id, name=name, description=description, price_cents=price_cents,
                      stock=stock, status=requested_status(status))
    db.session.add(product)
    db.session.commit()
    audit("product.created", product_id=product.id, seller_id=seller.id, status=product.status)
    return product


def update_product(product: Product, name, description, price, stock, revision) -> Product:
    stale = "This product changed while you were editing it. Reload it before saving."
    if revision != product.updated_at.isoformat():
        raise ServiceError(stale, 409)
    name, description, price_cents, stock = _validate_fields(name, description, price, stock)
    if stock != product.stock and CheckoutReservation.query.filter_by(product_id=product.id).first():
        raise ServiceError("Stock can be edited after the pending payment is verified.", 409)
    result = db.session.execute(
        update(Product)
        .where(Product.id == product.id, Product.updated_at == product.updated_at)
        .values(name=name, description=description, price_cents=price_cents, stock=stock)
    )
    if result.rowcount != 1:
        db.session.rollback()
        raise ServiceError(stale, 409)
    db.session.commit()
    audit("product.updated", product_id=product.id, seller_id=product.seller_id)
    return product


def set_status(product: Product, status: str) -> Product:
    product.status = status
    db.session.commit()
    audit("product.status_changed", product_id=product.id, status=status)
    return product


def search_published(query: str | None, after: str | None = None) -> tuple[list[Product], int | None]:
    # Only Published products of active (not suspended) sellers are public.
    q = Product.query.join(User, Product.seller_id == User.id).filter(
        Product.status == PRODUCT_PUBLISHED, User.status == "active")
    cursor = parse_cursor(after)
    if cursor is not None:
        q = q.filter(Product.id > cursor)
    if query:
        term = query.strip()[:80]
        # ORM parameters -> no SQL injection. Escape LIKE wildcards too.
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        q = q.filter(or_(Product.name.ilike(pattern, escape="\\"), Product.description.ilike(pattern, escape="\\")))
    rows = q.order_by(Product.id).limit(CATALOG_PAGE_SIZE + 1).all()
    page = rows[:CATALOG_PAGE_SIZE]
    return page, page[-1].id if len(rows) > CATALOG_PAGE_SIZE else None


def get_published_or_404(product_id: int) -> Product:
    product = db.session.get(Product, product_id)
    if product is None or product.status != PRODUCT_PUBLISHED or product.seller.status != "active":
        raise ServiceError("Product not found.", 404)
    return product


def product_to_dict(p: Product, include_private=False) -> dict:
    data = {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "price_cents": p.price_cents,
        "price": f"{p.price_cents // 100}.{p.price_cents % 100:02d}",
        "stock": p.stock,
        "seller_id": p.seller_id,
        "store_name": p.seller.seller_profile.store_name if p.seller and p.seller.seller_profile else None,
    }
    if include_private:
        data["status"] = p.status
    return data
