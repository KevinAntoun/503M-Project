"""Order workflow. Transitions come from the state machine in
policy_config.yaml. P4 already checked the current state; the UPDATE below
re-checks it in the WHERE clause, so two parallel requests cannot both
succeed and no step can be repeated or skipped."""
import re

from flask import current_app
from sqlalchemy import update

from ..audit import commit_with_audit
from ..extensions import db
from ..models import Order
from .errors import ServiceError

TRACKING_RE = re.compile(r"^[A-Za-z0-9\-]{6,40}$")


def _transition(order: Order, action: str, extra_where, values: dict, actor_id: int) -> Order:
    engine = current_app.extensions["policy_engine"]
    new_state = engine.next_state(action, order.status)
    if new_state is None:
        raise ServiceError(f"Not allowed while the order is {order.status}.", 409)
    old_state = order.status
    res = db.session.execute(
        update(Order)
        .where(Order.id == order.id, Order.status == old_state, *extra_where)
        .values(status=new_state, **values)
        .execution_options(synchronize_session=False)
    )
    if res.rowcount != 1:
        db.session.rollback()
        raise ServiceError("The order changed in the meantime. Reload and try again.", 409)
    commit_with_audit(("order.state_change", dict(order=order.public_id, from_state=old_state, to_state=new_state,
                                                 trigger=action, actor_id=actor_id)))
    db.session.refresh(order)
    return order


def ship(order: Order, seller, tracking_number) -> Order:
    if not isinstance(tracking_number, str) or not TRACKING_RE.match(tracking_number.strip()):
        raise ServiceError("Tracking number must be 6-40 letters, digits or dashes.")
    return _transition(order, "seller_order.ship", [Order.seller_id == seller.id],
                       {"tracking_number": tracking_number.strip()}, seller.id)


def confirm_delivery(order: Order, buyer) -> Order:
    return _transition(order, "order.confirm_delivery", [Order.buyer_id == buyer.id], {}, buyer.id)


def order_to_dict(o: Order) -> dict:
    def money(c):
        return f"{c // 100}.{c % 100:02d}"
    return {
        "id": o.public_id,
        "status": o.status,
        "buyer_id": o.buyer_id,
        "seller_id": o.seller_id,
        "subtotal": money(o.subtotal_cents),
        "discount": money(o.discount_cents),
        "total": money(o.total_cents),
        "currency": o.currency,
        "coupon": o.coupon.code if o.coupon else None,
        "charge_id": o.charge_id,
        "tracking_number": o.tracking_number,
        "shipping_address": o.shipping_address,
        "created_at": o.created_at.isoformat(),
        "items": [{"product_id": i.product_id, "name": i.product_name, "quantity": i.quantity,
                   "unit_price": money(i.unit_price_cents), "line_total": money(i.line_total_cents)}
                  for i in o.items],
    }
