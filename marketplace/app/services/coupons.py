import re
from datetime import datetime, timezone

from ..audit import audit, commit_with_audit
from ..extensions import db
from ..models import Coupon, CouponRedemption, utcnow
from ..money import MoneyError, parse_amount_to_cents, parse_percentage_to_bp, percent_of
from .errors import ServiceError

CODE_RE = re.compile(r"^[A-Z0-9_\-]{3,32}$")
INVALID_COUPON = "This coupon cannot be applied."  # one message for every reason (no oracle)


def normalize_code(raw) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ServiceError(INVALID_COUPON)
    code = raw.strip().upper()
    if code == "":
        return None
    if not CODE_RE.match(code):
        raise ServiceError(INVALID_COUPON)
    return code


def discount_for(coupon: Coupon, subtotal_cents: int) -> int:
    if coupon.type == "percentage":
        discount = percent_of(subtotal_cents, coupon.percent_bp)
    else:
        discount = coupon.amount_cents
    return max(0, min(discount, subtotal_cents))  # never more than the order total


def find_usable_coupon(code: str, buyer_id: int) -> Coupon:
    """Read-only check used for the quote and as a pre-check at checkout.
    The real, race-free reservation happens inside the checkout transaction."""
    coupon = Coupon.query.filter_by(code=code).first()
    now = utcnow()
    if coupon is None:
        reason = "unknown"
    elif not (coupon.valid_from <= now <= coupon.valid_until):
        reason = "outside_validity"
    elif coupon.used_count >= coupon.max_uses:
        reason = "exhausted"
    elif CouponRedemption.query.filter_by(coupon_id=coupon.id, buyer_id=buyer_id).first():
        reason = "already_used_by_buyer"
    else:
        return coupon
    audit("coupon.rejected", buyer_id=buyer_id, reason=reason)
    raise ServiceError(INVALID_COUPON)


def _parse_dt(raw, field) -> datetime:
    if not isinstance(raw, str):
        raise ServiceError(f"{field} must be an ISO date-time string, e.g. 2026-12-01T00:00:00")
    try:
        value = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if value.tzinfo is not None:  # store everything as naive UTC
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError) as exc:
        raise ServiceError(f"{field} must be an ISO date-time string, e.g. 2026-12-01T00:00:00") from exc
    return value


def create_coupon(officer, data: dict) -> Coupon:
    if not isinstance(data, dict):
        raise ServiceError("JSON body required.")
    code = data.get("code")
    if not isinstance(code, str) or not CODE_RE.match(code.strip().upper()):
        raise ServiceError("Code must be 3-32 characters: A-Z, 0-9, _ or -.")
    code = code.strip().upper()
    ctype = data.get("type")
    if ctype not in ("percentage", "fixed"):
        raise ServiceError("type must be 'percentage' or 'fixed'.")
    try:
        if ctype == "percentage":
            percent_bp, amount_cents = parse_percentage_to_bp(data.get("value")), None
        else:
            percent_bp, amount_cents = None, parse_amount_to_cents(data.get("value"))
    except MoneyError as exc:
        raise ServiceError(str(exc)) from exc
    valid_from = _parse_dt(data.get("valid_from"), "valid_from")
    valid_until = _parse_dt(data.get("valid_until"), "valid_until")
    if valid_from >= valid_until:
        raise ServiceError("valid_from must be before valid_until.")
    max_uses = data.get("max_uses")
    if not isinstance(max_uses, int) or isinstance(max_uses, bool) or not 1 <= max_uses <= 1_000_000:
        raise ServiceError("max_uses must be an integer between 1 and 1000000.")
    if Coupon.query.filter_by(code=code).first():
        raise ServiceError("A coupon with this code already exists.", 409)
    coupon = Coupon(code=code, type=ctype, percent_bp=percent_bp, amount_cents=amount_cents,
                    valid_from=valid_from, valid_until=valid_until, max_uses=max_uses, created_by=officer.id)
    db.session.add(coupon)
    db.session.flush()
    commit_with_audit(("finance.coupon_created", dict(officer_id=officer.id, coupon_id=coupon.id)))
    return coupon


def coupon_to_dict(c: Coupon) -> dict:
    return {
        "id": c.id,
        "code": c.code,
        "type": c.type,
        "value": (f"{c.percent_bp / 100:g}" if c.type == "percentage"
                  else f"{c.amount_cents // 100}.{c.amount_cents % 100:02d}"),
        "valid_from": c.valid_from.isoformat(),
        "valid_until": c.valid_until.isoformat(),
        "max_uses": c.max_uses,
        "used_count": c.used_count,
    }
