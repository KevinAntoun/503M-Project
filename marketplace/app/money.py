"""Money helpers. All amounts are integer cents. Floats are never used.

Why: 0.1 + 0.2 != 0.3 in floating point. With integer cents, 10 + 20 == 30
exactly, so totals can never drift and an attacker cannot exploit rounding.
"""
import re
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

MAX_PRICE_CENTS = 100_000_000  # 1,000,000.00 USD
_AMOUNT_RE = re.compile(r"^\d{1,7}(\.\d{1,2})?$")  # plain digits, max 2 decimals, no sign/exponent


class MoneyError(ValueError):
    pass


def parse_amount_to_cents(text, *, allow_zero=False, max_cents=MAX_PRICE_CENTS) -> int:
    """'19.99' -> 1999. Rejects negatives, exponents, NaN, more than 2 decimals."""
    if not isinstance(text, str):
        text = str(text)
    text = text.strip()
    if not _AMOUNT_RE.match(text):
        raise MoneyError("Amount must be a positive number with at most 2 decimals (e.g. 19.99)")
    try:
        cents = int((Decimal(text) * 100).to_integral_value())
    except InvalidOperation as exc:  # pragma: no cover - regex already guards
        raise MoneyError("Invalid amount") from exc
    if cents < 0 or (cents == 0 and not allow_zero) or cents > max_cents:
        raise MoneyError("Amount is out of the allowed range")
    return cents


def parse_percentage_to_bp(text) -> int:
    """'12.5' -> 1250 basis points (1 bp = 0.01%). Range 0.01% .. 100%."""
    if not isinstance(text, str):
        text = str(text)
    text = text.strip()
    if not re.match(r"^\d{1,3}(\.\d{1,2})?$", text):
        raise MoneyError("Percentage must look like 10 or 12.5")
    bp = int((Decimal(text) * 100).to_integral_value())
    if bp < 1 or bp > 10_000:
        raise MoneyError("Percentage must be between 0.01 and 100")
    return bp


def percent_of(cents: int, basis_points: int) -> int:
    """Percentage discount rounded HALF UP to the cent.

    Example: 15% of 333 cents = 49.95 -> 50 cents.
    """
    value = (Decimal(cents) * Decimal(basis_points) / Decimal(10_000)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(value)


def format_cents(cents: int) -> str:
    return f"${cents // 100:,}.{cents % 100:02d}"
