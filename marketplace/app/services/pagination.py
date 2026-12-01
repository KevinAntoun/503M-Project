from .errors import ServiceError


def parse_cursor(raw: str | None) -> int | None:
    if raw is None:
        return None
    if not (1 <= len(raw) <= 19 and raw.isascii() and raw.isdecimal()):
        raise ServiceError("Invalid page cursor.")
    value = int(raw)
    if not 1 <= value <= 2**63 - 1:
        raise ServiceError("Invalid page cursor.")
    return value
