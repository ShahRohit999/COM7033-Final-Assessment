"""Small helpers shared across modules."""
from datetime import datetime, timezone


def now_iso() -> str:
    """Current UTC time as an ISO-8601 string (second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: str) -> datetime:
    """Parse a timestamp produced by now_iso()."""
    return datetime.fromisoformat(value)


def parse_page(raw, default: int = 1) -> int:
    """Parse a ?page= value defensively: positive int, capped, otherwise default."""
    try:
        page = int(raw)
    except (TypeError, ValueError):
        return default
    return min(max(page, 1), 100000)
