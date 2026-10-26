"""Current time, in one place so tests can move it."""

from __future__ import annotations

from datetime import UTC, datetime


def now() -> datetime:
    return datetime.now(UTC)


def parse_timestamp(value: object) -> datetime | None:
    """Parse an AWS timestamp (datetime or ISO 8601 string). Returns None for
    missing values and the credential report's placeholders (N/A, no_information,
    not_supported)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text or text in {"N/A", "no_information", "not_supported", "None"}:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def age_days(value: object, at: datetime | None = None) -> float | None:
    ts = parse_timestamp(value)
    if ts is None:
        return None
    return ((at or now()) - ts).total_seconds() / 86400
