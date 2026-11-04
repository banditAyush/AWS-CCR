"""Human readable run names in the machine's local time zone (D-094).

Run folders stay UTC on disk (``20261103T105540Z``): they sort, they are in URLs and
older engagements use them. Only what people read is converted: UI labels such as
``Scan 3 · Tue 3 Nov 2026, 16:25 IST`` and file name stamps such as ``2026-11-03_1625IST``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime

RUN_FORMAT = "%Y%m%dT%H%M%SZ"
_ZONE_RE = re.compile(r"^[A-Z]{2,5}$")


def run_time(name: str) -> datetime | None:
    """The run's start as an aware local datetime, or ``None`` for a non-timestamp name."""
    try:
        return datetime.strptime(name, RUN_FORMAT).replace(tzinfo=UTC).astimezone()
    except ValueError:
        return None


def zone(dt: datetime) -> str:
    """Short zone name (``IST``) when the system gives one, else the offset (``+0530``)."""
    name = dt.tzname() or ""
    return name if _ZONE_RE.match(name) else dt.strftime("%z")


def when(name: str) -> str:
    """``Tue 3 Nov 2026, 16:25 IST``; the raw name when it is not a run timestamp."""
    dt = run_time(name)
    if dt is None:
        return name
    return f"{dt:%a} {dt.day} {dt:%b %Y, %H:%M} {zone(dt)}"


def run_label(name: str, runs: Sequence[str] | None = None) -> str:
    """``Scan 3 · Tue 3 Nov 2026, 16:25 IST``; the number is the run's place in ``runs``."""
    label = when(name)
    names = list(runs or [])
    if name in names:
        return f"Scan {names.index(name) + 1} · {label}"
    return label


def stamp(name: str) -> str:
    """``2026-11-03_1625IST`` for file names; the raw name when it is not a timestamp."""
    dt = run_time(name)
    if dt is None:
        return name
    return f"{dt:%Y-%m-%d_%H%M}{zone(dt)}"
