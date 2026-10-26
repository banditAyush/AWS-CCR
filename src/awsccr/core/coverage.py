"""Catalog coverage: every active ID is registered or deferred with a reason."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from awsccr.core.catalog import REPO_ROOT, Catalog
from awsccr.core.registry import RegisteredCheck

DEFERRED_PATH = REPO_ROOT / "docs" / "DEFERRED.md"
ROW = re.compile(r"^\|\s*([A-Z0-9]+-\d{2,})\s*\|(.*)\|\s*$")


def load_deferred(path: Path = DEFERRED_PATH) -> dict[str, str]:
    """Map check ID -> reason from the DEFERRED.md table (last column)."""
    deferred: dict[str, str] = {}
    if not path.exists():
        return deferred
    for line in path.read_text(encoding="utf-8").splitlines():
        m = ROW.match(line.strip())
        if m:
            cells = [c.strip() for c in m.group(2).split("|")]
            deferred[m.group(1)] = cells[-1] if cells else ""
    return deferred


@dataclass
class Coverage:
    registered: list[str]
    deferred: dict[str, str]
    missing: list[str]
    deferred_and_registered: list[str]
    deferred_unknown: list[str]
    deferred_without_reason: list[str]

    @property
    def ok(self) -> bool:
        return not (
            self.missing
            or self.deferred_and_registered
            or self.deferred_unknown
            or self.deferred_without_reason
        )


def coverage(catalog: Catalog, checks: list[RegisteredCheck], deferred: dict[str, str]) -> Coverage:
    active = [e.check_id for e in catalog.active()]
    registered = [c.entry.check_id for c in checks]
    reg_set = set(registered)
    return Coverage(
        registered=registered,
        deferred=deferred,
        missing=[cid for cid in active if cid not in reg_set and cid not in deferred],
        deferred_and_registered=sorted(set(deferred) & reg_set),
        deferred_unknown=sorted(set(deferred) - set(active)),
        deferred_without_reason=sorted(cid for cid, why in deferred.items() if not why),
    )
