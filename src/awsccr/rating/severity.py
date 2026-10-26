"""Severity resolution from the catalog (and optional per-client overrides)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from awsccr.core.catalog import CatalogEntry
from awsccr.core.config import ChecksConfig

TBD = "TBD"


@dataclass(frozen=True)
class Rating:
    severity: str
    source: str  # "catalog" or "override"
    rating_options: list[dict[str, Any]]

    @property
    def is_tbd(self) -> bool:
        return self.severity == TBD

    def as_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "severity_source": self.source,
            "rating_options": self.rating_options,
        }


def resolve(entry: CatalogEntry, config: ChecksConfig | None = None) -> Rating:
    """Apply the catalog severity. ``TBD`` stays ``TBD`` unless overridden.

    The catalog rating rows are always returned as ``rating_options`` so the
    reviewer can see (and, for TBD, choose) the context-dependent rating.
    """
    options = [r.as_dict() for r in entry.rating_rows]
    override = (config.severity_overrides if config else {}).get(entry.check_id)
    if override:
        return Rating(severity=override, source="override", rating_options=options)
    return Rating(severity=entry.severity or TBD, source="catalog", rating_options=options)
