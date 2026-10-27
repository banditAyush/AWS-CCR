"""Typed access to ``data/checks_catalog.csv``."""

from __future__ import annotations

import csv
import json
import keyword
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from awsccr.core.models import Scope

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CATALOG_PATH = REPO_ROOT / "data" / "checks_catalog.csv"
CATALOG_ENV = "AWSCCR_CATALOG"


@dataclass(frozen=True)
class RatingOption:
    condition: str | None
    impact: str | None
    likelihood: str | None
    severity: str | None

    def as_dict(self) -> dict[str, str | None]:
        return {
            "condition": self.condition,
            "impact": self.impact,
            "likelihood": self.likelihood,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class CatalogEntry:
    check_id: str
    service: str
    service_prefix: str
    scope: Scope
    title: str
    module_name: str
    severity: str
    rating_rows: tuple[RatingOption, ...]
    automation: str
    report: bool
    remarks: str
    cis_reference: str
    owner_check_id: str
    source_row: int | None
    retired: bool

    @property
    def service_slug(self) -> str:
        """Folder name used for the service package and output (D-002).

        A prefix that is a Python keyword gets a trailing underscore ("lambda_"),
        or the package could not be imported (D-045).
        """
        slug = self.service_prefix.lower()
        return f"{slug}_" if keyword.iskeyword(slug) else slug


def _bool(value: str) -> bool:
    return value.strip().lower() == "true"


def parse_row(row: dict[str, str]) -> CatalogEntry:
    ratings = tuple(RatingOption(**r) for r in json.loads(row["rating_rows"] or "[]"))
    return CatalogEntry(
        check_id=row["check_id"],
        service=row["service"],
        service_prefix=row["service_prefix"],
        scope=Scope(row["scope"]),
        title=row["title"],
        module_name=row["module_name"],
        severity=row["severity"],
        rating_rows=ratings,
        automation=row["automation"],
        report=_bool(row["report"]),
        remarks=row["remarks"],
        cis_reference=row["cis_reference"],
        owner_check_id=row["owner_check_id"],
        source_row=int(row["source_row"]) if row["source_row"] else None,
        retired=_bool(row["retired"]),
    )


class Catalog:
    def __init__(self, entries: list[CatalogEntry]) -> None:
        self._entries = {e.check_id: e for e in entries}
        if len(self._entries) != len(entries):
            raise ValueError("duplicate check_id in catalog")

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._entries

    def get(self, check_id: str) -> CatalogEntry:
        return self._entries[check_id]

    def all(self) -> list[CatalogEntry]:
        return list(self._entries.values())

    def active(self) -> list[CatalogEntry]:
        """Entries that can run (retired rows are excluded)."""
        return [e for e in self._entries.values() if not e.retired]

    def resolve(self, ref: str) -> CatalogEntry | None:
        """Find an active entry by check ID (case-insensitive) or module name."""
        ref_l = ref.lower()
        for e in self.active():
            if e.check_id.lower() == ref_l or e.module_name == ref_l:
                return e
        return None


def load_catalog(path: Path | None = None) -> Catalog:
    path = path or Path(os.environ.get(CATALOG_ENV, DEFAULT_CATALOG_PATH))
    with path.open(newline="", encoding="utf-8") as fh:
        return Catalog([parse_row(r) for r in csv.DictReader(fh)])


@lru_cache(maxsize=1)
def default_catalog() -> Catalog:
    return load_catalog()
