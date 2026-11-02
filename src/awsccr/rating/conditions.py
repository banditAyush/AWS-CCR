"""Machine-readable factors for the catalog's rating-row conditions (D-076).

Each condition text is split on commas; every part must be a known phrase or
the whole condition is unparsed. A check is parseable only when every one of
its rating rows parses: an unparsed row could be the one that applies, so a
check with any unparsed row stays ``TBD``.

Factors:

- ``critical_data`` (business, from the client context)
- ``encrypted``, ``cmk``, ``public``, ``block_public_access``, ``auth``,
  ``endpoint_restricted``, ``queue_url_public`` (technical, from the check)
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from awsccr.core.catalog import CatalogEntry, RatingOption

Factors = dict[str, Any]

BUSINESS_FACTORS = frozenset({"critical_data"})

# Normalised condition part -> factors it states.
PHRASES: dict[str, Factors] = {
    # Business: critical data
    "critical data": {"critical_data": True},
    "no critical data": {"critical_data": False},
    # Encryption
    "encrypted": {"encrypted": True},
    "snapshot is encrypted": {"encrypted": True},
    "encryption present": {"encrypted": True},
    "unencrypted": {"encrypted": False},
    "snapshot isn't encrypted": {"encrypted": False},
    "snapshot not encrypted": {"encrypted": False},
    "no encryption present": {"encrypted": False},
    "default encryption is not enabled": {"encrypted": False},
    "not using cmk": {"cmk": False},
    # Exposure
    "public": {"public": True},
    "private": {"public": False},
    "public bucket": {"public": True},
    "private bucket": {"public": False},
    "bucket is public": {"public": True},
    "bucket is private": {"public": False},
    "public endpoint": {"public": True},
    "private endpoint": {"public": False},
    "public-facing instance": {"public": True},
    "private instance": {"public": False},
    "public access allowed": {"public": True},
    "but bucket acls prevent public access": {"public": False},
    "block public access off": {"block_public_access": False},
    # Service-specific technical states set by the checks' rating_condition
    "auth type is set to 'none'": {"auth": "none"},
    "function url using iam auth type": {"auth": "iam"},
    "no access restrictions": {"endpoint_restricted": False},
    "access is regulated using iam and k8s rbac": {"endpoint_restricted": True},
    "instance type does not support cmk encryption": {"cmk_supported": False},
    "queue url publicly accessible": {"queue_url_public": True},
    "internal use only": {"queue_url_public": False},
}

# Technical facts read from a vulnerable resource's ``details`` when the check
# did not set a matching ``rating_condition``. Only plain booleans are used.
DETAIL_FACTS: dict[str, dict[str, str]] = {
    "EC2-01": {"encrypted": "encrypted"},
    "EC2-03": {"encrypted": "encrypted"},
    "RDS-03": {"encrypted": "encrypted"},
    "S3-03": {"bucket_is_public": "public"},
    "S3-08": {"bucket_is_public": "public"},
}

SEVERITY_RANK = {"Informational": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}


def normalise(text: str | None) -> str:
    text = (text or "").replace("\u2019", "'").replace('"', "").lower()
    return re.sub(r"\s+", " ", text).strip()


def parse_condition(text: str | None) -> Factors | None:
    """The factors a condition states, or ``None`` when any part is unknown."""
    parts = [p.strip() for p in normalise(text).split(",")]
    if not parts or not all(parts):
        return None
    factors: Factors = {}
    for part in parts:
        known = PHRASES.get(part)
        if known is None:
            return None
        for key, value in known.items():
            if factors.get(key, value) != value:
                return None  # self-contradicting condition
            factors[key] = value
    return factors


def parse_rows(entry: CatalogEntry) -> list[tuple[RatingOption, Factors]] | None:
    """Every rating row with its factors, or ``None`` when any row is unparsed."""
    if not entry.rating_rows:
        return None
    rows: list[tuple[RatingOption, Factors]] = []
    for row in entry.rating_rows:
        factors = parse_condition(row.condition)
        if factors is None or row.severity not in SEVERITY_RANK:
            return None
        rows.append((row, factors))
    return rows


def resource_facts(
    check_id: str,
    rows: list[tuple[RatingOption, Factors]],
    details: Mapping[str, Any],
    critical_data: bool | None,
) -> Factors:
    """Known factor values for one resource (unknown factors are absent)."""
    facts: Factors = {}
    chosen = normalise(details.get("rating_condition"))
    if chosen:
        for row, factors in rows:
            if normalise(row.condition) == chosen:
                facts.update({k: v for k, v in factors.items() if k not in BUSINESS_FACTORS})
                break
    for key, factor in DETAIL_FACTS.get(check_id, {}).items():
        value = details.get(key)
        if isinstance(value, bool) and factor not in facts:
            facts[factor] = value
    if critical_data is not None:
        facts["critical_data"] = critical_data
    return facts


def select(rows: list[tuple[RatingOption, Factors]], facts: Factors) -> RatingOption | None:
    """The applicable row, or ``None`` when it cannot be decided safely.

    A row matches when every factor it states is known and equal; several
    matches take the highest severity. A row that is neither matched nor
    contradicted (some factor unknown) blocks the result when its severity is
    higher than the match, because it might be the one that applies.
    """
    matched: list[RatingOption] = []
    undecided: list[RatingOption] = []
    for row, factors in rows:
        if any(k in facts and facts[k] != v for k, v in factors.items()):
            continue
        if all(k in facts for k in factors):
            matched.append(row)
        else:
            undecided.append(row)
    if not matched:
        return None
    best = max(matched, key=lambda r: SEVERITY_RANK[r.severity or ""])
    if any(SEVERITY_RANK[r.severity or ""] > SEVERITY_RANK[best.severity or ""] for r in undecided):
        return None
    return best
