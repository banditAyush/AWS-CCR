"""Read-only access to the attack catalog (D-088) for linking findings to techniques.

The catalog (``data/attack_catalog.yaml``) is the single source of truth for which
technique a rule detects: an entry's ``coverage.refs`` names the check
(``IAM-06``), attack-path rule (``ap:<name>``) or IAM rule (``iam:<name>``) that
covers it. ``ids_for`` inverts that, so code never hard-codes technique IDs.
"""

from __future__ import annotations

from collections import defaultdict
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from awsccr.core.catalog import REPO_ROOT

CATALOG_PATH = REPO_ROOT / "data" / "attack_catalog.yaml"


@cache
def load(path: Path = CATALOG_PATH) -> dict[str, Any]:
    """The parsed catalog; an empty catalog when the file is missing (never fails a run)."""
    if not path.is_file():
        return {"techniques": [], "sources": []}
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data


@cache
def _index(path: Path = CATALOG_PATH) -> dict[str, tuple[str, ...]]:
    refs: dict[str, list[str]] = defaultdict(list)
    for entry in load(path).get("techniques") or []:
        for ref in (entry.get("coverage") or {}).get("refs") or []:
            refs[str(ref)].append(str(entry["id"]))
    return {ref: tuple(sorted(ids)) for ref, ids in refs.items()}


def ids_for(ref: str) -> list[str]:
    """Catalog technique IDs whose coverage names ``ref`` (e.g. ``iam:passrole_ec2``)."""
    return list(_index().get(ref, ()))


def technique(technique_id: str) -> dict[str, Any] | None:
    return next((e for e in load().get("techniques") or [] if e.get("id") == technique_id), None)
