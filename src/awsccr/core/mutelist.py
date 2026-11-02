"""Accepted-risk mutelist (D-077).

An optional YAML file (engagement root ``mutelist.yaml`` or ``awsccr run --mutelist``)
lists vulnerable resources the client has formally accepted. The post-process step
annotates each matching vulnerable resource with ``mute`` and never changes a status:
the check stays VULNERABLE, the resource stays non-compliant, and the reports say
"accepted risk until <date>". Expired entries mute nothing.

Example (see ``config/mutelist.example.yaml``)::

    - check: S3-03            # check ID, or "*" for every check
      resource: "logs-*"      # glob against resource_id, resource_name or resource_arn
      accounts: ["*"]         # optional, default ["*"]
      regions: ["*"]          # optional, default ["*"]; "global" matches global resources
      reason: "Client accepted risk, ticket SEC-123"
      approved_by: "client CISO"
      expires: 2027-03-31
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from awsccr.core.catalog import Catalog, default_catalog
from awsccr.core.models import Resource, Status
from awsccr.core.postprocess import PostContext, step

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

REQUIRED_KEYS = ("check", "resource", "reason", "approved_by", "expires")
OPTIONAL_KEYS = ("accounts", "regions")
ALL_CHECKS = "*"
GLOBAL_REGION = "global"


class MutelistError(ValueError):
    """The mutelist file is invalid; shown to the user as a usage error."""


@dataclass(frozen=True)
class MuteEntry:
    """One validated entry. ``index`` is 1-based (the first entry in the file is 1)."""

    index: int
    check: str
    resource: str
    accounts: tuple[str, ...]
    regions: tuple[str, ...]
    reason: str
    approved_by: str
    expires: date

    def active(self, today: date) -> bool:
        """An entry is active up to and including its expiry date."""
        return self.expires >= today

    def matches(self, check_id: str, resource: Resource) -> bool:
        if self.check != ALL_CHECKS and self.check != check_id:
            return False
        if not any(fnmatchcase(resource.account_id or "", p) for p in self.accounts):
            return False
        region = resource.region or GLOBAL_REGION
        if not any(fnmatchcase(region, p) for p in self.regions):
            return False
        refs = [v for v in (resource.id, resource.name, resource.arn) if v]
        return any(fnmatchcase(ref, self.resource) for ref in refs)

    def mute(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "approved_by": self.approved_by,
            "expires": self.expires.isoformat(),
            "entry": self.index,
        }

    def summary(self) -> dict[str, Any]:
        return {
            "entry": self.index,
            "check": self.check,
            "resource": self.resource,
            "expires": self.expires.isoformat(),
        }


@dataclass(frozen=True)
class Mutelist:
    entries: tuple[MuteEntry, ...]
    sha256: str


# --------------------------------------------------------------------- loading


def _text(raw: dict[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MutelistError(f"{where}: {key!r} is required and must be non-empty text")
    return value.strip()


def _patterns(raw: dict[str, Any], key: str, where: str) -> tuple[str, ...]:
    value = raw.get(key, ["*"])
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(v, str) and v.strip() for v in value)
    ):
        raise MutelistError(f"{where}: {key!r} must be a non-empty list of text patterns")
    return tuple(v.strip() for v in value)


def _expires(raw: dict[str, Any], where: str) -> date:
    value = raw.get("expires")
    if isinstance(value, datetime):  # a timestamp is not a date: be explicit
        raise MutelistError(f"{where}: 'expires' must be a date (YYYY-MM-DD), not a timestamp")
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise MutelistError(f"{where}: 'expires' must be an ISO date (YYYY-MM-DD), got {value!r}")


def _blanket(pattern: str) -> bool:
    """A resource pattern made only of wildcards (matches every resource name)."""
    return set(pattern) <= set("*?")


def parse_entry(raw: Any, index: int, catalog: Catalog) -> MuteEntry:
    where = f"mutelist entry {index}"
    if not isinstance(raw, dict):
        raise MutelistError(f"{where}: must be a mapping with check, resource, reason, ...")
    unknown = sorted(str(k) for k in raw if k not in (*REQUIRED_KEYS, *OPTIONAL_KEYS))
    if unknown:
        raise MutelistError(f"{where}: unknown key(s): {', '.join(unknown)}")
    missing = [k for k in REQUIRED_KEYS if raw.get(k) in (None, "")]
    if missing:
        raise MutelistError(f"{where}: missing required key(s): {', '.join(missing)}")
    check = _text(raw, "check", where).upper()
    if check != ALL_CHECKS and check not in catalog:
        raise MutelistError(f"{where}: check {check!r} is not in the checks catalog")
    resource = _text(raw, "resource", where)
    if check == ALL_CHECKS and _blanket(resource):
        raise MutelistError(
            f'{where}: check "*" with resource {resource!r} would mute everything; '
            "name a check or a resource pattern"
        )
    return MuteEntry(
        index=index,
        check=check,
        resource=resource,
        accounts=_patterns(raw, "accounts", where),
        regions=_patterns(raw, "regions", where),
        reason=_text(raw, "reason", where),
        approved_by=_text(raw, "approved_by", where),
        expires=_expires(raw, where),
    )


def load_mutelist(path: Path, catalog: Catalog | None = None) -> Mutelist:
    """Read and validate a mutelist file. An empty file is a valid, empty list."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise MutelistError(f"cannot read mutelist {path}: {exc.strerror or exc}") from exc
    try:
        raw = yaml.safe_load(data.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise MutelistError(f"mutelist {path.name} is not valid YAML: {exc}") from exc
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise MutelistError(f"mutelist {path.name} must be a YAML list of entries")
    catalog = catalog or default_catalog()
    entries = tuple(parse_entry(item, i, catalog) for i, item in enumerate(raw, 1))
    return Mutelist(entries=entries, sha256=hashlib.sha256(data).hexdigest())


# --------------------------------------------------------------------- step


@step(50)
def apply_mutelist(run: RunResult, ctx: PostContext) -> None:
    """Annotate vulnerable resources matched by an unexpired entry (statuses never change)."""
    path = ctx.options.mutelist_path
    if path is None:
        return
    mutelist = load_mutelist(path)
    today = ctx.options.today
    active = [e for e in mutelist.entries if e.active(today)]
    used: set[int] = set()
    total = 0
    for outcome in run.outcomes:
        cid = outcome.entry.check_id
        vulnerable = outcome.vulnerable_resources
        muted = 0
        for resource in vulnerable:
            if resource.compliant:  # defensive: compliant resources are never muted
                continue
            entry = next((e for e in active if e.matches(cid, resource)), None)
            if entry is None:
                continue
            resource.mute = entry.mute()
            used.add(entry.index)
            muted += 1
        if muted:
            total += muted
            run.check_extras.setdefault(cid, {}).update(
                resources_muted=muted,
                # Only a VULNERABLE check with no errors and every vulnerable resource
                # muted counts as fully muted; anything else still needs review.
                fully_muted=(
                    muted == len(vulnerable)
                    and outcome.status is Status.VULNERABLE
                    and not outcome.errors
                ),
            )
    run.summary_extras["mutelist"] = {
        "sha256": mutelist.sha256,
        "evaluated_on": today.isoformat(),
        "entries": len(mutelist.entries),
        "active": len(active),
        "resources_muted": total,
        "expired": [e.summary() for e in mutelist.entries if not e.active(today)],
        "unused": [e.summary() for e in active if e.index not in used],
    }
