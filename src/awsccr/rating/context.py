"""Optional client context (``context.yaml``) for resolving TBD severities (D-076).

The file is entirely optional. Without it nothing changes. With it, the
environment label (and optional per-resource overrides) say whether a resource
holds critical data; that business factor, plus the technical facts a check
records, can select one catalog rating row. See ``config/context.example.yaml``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

from awsccr.core.models import Resource

ENVIRONMENTS = ("production", "staging", "development", "test", "other")
TOP_KEYS = {"environment", "critical_data", "resources"}
OVERRIDE_KEYS = {"match", "critical_data", "environment"}

# Conservative derivation: only production implies critical data and only
# development/test imply none. Staging, other and unset stay unknown.
DERIVED_CRITICAL: dict[str | None, bool | None] = {
    "production": True,
    "development": False,
    "test": False,
}


class ContextError(ValueError):
    """The context file is unreadable or invalid."""


@dataclass(frozen=True)
class ResourceOverride:
    match: str
    critical_data: bool | None = None  # None = not stated (auto)
    environment: str | None = None

    def matches(self, resource: Resource) -> bool:
        return any(
            value and fnmatchcase(value, self.match)
            for value in (resource.id, resource.name, resource.arn)
        )


@dataclass(frozen=True)
class ClientContext:
    environment: str | None = None
    critical_data: bool | None = None  # None = auto
    resources: tuple[ResourceOverride, ...] = ()
    sha256: str = ""
    path: str = ""

    @property
    def effective_critical(self) -> bool | None:
        """Environment-wide answer: explicit value, else derived from the environment."""
        if self.critical_data is not None:
            return self.critical_data
        return DERIVED_CRITICAL.get(self.environment)

    def critical_for(self, resource: Resource) -> bool | None:
        """Overrides win over the top level; among overrides, ``true`` wins (flag more)."""
        hits = [o for o in self.resources if o.matches(resource)]
        explicit = {o.critical_data for o in hits if o.critical_data is not None}
        if explicit:
            return True in explicit
        derived = {DERIVED_CRITICAL.get(o.environment) for o in hits if o.environment}
        if derived:
            if True in derived:
                return True
            if None in derived:
                return None
            return False
        return self.effective_critical

    def summary(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "critical_data": "auto" if self.critical_data is None else self.critical_data,
            "effective_critical_data": self.effective_critical,
            "resource_overrides": len(self.resources),
            "sha256": self.sha256,
        }


def _critical(value: Any, where: str) -> bool | None:
    if value is None or value == "auto":
        return None
    if isinstance(value, bool):
        return value
    raise ContextError(f"{where}: critical_data must be true, false or auto (got {value!r})")


def _environment(value: Any, where: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and value.strip().lower() in ENVIRONMENTS:
        return value.strip().lower()
    raise ContextError(
        f"{where}: environment must be one of {', '.join(ENVIRONMENTS)} (got {value!r})"
    )


def _unknown(keys: set[str], allowed: set[str], where: str) -> None:
    extra = sorted(keys - allowed)
    if extra:
        raise ContextError(
            f"{where}: unknown key(s) {', '.join(extra)} (allowed: {', '.join(sorted(allowed))})"
        )


def parse_context(data: Any, source: str = "context") -> ClientContext:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ContextError(f"{source}: must be a mapping of keys to values")
    _unknown({str(k) for k in data}, TOP_KEYS, source)
    raw = data.get("resources")
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise ContextError(f"{source}: resources must be a list")
    overrides: list[ResourceOverride] = []
    for i, item in enumerate(raw, 1):
        where = f"{source}: resources[{i}]"
        if not isinstance(item, dict):
            raise ContextError(f"{where} must be a mapping")
        _unknown({str(k) for k in item}, OVERRIDE_KEYS, where)
        match = item.get("match")
        if not isinstance(match, str) or not match.strip():
            raise ContextError(f"{where}: match must be a non-empty glob string")
        override = ResourceOverride(
            match=match.strip(),
            critical_data=_critical(item.get("critical_data"), where),
            environment=_environment(item.get("environment"), where),
        )
        if override.critical_data is None and override.environment is None:
            raise ContextError(f"{where}: set critical_data and/or environment")
        overrides.append(override)
    return ClientContext(
        environment=_environment(data.get("environment"), source),
        critical_data=_critical(data.get("critical_data"), source),
        resources=tuple(overrides),
    )


def load_context(path: Path) -> ClientContext:
    """Read and validate a context file. Raises ``ContextError``."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ContextError(f"cannot read context file {path}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ContextError(f"{path}: not valid YAML ({exc})") from exc
    ctx = parse_context(data, str(path.name))
    return ClientContext(
        environment=ctx.environment,
        critical_data=ctx.critical_data,
        resources=ctx.resources,
        sha256=hashlib.sha256(raw).hexdigest(),
        path=str(path),
    )
