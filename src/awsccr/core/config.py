"""Run settings (``config/settings.yaml``) and check configuration (``config/checks.yaml``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from awsccr.core.catalog import REPO_ROOT

DEFAULT_CHECKS_CONFIG = REPO_ROOT / "config" / "checks.yaml"
DEFAULT_HOME_REGION = "us-east-1"
DEFAULT_CONCURRENCY = 8
DEFAULT_MAX_ATTEMPTS = 10


@dataclass(frozen=True)
class StaticCredentials:
    """Temporary credentials pasted by the operator. Held in memory only, never in files."""

    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Target:
    name: str
    profile: str | None = None
    source_profile: str | None = None
    role_arn: str | None = None
    external_id: str | None = None
    mfa_serial: str | None = None
    session_duration_seconds: int = 3600
    # Never loaded from a settings file (from_dict does not accept it).
    credentials: StaticCredentials | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Target:
        known = {
            "name",
            "profile",
            "source_profile",
            "role_arn",
            "external_id",
            "mfa_serial",
            "session_duration_seconds",
        }
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown target keys: {sorted(unknown)}")
        if not data.get("profile") and not data.get("role_arn"):
            raise ValueError("a target needs 'profile' or 'role_arn'")
        name = data.get("name") or data.get("profile") or data.get("role_arn")
        return cls(
            name=str(name),
            profile=data.get("profile"),
            source_profile=data.get("source_profile"),
            role_arn=data.get("role_arn"),
            external_id=data.get("external_id"),
            mfa_serial=data.get("mfa_serial"),
            session_duration_seconds=int(data.get("session_duration_seconds", 3600)),
        )


@dataclass
class Settings:
    client: str | None = None
    targets: list[Target] = field(default_factory=list)
    regions: list[str] | str | None = None  # list, "all", or None
    global_home_region: str = DEFAULT_HOME_REGION
    output_dir: Path = Path("output")
    concurrency: int = DEFAULT_CONCURRENCY
    max_attempts: int = DEFAULT_MAX_ATTEMPTS

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Settings:
        regions = data.get("regions")
        if isinstance(regions, str) and regions != "all":
            regions = [r.strip() for r in regions.split(",") if r.strip()]
        return cls(
            client=data.get("client"),
            targets=[Target.from_dict(t) for t in data.get("targets") or []],
            regions=regions,
            global_home_region=data.get("global_home_region") or DEFAULT_HOME_REGION,
            output_dir=Path(data.get("output_dir") or "output"),
            concurrency=int(data.get("concurrency") or DEFAULT_CONCURRENCY),
            max_attempts=int(
                (data.get("retries") or {}).get("max_attempts") or DEFAULT_MAX_ATTEMPTS
            ),
        )


def load_settings(path: Path | None) -> Settings:
    if path is None:
        return Settings()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return Settings.from_dict(data)


@dataclass
class ChecksConfig:
    disabled: set[str] = field(default_factory=set)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    thresholds: dict[str, Any] = field(default_factory=dict)

    def threshold(self, name: str, default: Any) -> Any:
        return self.thresholds.get(name, default)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChecksConfig:
        return cls(
            disabled={str(x) for x in data.get("disabled") or []},
            severity_overrides={
                str(k): str(v) for k, v in (data.get("severity_overrides") or {}).items()
            },
            thresholds=dict(data.get("thresholds") or {}),
        )


def load_checks_config(path: Path | None = None) -> ChecksConfig:
    path = path or DEFAULT_CHECKS_CONFIG
    if not path.exists():
        return ChecksConfig()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return ChecksConfig.from_dict(data)
