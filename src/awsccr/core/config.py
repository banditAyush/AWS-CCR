"""Run settings (``config/settings.yaml``) and check configuration (``config/checks.yaml``)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from awsccr.core.catalog import REPO_ROOT

DEFAULT_CHECKS_CONFIG = REPO_ROOT / "config" / "checks.yaml"
DEFAULT_HOME_REGION = "us-east-1"
DEFAULT_CONCURRENCY = 8
DEFAULT_MAX_ATTEMPTS = 10
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
ORGANIZATION_KEYS = frozenset(
    {
        "profile",
        "source_profile",
        "role_arn",
        "reader_external_id",
        "mfa_serial",
        "session_duration_seconds",
        "member_role_name",
        "external_id",
        "include_accounts",
        "exclude_accounts",
        "include_management",
    }
)


@dataclass(frozen=True)
class StaticCredentials:
    """Temporary credentials pasted by the operator. Held in memory only, never in files."""

    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)


def _account_ids(data: dict[str, Any], key: str) -> tuple[str, ...]:
    raw = data.get(key) or []
    if isinstance(raw, str | int):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError(f"organization.{key} must be a list of account IDs")
    ids = tuple(dict.fromkeys(str(x).strip() for x in raw))
    bad = [x for x in ids if not ACCOUNT_ID_RE.match(x)]
    if bad:
        raise ValueError(f"organization.{key}: not 12-digit account IDs: {bad}")
    return ids


@dataclass(frozen=True)
class OrganizationSource:
    """An AWS Organization expanded into one target per member account (D-078).

    The org-reader credentials (``profile``, or ``source_profile`` + ``role_arn``
    with optional ``reader_external_id`` and ``mfa_serial``) call
    ``organizations:DescribeOrganization`` and ``ListAccounts`` and assume
    ``member_role_name`` in each member account (with ``external_id``).
    """

    member_role_name: str
    profile: str | None = None
    source_profile: str | None = None
    role_arn: str | None = None
    reader_external_id: str | None = None
    mfa_serial: str | None = None
    session_duration_seconds: int = 3600
    external_id: str | None = field(default=None, repr=False)  # member-role ExternalId
    include_accounts: tuple[str, ...] = ()
    exclude_accounts: tuple[str, ...] = ()
    include_management: bool = True  # scan the reader's own account with the reader session

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OrganizationSource:
        if not isinstance(data, dict):
            raise ValueError("'organization' must be a mapping")
        unknown = set(data) - ORGANIZATION_KEYS
        if unknown:
            raise ValueError(f"unknown organization keys: {sorted(unknown)}")
        role_name = str(data.get("member_role_name") or "").strip()
        if not role_name or "/" in role_name or ":" in role_name:
            raise ValueError("organization.member_role_name must be a role name (not an ARN)")
        if not data.get("profile") and not data.get("role_arn"):
            raise ValueError("organization needs 'profile' or 'role_arn' for the org reader")
        include_management = data.get("include_management", True)
        if not isinstance(include_management, bool):
            raise ValueError("organization.include_management must be true or false")
        return cls(
            member_role_name=role_name,
            profile=data.get("profile"),
            source_profile=data.get("source_profile"),
            role_arn=data.get("role_arn"),
            reader_external_id=data.get("reader_external_id"),
            mfa_serial=data.get("mfa_serial"),
            session_duration_seconds=int(data.get("session_duration_seconds", 3600)),
            external_id=data.get("external_id"),
            include_accounts=_account_ids(data, "include_accounts"),
            exclude_accounts=_account_ids(data, "exclude_accounts"),
            include_management=include_management,
        )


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
    # Set for an organization target, which core.targets expands into member accounts.
    organization: OrganizationSource | None = None

    def reader_target(self) -> Target:
        """The plain target holding the org-reader credentials (self for plain targets)."""
        org = self.organization
        if org is None:
            return self
        return Target(
            name=self.name,
            profile=org.profile,
            source_profile=org.source_profile,
            role_arn=org.role_arn,
            external_id=org.reader_external_id,
            mfa_serial=org.mfa_serial,
            session_duration_seconds=org.session_duration_seconds,
            credentials=self.credentials,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Target:
        if "organization" in data:
            extra = set(data) - {"name", "organization"}
            if extra:
                raise ValueError(
                    f"an organization target takes only 'name' and 'organization': {sorted(extra)}"
                )
            if not data.get("name"):
                raise ValueError("an organization target needs a 'name'")
            return cls(
                name=str(data["name"]),
                organization=OrganizationSource.from_dict(data["organization"]),
            )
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
