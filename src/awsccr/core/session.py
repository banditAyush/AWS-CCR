"""Account sessions: named profile or assume-role, cached clients, regions."""

from __future__ import annotations

import getpass
import threading
from collections.abc import Callable
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.config import Config

from awsccr.core import aws_helpers
from awsccr.core.config import DEFAULT_HOME_REGION, DEFAULT_MAX_ATTEMPTS, Target

ROLE_SESSION_NAME = "awsccr-readonly-audit"
ENABLED_OPT_IN = frozenset({"opt-in-not-required", "opted-in"})

TokenPrompt = Callable[[str], str]


def prompt_mfa_token(serial: str) -> str:
    """Ask for an MFA code at runtime. The code is never stored."""
    return getpass.getpass(f"MFA code for {serial}: ").strip()


class AccountSession:
    """One AWS account. Clients are created lazily and cached per (service, region)."""

    def __init__(
        self,
        boto_session: boto3.Session,
        *,
        name: str,
        home_region: str = DEFAULT_HOME_REGION,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ) -> None:
        self.boto_session = boto_session
        self.name = name
        self.home_region = home_region
        self._config = Config(
            retries={"mode": "adaptive", "max_attempts": max_attempts},
            user_agent_extra="awsccr",
            connect_timeout=10,
            read_timeout=60,
        )
        self._clients: dict[tuple[str, str], BaseClient] = {}
        self._lock = threading.Lock()
        self._account_id: str | None = None

    def client(self, service: str, region: str | None = None) -> BaseClient:
        region = region or self.home_region
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.boto_session.client(
                    service,  # type: ignore[call-overload]
                    region_name=region,
                    config=self._config,
                )
            return self._clients[key]

    @property
    def account_id(self) -> str:
        if self._account_id is None:
            ident = aws_helpers.call(self.client("sts"), "get_caller_identity")
            self._account_id = str(ident["Account"])
        return self._account_id

    def caller_identity(self) -> dict[str, Any]:
        return aws_helpers.call(self.client("sts"), "get_caller_identity")

    def enabled_regions(self) -> list[str]:
        """Regions enabled for this account (opt-in regions not enabled are excluded)."""
        resp = aws_helpers.call(self.client("ec2"), "describe_regions", AllRegions=True)
        return sorted(
            r["RegionName"]
            for r in resp.get("Regions", [])
            if r.get("OptInStatus", "opt-in-not-required") in ENABLED_OPT_IN
        )

    def resolve_regions(self, requested: list[str] | str | None) -> tuple[list[str], list[str]]:
        """Return (regions to run, skipped regions).

        ``"all"`` means every enabled region. An explicit list is checked
        against the enabled regions; regions that are not enabled are skipped
        and reported rather than producing failures (D-018).
        """
        if not requested:
            return [], []
        enabled = self.enabled_regions()
        if requested == "all":
            return enabled, []
        wanted = list(dict.fromkeys(requested))
        return [r for r in wanted if r in enabled], [r for r in wanted if r not in enabled]


def open_session(
    target: Target,
    *,
    home_region: str = DEFAULT_HOME_REGION,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    token_prompt: TokenPrompt = prompt_mfa_token,
) -> AccountSession:
    """Create a session for a target: named profile, pasted temporary keys, or assume-role."""
    if target.credentials is not None:
        creds = target.credentials
        base = boto3.Session(
            aws_access_key_id=creds.access_key_id,
            aws_secret_access_key=creds.secret_access_key,
            aws_session_token=creds.session_token,
            region_name=home_region,
        )
    else:
        base_profile = (
            (target.source_profile or target.profile) if target.role_arn else target.profile
        )
        base = boto3.Session(profile_name=base_profile, region_name=home_region)
    if not target.role_arn:
        return AccountSession(
            base, name=target.name, home_region=home_region, max_attempts=max_attempts
        )

    params: dict[str, Any] = {
        "RoleArn": target.role_arn,
        "RoleSessionName": ROLE_SESSION_NAME,
        "DurationSeconds": target.session_duration_seconds,
    }
    if target.external_id:
        params["ExternalId"] = target.external_id
    if target.mfa_serial:
        params["SerialNumber"] = target.mfa_serial
        params["TokenCode"] = token_prompt(target.mfa_serial)
    sts = base.client("sts", region_name=home_region)
    creds = aws_helpers.call(sts, "assume_role", **params)["Credentials"]
    assumed = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=home_region,
    )
    return AccountSession(
        assumed, name=target.name, home_region=home_region, max_attempts=max_attempts
    )
