"""Turn configured targets into account targets, expanding organizations (D-078).

Plain targets open exactly as before (one session each; errors propagate).
An organization target opens the org-reader session, enumerates the
organization's accounts (``core.org``) and assumes ``member_role_name`` in each
selected account in a bounded thread pool. An account that cannot be assumed
or whose regions cannot be resolved becomes an ``AccountFailure``: it is never
dropped silently, and the run continues with the other accounts.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.config import DEFAULT_HOME_REGION, DEFAULT_MAX_ATTEMPTS, Target
from awsccr.core.org import OrgAccount, OrganizationError, OrgListing, enumerate_organization
from awsccr.core.redact import scrub_text
from awsccr.core.runner import AccountTarget, RunResult
from awsccr.core.session import (
    AccountSession,
    TokenPrompt,
    assume_from,
    open_session,
    prompt_mfa_token,
)
from awsccr.core.status import aggregate

log = logging.getLogger(__name__)
MAX_FAILURE_MESSAGE = 300
DEFAULT_ORG_WORKERS = 4

SessionOpener = Callable[..., AccountSession]


@dataclass(frozen=True)
class AccountFailure:
    """An account that should have been scanned but could not be (status ERROR)."""

    account_id: str
    name: str
    error_type: str
    message: str
    organization: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "account_id": self.account_id,
            "regions": [],
            "skipped_regions": [],
            **({"organization": self.organization} if self.organization else {}),
            "status": "ERROR",
            "error_type": self.error_type,
            "error": self.message,
        }


@dataclass(frozen=True)
class SkippedTarget:
    """An organization account deliberately not scanned (state, include/exclude, duplicate)."""

    account_id: str
    name: str
    reason: str
    organization: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "account_id": self.account_id,
            "regions": [],
            "skipped_regions": [],
            **({"organization": self.organization} if self.organization else {}),
            "status": "SKIPPED",
            "reason": self.reason,
        }


@dataclass
class ExpandedTargets:
    account_targets: list[AccountTarget] = field(default_factory=list)
    failures: list[AccountFailure] = field(default_factory=list)
    skipped: list[SkippedTarget] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # operator messages ("note: ...")
    organizations: dict[str, OrgListing] = field(default_factory=dict)  # target name -> listing


def _message(exc: BaseException | str) -> str:
    text = scrub_text(" ".join(str(exc).split()))
    return text if len(text) <= MAX_FAILURE_MESSAGE else text[: MAX_FAILURE_MESSAGE - 3] + "..."


def _safe_account_id(session: AccountSession) -> str:
    try:
        return session.account_id
    except AwsCallError:
        return ""


def _skip_note(name: str, skipped: list[str]) -> str:
    return f"note: {name}: regions not enabled, skipped: {', '.join(skipped)}"


def member_role_arn(partition: str, account_id: str, role_name: str) -> str:
    return f"arn:{partition}:iam::{account_id}:role/{role_name}"


def _open_member(
    reader: AccountSession,
    listing: OrgListing,
    target: Target,
    account: OrgAccount,
    region_request: list[str] | str | None,
    partition: str,
) -> AccountTarget | AccountFailure:
    org = target.organization
    assert org is not None
    try:
        if account.id == listing.reader_account_id:
            session = AccountSession(
                reader.boto_session,
                name=account.name,
                home_region=reader.home_region,
                max_attempts=reader.max_attempts,
            )
        else:
            session = assume_from(
                reader,
                member_role_arn(partition, account.id, org.member_role_name),
                name=account.name,
                external_id=org.external_id,
            )
        actual = session.account_id
        if actual != account.id:
            return AccountFailure(
                account.id,
                account.name,
                "AccountMismatch",
                f"the member role resolved to a different account ({actual})",
                target.name,
            )
        regions, skipped = session.resolve_regions(region_request)
    except AwsCallError as exc:
        return AccountFailure(account.id, account.name, exc.error_type, _message(exc), target.name)
    except Exception as exc:  # one account must not stop the others
        log.debug("opening account %s failed", account.id, exc_info=True)
        return AccountFailure(
            account.id,
            account.name,
            "TargetException",
            _message(f"{type(exc).__name__}: {exc}"),
            target.name,
        )
    return AccountTarget(
        session=session, regions=regions, skipped_regions=skipped, organization=target.name
    )


def _expand_organization(
    target: Target,
    out: ExpandedTargets,
    seen: dict[str, str],
    *,
    opener: SessionOpener,
    home_region: str,
    max_attempts: int,
    token_prompt: TokenPrompt,
    region_request: list[str] | str | None,
    max_workers: int,
) -> None:
    org = target.organization
    assert org is not None
    reader = opener(
        target.reader_target(),
        home_region=home_region,
        max_attempts=max_attempts,
        token_prompt=token_prompt,
    )
    try:
        listing = enumerate_organization(reader, org)
    except OrganizationError as exc:
        out.failures.append(
            AccountFailure(
                _safe_account_id(reader), target.name, exc.error_type, exc.message, target.name
            )
        )
        out.notes.append(f"error: organization {target.name}: {exc.message}")
        return
    except AwsCallError as exc:
        out.failures.append(
            AccountFailure("", target.name, exc.error_type, _message(exc), target.name)
        )
        out.notes.append(f"error: organization {target.name}: {_message(exc)}")
        return
    out.organizations[target.name] = listing
    for s in listing.skipped:
        out.skipped.append(SkippedTarget(s.id, s.name, s.reason, target.name))
    for missing in listing.missing:
        out.failures.append(
            AccountFailure(
                missing,
                missing,
                "NotInOrganization",
                "listed in include_accounts but not found in the organization",
                target.name,
            )
        )
    accounts: list[OrgAccount] = []
    for account in listing.selected:
        if account.id in seen:
            reason = f"already scanned by target {seen[account.id]}"
            out.skipped.append(SkippedTarget(account.id, account.name, reason, target.name))
            continue
        seen[account.id] = target.name
        accounts.append(account)
    partition = reader.boto_session.get_partition_for_region(home_region) or "aws"
    workers = max(1, min(max_workers, len(accounts) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        opened = list(
            pool.map(
                lambda a: _open_member(reader, listing, target, a, region_request, partition),
                accounts,
            )
        )
    failed = 0
    for item in opened:
        if isinstance(item, AccountFailure):
            failed += 1
            out.failures.append(item)
            out.notes.append(
                f"error: {target.name}: account {item.name} ({item.account_id}) not scanned: "
                f"{item.error_type}: {item.message}"
            )
            continue
        out.account_targets.append(item)
        if item.skipped_regions:
            out.notes.append(_skip_note(item.session.name, item.skipped_regions))
    out.notes.append(
        f"note: organization {target.name}: {len(accounts) - failed} account(s) to scan, "
        f"{failed} failed, {len(listing.skipped)} skipped"
    )


def expand_targets(
    targets: Sequence[Target],
    *,
    home_region: str = DEFAULT_HOME_REGION,
    region_request: list[str] | str | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    token_prompt: TokenPrompt = prompt_mfa_token,
    max_workers: int = DEFAULT_ORG_WORKERS,
    opener: SessionOpener | None = None,
) -> ExpandedTargets:
    """Open every target and resolve its regions.

    ``opener`` defaults to ``core.session.open_session`` (tests and the CLI may
    substitute one). Plain targets raise as before; organization problems are
    returned as ``failures`` and the remaining accounts still run.
    """
    opener = opener or open_session
    out = ExpandedTargets()
    for target in targets:
        if target.organization is not None:
            continue
        session = opener(
            target, home_region=home_region, max_attempts=max_attempts, token_prompt=token_prompt
        )
        regions, skipped = session.resolve_regions(region_request)
        if skipped:
            out.notes.append(_skip_note(target.name, skipped))
        out.account_targets.append(
            AccountTarget(session=session, regions=regions, skipped_regions=skipped)
        )
    org_targets = [t for t in targets if t.organization is not None]
    if not org_targets:
        return out
    seen: dict[str, str] = {}
    for t in out.account_targets:
        account_id = _safe_account_id(t.session)
        if account_id:
            seen.setdefault(account_id, t.session.name)
    for target in org_targets:
        _expand_organization(
            target,
            out,
            seen,
            opener=opener,
            home_region=home_region,
            max_attempts=max_attempts,
            token_prompt=token_prompt,
            region_request=region_request,
            max_workers=max_workers,
        )
    return out


def accounts_status(result: RunResult, expanded: ExpandedTargets) -> dict[str, Any]:
    """Per-account check status counts plus failed and skipped accounts.

    For each scanned account, each check's results for that account are
    aggregated with the normal status rules and counted.
    """
    entries: dict[str, dict[str, Any]] = {}
    counts: dict[str, Counter[str]] = {}
    for t in expanded.account_targets:
        account_id = _safe_account_id(t.session)
        entries.setdefault(
            account_id,
            {
                "account_id": account_id,
                "name": t.session.name,
                **({"organization": t.organization} if t.organization else {}),
                "status": "SCANNED",
            },
        )
        counts.setdefault(account_id, Counter())
    for outcome in result.outcomes:
        per_account: dict[str, list[Any]] = {}
        for res in outcome.results:
            per_account.setdefault(res.account_id, []).append(res)
        for account_id, results in per_account.items():
            status, _ = aggregate(results, outcome.entry.automation)
            counts.setdefault(account_id, Counter())[status.value] += 1
            entries.setdefault(
                account_id, {"account_id": account_id, "name": account_id, "status": "SCANNED"}
            )
    accounts: list[dict[str, Any]] = [
        {**entries[a], "status_counts": dict(sorted(counts[a].items()))} for a in entries
    ]
    for f in expanded.failures:
        entry = f.to_dict()
        for key in ("regions", "skipped_regions"):
            entry.pop(key)
        accounts.append(entry)
    for s in expanded.skipped:
        entry = s.to_dict()
        for key in ("regions", "skipped_regions"):
            entry.pop(key)
        accounts.append(entry)
    totals = Counter(str(a["status"]) for a in accounts)
    return {"accounts": accounts, "totals": dict(sorted(totals.items()))}


def apply_expansion(result: RunResult, expanded: ExpandedTargets) -> RunResult:
    """Record failed and skipped accounts in the run (``RunInfo.accounts`` and
    ``summary_extras["accounts_status"]``) so they cannot read as clean."""
    result.info.accounts.extend(f.to_dict() for f in expanded.failures)
    result.info.accounts.extend(s.to_dict() for s in expanded.skipped)
    result.summary_extras["accounts_status"] = accounts_status(result, expanded)
    return result
