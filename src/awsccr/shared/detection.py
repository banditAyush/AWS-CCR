"""Detection posture: "would anyone notice?" (D-092).

Pure functions over a run's check outcomes (``run.outcomes``). No AWS call, no
collector access. For each (account, region), plus an account-level view for
global resources, it states whether the logging and detection services the
checks looked at were on:

- ``cloudtrail``: ``logged`` | ``not_logged`` | ``unknown``. Regional: the
  region-coverage resource of CT-04 / IAM-17 (a logging trail with management
  events applies to the region). Fallback CT-10 (per trail): no trail, or every
  trail applying to the region skips management events -> ``not_logged``.
  Account level (global resources such as IAM): CT-02 (global service events),
  with the same CT-10 fallback.
- ``cloudtrail_data_events``: CT-08 (any trail applying to the region with a
  data-event selector) and only ``logged`` when ``cloudtrail`` is ``logged``.
- ``guardduty`` / ``security_hub`` / ``config``: GUARDDUTY-01 / SECHUB-01 /
  CONFIG-01 per region: ``on`` | ``off`` | ``unknown``.
- ``alerting``: CW-02 / CW-03 (CIS CloudTrail alarms that notify a subscribed
  SNS topic): ``some`` when either is compliant, ``none`` when both ran and
  neither is, else ``unknown``.
- ``flow_logs``: VPC-02: ``on`` (every VPC), ``off`` (any VPC without),
  ``not_applicable`` (no VPC), ``unknown``.

Conservative by design: a check that did not run, errored, or has no decisive
resource gives ``unknown``; nothing is ever ``on`` or ``logged`` by default.
This is configuration posture, not live telemetry: an organization trail or a
delegated GuardDuty administrator in another account is only seen when the
scanned account's own checks see it.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awsccr.core.models import CheckResult, Resource, Status
from awsccr.shared import attack_catalog

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

GLOBAL = "global"
LOGGED, NOT_LOGGED = "logged", "not_logged"
ON, OFF = "on", "off"
SOME, NONE = "some", "none"
UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"
FIELDS = (
    "cloudtrail", "cloudtrail_data_events", "guardduty", "alerting", "security_hub", "config",
    "flow_logs",
)  # fmt: skip
TRAIL_LOGGING_CHECKS = ("CT-04", "IAM-17")  # same shared logic (owner CT-04)
REGION_COVERAGE = "cloudtrail-region-coverage"
GLOBAL_EVENTS = "cloudtrail-global-service-events"
ALARM_CHECKS = ("CW-02", "CW-03")
ON_OFF_CHECKS = {"guardduty": "GUARDDUTY-01", "security_hub": "SECHUB-01", "config": "CONFIG-01"}
SOURCE_CHECKS = (
    *TRAIL_LOGGING_CHECKS, "CT-02", "CT-08", "CT-10", *ALARM_CHECKS, *ON_OFF_CHECKS.values(),
    "VPC-02",
)  # fmt: skip


# ------------------------------------------------------------------ per-result reading


def _failed(result: CheckResult) -> bool:
    return bool(result.errors) or result.status is Status.ERROR


def _on_off(result: CheckResult | None) -> str:
    """One region's enablement resource: vulnerable -> off; clean compliant -> on."""
    if result is None:
        return UNKNOWN
    if result.vulnerable_resources:
        return OFF
    if _failed(result) or not result.resources:
        return UNKNOWN
    return ON


def _applies(resource: Resource, region: str) -> bool:
    """A trail resource (CT-08/CT-10) that applies to ``region`` (home or multi-region)."""
    return bool(resource.details.get("is_multi_region")) or resource.region == region


def _trails_without(result: CheckResult | None, region: str | None) -> bool:
    """True when the per-trail check ran cleanly and no applying trail is compliant."""
    if result is None or _failed(result) or result.status is Status.MANUAL_REVIEW:
        return False
    trails = [r for r in result.resources if region is None or _applies(r, region)]
    return not any(r.compliant for r in trails)


def _some_trail(result: CheckResult | None, region: str | None) -> bool:
    if result is None:
        return False
    trails = [r for r in result.resources if region is None or _applies(r, region)]
    return any(r.compliant for r in trails)


# ------------------------------------------------------------------ the posture


@dataclass
class Posture:
    """Detection posture of every scanned (account, region), built once per run."""

    regional: dict[tuple[str, str], dict[str, CheckResult]] = field(default_factory=dict)
    account: dict[str, dict[str, CheckResult]] = field(default_factory=dict)
    regions: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    ran: set[str] = field(default_factory=set)
    _cache: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)

    @classmethod
    def from_run(cls, run: RunResult) -> Posture:
        out = cls()
        for raw in run.info.accounts:
            acct = str(raw.get("account_id") or "")
            if acct:
                out.regions[acct].update(str(r) for r in raw.get("regions") or run.info.regions)
        for o in run.outcomes:
            cid = o.entry.check_id
            if cid not in SOURCE_CHECKS:
                continue
            out.ran.add(cid)
            for res in o.results:
                acct = res.account_id
                if res.region:
                    out.regional.setdefault((acct, res.region), {})[cid] = res
                    out.regions[acct].add(res.region)
                else:
                    out.account.setdefault(acct, {})[cid] = res
        return out

    # ---------------------------------------------------------- fields

    def _get(self, acct: str, region: str, cid: str) -> CheckResult | None:
        return self.regional.get((acct, region), {}).get(cid)

    def _acct(self, acct: str, cid: str) -> CheckResult | None:
        return self.account.get(acct, {}).get(cid)

    def cloudtrail(self, acct: str, region: str) -> str:
        decided = False
        for cid in TRAIL_LOGGING_CHECKS:
            res = self._get(acct, region, cid)
            if res is None:
                continue
            cov = [r for r in res.resources if r.resource_type == REGION_COVERAGE]
            if any(r.compliant for r in cov):
                return LOGGED
            if cov and not _failed(res):
                decided = True
        if decided or _trails_without(self._acct(acct, "CT-10"), region):
            return NOT_LOGGED
        return UNKNOWN

    def cloudtrail_global(self, acct: str) -> str:
        res = self._acct(acct, "CT-02")
        if res is not None:
            found = [r for r in res.resources if r.resource_type == GLOBAL_EVENTS]
            if any(r.compliant for r in found):
                return LOGGED
            if found and not _failed(res):
                return NOT_LOGGED
        if _trails_without(self._acct(acct, "CT-10"), None):
            return NOT_LOGGED
        return UNKNOWN

    def data_events(self, acct: str, region: str | None, cloudtrail: str) -> str:
        if cloudtrail == NOT_LOGGED:
            return NOT_LOGGED
        res = self._acct(acct, "CT-08")
        if _some_trail(res, region):
            return LOGGED if cloudtrail == LOGGED else UNKNOWN
        if _trails_without(res, region):
            return NOT_LOGGED
        return UNKNOWN

    def alerting(self, acct: str, region: str) -> str:
        results = [self._get(acct, region, cid) for cid in ALARM_CHECKS]
        if any(r is not None and any(x.compliant for x in r.resources) for r in results):
            return SOME
        if all(r is not None and r.vulnerable_resources for r in results):
            return NONE
        return UNKNOWN

    def flow_logs(self, acct: str, region: str) -> str:
        res = self._get(acct, region, "VPC-02")
        if res is not None and not res.resources and not _failed(res):
            return NOT_APPLICABLE
        return _on_off(res)

    # ---------------------------------------------------------- views

    def region(self, acct: str, region: str) -> dict[str, str]:
        key = (acct, region)
        if key not in self._cache:
            ct = self.cloudtrail(acct, region)
            posture = {
                "cloudtrail": ct,
                "cloudtrail_data_events": self.data_events(acct, region, ct),
                **{f: _on_off(self._get(acct, region, c)) for f, c in ON_OFF_CHECKS.items()},
                "alerting": self.alerting(acct, region),
                "flow_logs": self.flow_logs(acct, region),
            }
            self._cache[key] = {f: posture[f] for f in FIELDS}
        return self._cache[key]

    def global_(self, acct: str) -> dict[str, str]:
        """Account level: global service events; any region off -> off (attackers pick it)."""
        key = (acct, GLOBAL)
        if key not in self._cache:
            per = [self.region(acct, r) for r in sorted(self.regions.get(acct, set()))]
            ct = self.cloudtrail_global(acct)
            posture = {"cloudtrail": ct, "cloudtrail_data_events": self.data_events(acct, None, ct)}
            for f in ("guardduty", "security_hub", "config", "flow_logs"):
                states = {p[f] for p in per} - {NOT_APPLICABLE}
                if OFF in states:
                    posture[f] = OFF
                elif states == {ON}:
                    posture[f] = ON
                elif not states and per:
                    posture[f] = NOT_APPLICABLE if f == "flow_logs" else UNKNOWN
                else:
                    posture[f] = UNKNOWN
            alerts = {p["alerting"] for p in per}
            if SOME in alerts:
                posture["alerting"] = SOME
            elif alerts == {NONE}:
                posture["alerting"] = NONE
            else:
                posture["alerting"] = UNKNOWN
            self._cache[key] = {f: posture[f] for f in FIELDS}
        return self._cache[key]

    def get(self, acct: str, region: str | None) -> dict[str, str]:
        if not region or region == GLOBAL:
            return self.global_(acct)
        return self.region(acct, region)

    def table(self) -> list[dict[str, str]]:
        """Every known (account, region) plus the account-level row, for the artifact."""
        rows = []
        for acct in sorted(self.regions):
            rows.append({"account_id": acct, "region": GLOBAL, **self.global_(acct)})
            for region in sorted(self.regions[acct]):
                rows.append({"account_id": acct, "region": region, **self.region(acct, region)})
        return rows


# ------------------------------------------------------------------ verdicts


def verdict(posture: dict[str, str]) -> tuple[bool, bool]:
    """``(undetected, detection_unknown)`` for a path in a place with this posture.

    Undetected: CloudTrail is not logging, or GuardDuty is off and no alarm would
    fire. Unknown: neither undetected nor provably visible (CloudTrail logged and
    GuardDuty on or an alarm present).
    """
    ct, gd, al = posture["cloudtrail"], posture["guardduty"], posture["alerting"]
    undetected = ct == NOT_LOGGED or (gd == OFF and al == NONE)
    visible = ct == LOGGED and (gd == ON or al == SOME)
    return undetected, not undetected and not visible


CT_TEXT = {LOGGED: "logged", NOT_LOGGED: "not logged", UNKNOWN: "logging unknown"}
LABELS = {"cloudtrail": "CloudTrail", "guardduty": "GuardDuty", "alerting": "CloudWatch alarms"}
GD_TEXT = {ON: "GuardDuty on", OFF: "GuardDuty off", UNKNOWN: "GuardDuty state unknown"}


def _where(scope: str) -> str:
    return "in this account" if scope == GLOBAL else "in this region"


def seen_by(technique_ids: list[str], posture: dict[str, str], scope: str) -> list[str]:
    """What would see the path's techniques (from the attack catalog), with its state here."""
    out: list[str] = []
    ct = CT_TEXT.get(posture["cloudtrail"], posture["cloudtrail"])
    de = CT_TEXT.get(posture["cloudtrail_data_events"], posture["cloudtrail_data_events"])
    gd_state = GD_TEXT.get(posture["guardduty"], posture["guardduty"])
    if posture["guardduty"] == OFF and scope == GLOBAL:
        gd_state = "GuardDuty off in at least one region"
    else:
        gd_state = f"{gd_state} {_where(scope)}"
    for tid in technique_ids:
        entry = attack_catalog.technique(tid) or {}
        vis = str(entry.get("visibility") or "")
        low = vis.lower()
        data = "data event" in low
        if "cloudtrail" in low and (not data or "management" in low):
            out.append(f"CloudTrail management events ({ct})")
        if data:
            out.append(f"CloudTrail data events ({de})")
        for finding in entry.get("guardduty") or []:
            out.append(f"GuardDuty {finding} ({gd_state})")
    if not out:
        out = [f"CloudTrail management events ({ct})"]
    if posture["alerting"] == SOME:
        out.append("CloudWatch alarms on CloudTrail changes or sign-in failures (present)")
    return list(dict.fromkeys(out))


def summary(posture: dict[str, str], undetected: bool, unknown: bool, scope: str) -> str:
    where = _where(scope)
    if undetected:
        if posture["cloudtrail"] == NOT_LOGGED:
            return f"Likely unnoticed: CloudTrail does not log management events {where}."
        return f"Likely unnoticed: GuardDuty is off and no CloudTrail alarm is set {where}."
    if unknown:
        missing = [label for f, label in LABELS.items() if posture[f] == UNKNOWN]
        return (
            f"Detection unknown: the checks for {', '.join(missing or ['CloudTrail'])} "
            f"did not run or could not decide {where}."
        )
    seen = ["CloudTrail"]
    if posture["guardduty"] == ON:
        seen.append("GuardDuty")
    if posture["alerting"] == SOME:
        seen.append("CloudWatch alarms")
    return f"Would be visible to {' and '.join(seen)} {where} (if someone reviews them)."


def annotate(path: dict[str, Any], posture: Posture) -> None:
    """Add ``attack_catalog_ids``, ``detection``, ``undetected`` and ``detection_unknown``."""
    ids = attack_catalog.ids_for(f"ap:{path['rule']}")
    region = str(path.get("region") or GLOBAL)
    scope = GLOBAL if region == GLOBAL else "region"
    state = posture.get(str(path.get("account_id") or ""), region)
    undetected, unknown = verdict(state)
    path["attack_catalog_ids"] = ids
    path["attack_catalog_ids_text"] = ", ".join(ids)
    path["undetected"] = undetected
    path["detection_unknown"] = unknown
    path["detection"] = {
        "scope": "account" if scope == GLOBAL else "region",
        "posture": dict(state),
        "seen_by": seen_by(ids, state, scope),
        "undetected": undetected,
        "detection_unknown": unknown,
        "summary": summary(state, undetected, unknown, scope),
    }
