"""Detection posture, "would anyone notice?" (D-092): pure logic over check outcomes."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.catalog import default_catalog
from awsccr.core.models import CheckError, CheckResult, Resource, Status
from awsccr.core.runner import CheckOutcome, RunInfo, RunResult
from awsccr.rating import resolve
from awsccr.shared import attack_catalog
from awsccr.shared import detection as d
from tests.conftest import FAKE_ACCOUNT

ACCT = FAKE_ACCOUNT
EAST, WEST, SOUTH = "us-east-1", "eu-west-1", "ap-south-1"
T = "2026-01-01T00:00:00Z"


def res(rtype: str, compliant: bool, region: str | None = EAST, **details: Any) -> Resource:
    return Resource(rtype, rtype, f"{rtype}-{region}", ACCT, region, compliant, details=details)


def result(
    check_id: str,
    region: str | None,
    *resources: Resource,
    errors: int = 0,
    status: Status | None = None,
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=status,
        resources=list(resources),
        errors=[CheckError("AccessDenied", "no", ACCT, region)] * errors,
        account_id=ACCT,
        region=region,
    )


def outcome(check_id: str, *results: CheckResult) -> CheckOutcome:
    entry = default_catalog().get(check_id)
    return CheckOutcome(entry, resolve(entry, None), Status.VULNERABLE, "", list(results), T, T)


def run(*outcomes: CheckOutcome, regions: tuple[str, ...] = (EAST,)) -> RunResult:
    info = RunInfo(
        client="Acme",
        accounts=[{"name": "test", "account_id": ACCT, "regions": list(regions)}],
        regions=list(regions),
        global_home_region=EAST,
        started_at=T,
        ended_at=T,
    )
    return RunResult(info=info, outcomes=list(outcomes))


def posture(*outcomes: CheckOutcome, region: str = EAST, **kw: Any) -> dict[str, str]:
    return d.Posture.from_run(run(*outcomes, **kw)).get(ACCT, region)


def coverage(check_id: str, covered: bool, region: str = EAST, errors: int = 0) -> CheckOutcome:
    cov = res(d.REGION_COVERAGE, covered, region)
    return outcome(check_id, result(check_id, region, cov, errors=errors))


def trails(check_id: str, *resources: Resource, errors: int = 0) -> CheckOutcome:
    return outcome(check_id, result(check_id, None, *resources, errors=errors))


def on_off(check_id: str, region: str, on: bool | None) -> CheckResult:
    """``None`` means the task errored without deciding."""
    if on is None:
        return result(check_id, region, errors=1, status=Status.ERROR)
    return result(check_id, region, res(check_id.lower(), on, region))


# ------------------------------------------------------------------ CloudTrail


def test_nothing_ran_is_unknown_everywhere() -> None:
    p = posture()
    assert set(p) == set(d.FIELDS)
    assert set(p.values()) == {d.UNKNOWN}
    assert d.verdict(p) == (False, True)


@pytest.mark.parametrize("cid", d.TRAIL_LOGGING_CHECKS)
def test_cloudtrail_region_coverage(cid: str) -> None:
    assert posture(coverage(cid, True))["cloudtrail"] == d.LOGGED
    assert posture(coverage(cid, False))["cloudtrail"] == d.NOT_LOGGED
    # Not covered but an API call failed: the missing trail may just be unreadable.
    assert posture(coverage(cid, False, errors=1))["cloudtrail"] == d.UNKNOWN
    # Covered despite an unrelated error: positive evidence wins.
    assert posture(coverage(cid, True, errors=1))["cloudtrail"] == d.LOGGED
    # Another region's result says nothing about this one.
    assert posture(coverage(cid, True, region=WEST))["cloudtrail"] == d.UNKNOWN


def test_cloudtrail_errored_task_is_unknown() -> None:
    failed = outcome("CT-04", result("CT-04", EAST, errors=1, status=Status.ERROR))
    assert posture(failed)["cloudtrail"] == d.UNKNOWN


def test_ct10_fallback() -> None:
    mgmt = "cloudtrail-trail"
    # No trail at all (clean result): nothing logs management events.
    assert posture(trails("CT-10"))["cloudtrail"] == d.NOT_LOGGED
    # A multi-region trail without management events.
    off = res(mgmt, False, WEST, is_multi_region=True)
    assert posture(trails("CT-10", off))["cloudtrail"] == d.NOT_LOGGED
    # A compliant trail only proves the selectors, not that logging is on.
    on = res(mgmt, True, WEST, is_multi_region=True)
    assert posture(trails("CT-10", on))["cloudtrail"] == d.UNKNOWN
    # A compliant single-region trail elsewhere does not apply here.
    other = res(mgmt, True, WEST, is_multi_region=False)
    assert posture(trails("CT-10", other))["cloudtrail"] == d.NOT_LOGGED
    assert posture(trails("CT-10", errors=1))["cloudtrail"] == d.UNKNOWN
    # The region-coverage check wins over the fallback.
    assert posture(trails("CT-10", off), coverage("CT-04", True))["cloudtrail"] == d.LOGGED


def test_data_events() -> None:
    data = res("cloudtrail-trail", True, WEST, is_multi_region=True)
    none = res("cloudtrail-trail", False, EAST, is_multi_region=False)
    logged = coverage("CT-04", True)
    assert posture(logged, trails("CT-08", data))["cloudtrail_data_events"] == d.LOGGED
    assert posture(logged, trails("CT-08", none))["cloudtrail_data_events"] == d.NOT_LOGGED
    assert posture(logged, trails("CT-08", errors=1))["cloudtrail_data_events"] == d.UNKNOWN
    # Data selectors on a trail are not logging when CloudTrail itself is unknown / off.
    assert posture(trails("CT-08", data))["cloudtrail_data_events"] == d.UNKNOWN
    stopped = coverage("CT-04", False)
    assert posture(stopped, trails("CT-08", data))["cloudtrail_data_events"] == d.NOT_LOGGED


def test_global_cloudtrail_uses_global_service_events() -> None:
    def ct02(compliant: bool, errors: int = 0) -> CheckOutcome:
        return trails("CT-02", res(d.GLOBAL_EVENTS, compliant, None), errors=errors)

    p = d.Posture.from_run(run(ct02(True)))
    assert p.get(ACCT, "global")["cloudtrail"] == d.LOGGED
    assert p.get(ACCT, None)["cloudtrail"] == d.LOGGED
    assert p.get(ACCT, EAST)["cloudtrail"] == d.UNKNOWN  # regional view is separate
    assert d.Posture.from_run(run(ct02(False))).global_(ACCT)["cloudtrail"] == d.NOT_LOGGED
    assert d.Posture.from_run(run(ct02(False, 1))).global_(ACCT)["cloudtrail"] == d.UNKNOWN
    assert d.Posture.from_run(run(trails("CT-10"))).global_(ACCT)["cloudtrail"] == d.NOT_LOGGED


# ------------------------------------------------------------------ GuardDuty and friends


def test_guardduty_per_region_and_account() -> None:
    gd = outcome(
        "GUARDDUTY-01",
        on_off("GUARDDUTY-01", EAST, True),
        on_off("GUARDDUTY-01", WEST, False),
        on_off("GUARDDUTY-01", SOUTH, None),
    )
    p = d.Posture.from_run(run(gd, regions=(EAST, WEST, SOUTH)))
    assert p.get(ACCT, EAST)["guardduty"] == d.ON
    assert p.get(ACCT, WEST)["guardduty"] == d.OFF
    assert p.get(ACCT, SOUTH)["guardduty"] == d.UNKNOWN
    # Any region off: an attacker can work there.
    assert p.global_(ACCT)["guardduty"] == d.OFF

    only_on = outcome("GUARDDUTY-01", on_off("GUARDDUTY-01", EAST, True))
    assert d.Posture.from_run(run(only_on)).global_(ACCT)["guardduty"] == d.ON
    # A scanned region with no result keeps the account level unknown.
    two = d.Posture.from_run(run(only_on, regions=(EAST, WEST)))
    assert two.global_(ACCT)["guardduty"] == d.UNKNOWN


def test_detector_error_without_decision_is_unknown() -> None:
    enabled = res("guardduty-detector", True)
    mixed = result("GUARDDUTY-01", EAST, enabled, errors=1)
    assert posture(outcome("GUARDDUTY-01", mixed))["guardduty"] == d.UNKNOWN
    empty = result("GUARDDUTY-01", EAST)  # no resources at all
    assert posture(outcome("GUARDDUTY-01", empty))["guardduty"] == d.UNKNOWN


@pytest.mark.parametrize(("field", "cid"), sorted(d.ON_OFF_CHECKS.items()))
def test_on_off_checks(field: str, cid: str) -> None:
    assert posture(outcome(cid, on_off(cid, EAST, True)))[field] == d.ON
    assert posture(outcome(cid, on_off(cid, EAST, False)))[field] == d.OFF
    assert posture(outcome(cid, on_off(cid, EAST, None)))[field] == d.UNKNOWN


def test_alerting() -> None:
    def alarm(cid: str, ok: bool) -> CheckOutcome:
        return outcome(cid, result(cid, EAST, res("cloudwatch-cis-alarm", ok)))

    assert posture(alarm("CW-02", True))["alerting"] == d.SOME
    assert posture(alarm("CW-02", False), alarm("CW-03", True))["alerting"] == d.SOME
    assert posture(alarm("CW-02", False), alarm("CW-03", False))["alerting"] == d.NONE
    # Only one of the two ran: another alarm may exist.
    assert posture(alarm("CW-02", False))["alerting"] == d.UNKNOWN
    failed = outcome("CW-03", result("CW-03", EAST, errors=1))
    assert posture(alarm("CW-02", False), failed)["alerting"] == d.UNKNOWN


def test_flow_logs() -> None:
    def vpc(*flags: bool, errors: int = 0) -> CheckOutcome:
        found = [Resource("vpc", f"v{i}", f"vpc-{i}", ACCT, EAST, f) for i, f in enumerate(flags)]
        return outcome("VPC-02", result("VPC-02", EAST, *found, errors=errors))

    assert posture(vpc(True, True))["flow_logs"] == d.ON
    assert posture(vpc(True, False))["flow_logs"] == d.OFF
    assert posture(vpc())["flow_logs"] == d.NOT_APPLICABLE
    assert posture(vpc(errors=1))["flow_logs"] == d.UNKNOWN


# ------------------------------------------------------------------ verdict and text


def full(**kw: str) -> dict[str, str]:
    base = dict.fromkeys(d.FIELDS, d.UNKNOWN)
    base.update(kw)
    return base


@pytest.mark.parametrize(
    ("ct", "gd", "al", "expected"),
    [
        (d.NOT_LOGGED, d.ON, d.SOME, (True, False)),
        (d.LOGGED, d.OFF, d.NONE, (True, False)),
        (d.UNKNOWN, d.OFF, d.NONE, (True, False)),
        (d.LOGGED, d.ON, d.NONE, (False, False)),
        (d.LOGGED, d.OFF, d.SOME, (False, False)),
        (d.LOGGED, d.OFF, d.UNKNOWN, (False, True)),
        (d.LOGGED, d.UNKNOWN, d.NONE, (False, True)),
        (d.UNKNOWN, d.ON, d.SOME, (False, True)),
    ],
)
def test_verdict(ct: str, gd: str, al: str, expected: tuple[bool, bool]) -> None:
    assert d.verdict(full(cloudtrail=ct, guardduty=gd, alerting=al)) == expected


def test_seen_by_uses_catalog_visibility_and_posture() -> None:
    ids = attack_catalog.ids_for("ap:ec2_imdsv1_privileged_role")
    assert ids
    off = full(cloudtrail=d.LOGGED, guardduty=d.OFF, alerting=d.NONE)
    seen = d.seen_by(ids, off, "region")
    exfil = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
    assert f"GuardDuty {exfil} (GuardDuty off in this region)" in seen
    assert "CloudTrail management events (logged)" in seen
    assert len(seen) == len(set(seen))
    glob = d.seen_by(ids, off, d.GLOBAL)
    assert f"GuardDuty {exfil} (GuardDuty off in at least one region)" in glob
    # A path with no catalog technique still names CloudTrail.
    assert d.seen_by([], full(cloudtrail=d.NOT_LOGGED), "region") == [
        "CloudTrail management events (not logged)"
    ]


def test_summary_never_claims_detection() -> None:
    texts = [
        d.summary(full(cloudtrail=d.NOT_LOGGED), True, False, "region"),
        d.summary(full(cloudtrail=d.LOGGED, guardduty=d.OFF, alerting=d.NONE), True, False, "r"),
        d.summary(full(), False, True, d.GLOBAL),
        d.summary(full(cloudtrail=d.LOGGED, guardduty=d.ON), False, False, "region"),
    ]
    assert texts[0].startswith("Likely unnoticed") and texts[1].startswith("Likely unnoticed")
    assert texts[2].startswith("Detection unknown") and "in this account" in texts[2]
    assert texts[3].startswith("Would be visible to CloudTrail and GuardDuty")
    assert not any("detected" in t.lower().replace("undetected", "") for t in texts)


def test_annotate_adds_fields() -> None:
    p = d.Posture.from_run(run(coverage("CT-04", False)))
    path: dict[str, Any] = {"rule": "ec2_imdsv1_privileged_role", "account_id": ACCT}
    path["region"] = EAST
    d.annotate(path, p)
    assert path["undetected"] is True and path["detection_unknown"] is False
    assert path["attack_catalog_ids"] == attack_catalog.ids_for("ap:ec2_imdsv1_privileged_role")
    assert path["attack_catalog_ids_text"] == ", ".join(path["attack_catalog_ids"])
    det = path["detection"]
    assert det["scope"] == "region" and det["posture"]["cloudtrail"] == d.NOT_LOGGED
    assert det["undetected"] is True and det["seen_by"] and det["summary"]


def test_table_lists_account_and_regions() -> None:
    rows = d.Posture.from_run(run(regions=(EAST, WEST))).table()
    assert [(r["account_id"], r["region"]) for r in rows] == [
        (ACCT, "global"),
        (ACCT, WEST),
        (ACCT, EAST),
    ]
