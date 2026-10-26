from __future__ import annotations

from awsccr.core.models import CheckError, CheckResult, Resource, Status
from awsccr.core.status import aggregate


def res(compliant: bool) -> Resource:
    return Resource("t", "n", "i", "123456789012", "us-east-1", compliant)


def result(*resources: Resource, errors: int = 0, status: Status | None = None) -> CheckResult:
    r = CheckResult("X-01", status=status, resources=list(resources))
    r.errors = [CheckError("AccessDenied", "denied") for _ in range(errors)]
    return r


def test_vulnerable_wins_even_with_errors() -> None:
    status, _ = aggregate([result(res(False)), result(errors=1)], "automated")
    assert status is Status.VULNERABLE


def test_error_beats_manual_and_clean() -> None:
    assert aggregate([result(res(True)), result(errors=1)], "automated")[0] is Status.ERROR
    assert aggregate([result(res(True)), result(errors=1)], "partial")[0] is Status.ERROR
    assert aggregate([result(status=Status.ERROR)], "automated")[0] is Status.ERROR


def test_non_automated_is_manual_review() -> None:
    assert aggregate([result(res(True))], "partial")[0] is Status.MANUAL_REVIEW
    assert aggregate([result()], "manual")[0] is Status.MANUAL_REVIEW


def test_task_manual_review() -> None:
    assert aggregate([result(res(True), status=Status.MANUAL_REVIEW)], "automated")[0] is (
        Status.MANUAL_REVIEW
    )


def test_no_resources_is_not_applicable_with_reason() -> None:
    r = result()
    r.note("No instances in region.")
    status, reason = aggregate([r], "automated")
    assert status is Status.NOT_APPLICABLE
    assert "No instances in region." in reason


def test_clean() -> None:
    assert aggregate([result(res(True)), result(res(True))], "automated")[0] is (
        Status.NOT_VULNERABLE
    )


def test_vulnerable_resources_property() -> None:
    r = result(res(True), res(False))
    assert [x.compliant for x in r.vulnerable_resources] == [False]
