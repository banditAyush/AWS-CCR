"""Every non-retired catalog ID has a registered check or a DEFERRED.md entry."""

from __future__ import annotations

from awsccr.core.catalog import default_catalog
from awsccr.core.coverage import coverage, load_deferred
from awsccr.core.registry import discover

# Tightened as services land; True at completion (runbook).
STRICT = False


def test_catalog_coverage() -> None:
    cov = coverage(default_catalog(), discover(default_catalog()), load_deferred())
    assert not cov.deferred_and_registered, cov.deferred_and_registered
    assert not cov.deferred_unknown, cov.deferred_unknown
    assert not cov.deferred_without_reason, cov.deferred_without_reason
    if STRICT:
        assert not cov.missing, f"unimplemented and not deferred: {cov.missing}"
