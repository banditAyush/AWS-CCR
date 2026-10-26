"""Status aggregation across tasks (accounts and regions) for one check."""

from __future__ import annotations

from collections.abc import Iterable

from awsccr.core.models import CheckResult, Status


def aggregate(results: Iterable[CheckResult], automation: str) -> tuple[Status, str]:
    """Return (status, reason) following the runbook order.

    1. any vulnerable resource -> VULNERABLE (errors are still listed)
    2. any error -> ERROR
    3. catalog automation is not ``automated`` -> MANUAL_REVIEW
    4. any task asked for MANUAL_REVIEW -> MANUAL_REVIEW
    5. no resources evaluated -> NOT_APPLICABLE
    6. otherwise NOT_VULNERABLE
    """
    results = list(results)
    if any(r.vulnerable_resources for r in results):
        return Status.VULNERABLE, "One or more resources are vulnerable."
    if any(r.errors or r.status is Status.ERROR for r in results):
        return Status.ERROR, "One or more API calls or check tasks failed; see errors."
    if automation != "automated":
        return Status.MANUAL_REVIEW, (
            f"Catalog automation is '{automation}': no issue detected automatically; "
            "reviewer must verify using the attached evidence."
        )
    if any(r.status is Status.MANUAL_REVIEW for r in results):
        return Status.MANUAL_REVIEW, "The check could not decide automatically; see notes."
    if not any(r.resources for r in results):
        reasons = sorted({n for r in results for n in r.notes})
        return Status.NOT_APPLICABLE, (
            "No resources evaluated." + (" " + " ".join(reasons) if reasons else "")
        )
    return Status.NOT_VULNERABLE, "All evaluated resources are compliant."
