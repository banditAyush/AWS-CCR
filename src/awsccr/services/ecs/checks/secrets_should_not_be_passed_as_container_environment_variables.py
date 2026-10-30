"""ECS-10: Secrets should not be passed as container environment variables.

Scans each container's plain ``environment`` with ``core.redact.scan_mapping``
(sensitive key names and secret-looking values). Only the finding type, key
and a masked preview are kept. ``secrets`` (Secrets Manager / Parameter Store
references) are the compliant pattern. ``environmentFiles`` live in S3 and are
listed for the reviewer but not read.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.core.redact import scan_mapping
from awsccr.services.ecs.common import Verdict, each_task_definition


def evaluate(td: dict[str, Any]) -> Verdict:
    findings: list[dict[str, str]] = []
    env_files: dict[str, int] = {}
    containers = list(td.get("containerDefinitions") or [])
    for c in containers:
        name = str(c.get("name"))
        env = {str(e.get("name")): e.get("value") for e in c.get("environment") or []}
        findings.extend(f.as_dict() for f in scan_mapping(env, f"container {name}"))
        if c.get("environmentFiles"):
            env_files[name] = len(c["environmentFiles"])
    details: dict[str, Any] = {"findings": findings, "environment_files_not_scanned": env_files}
    if findings:
        keys = sorted({f["location"] for f in findings})
        return (
            False,
            f"{len(findings)} secret-like environment variable(s): {', '.join(keys)}.",
            details,
        )
    reason = f"No secret-like environment variables in {len(containers)} container(s)."
    if env_files:
        reason += " Environment files in S3 were not scanned."
    return True, reason, details


class SecretsShouldNotBePassedAsContainerEnvironmentVariables(Check):
    id = "ECS-10"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        each_task_definition(ctx, result, evaluate)
        if any(r.details.get("environment_files_not_scanned") for r in result.resources):
            result.note("Some containers load environment files from S3; review them manually.")
        return result
