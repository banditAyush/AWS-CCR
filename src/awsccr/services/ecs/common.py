"""Helpers shared by the ECS checks.

Task definition checks evaluate the newest ACTIVE revision of every family plus
any other revision a service is running (D-073), one resource per task
definition with the failing containers in ``details``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.collector import EcsCollector

Verdict = tuple[bool, str, dict[str, Any]]
# A container problem, or None when the container passes.
ContainerRule = Callable[[dict[str, Any], dict[str, Any]], str | None]

FARGATE_PROVIDERS = {"FARGATE", "FARGATE_SPOT"}


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version))


def short_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


def os_family(td: dict[str, Any]) -> str:
    """LINUX unless runtimePlatform names a Windows family (EC2 defaults to Linux)."""
    return str((td.get("runtimePlatform") or {}).get("operatingSystemFamily") or "LINUX")


def is_windows(td: dict[str, Any]) -> bool:
    return os_family(td).startswith("WINDOWS")


def all_services(ctx: CheckContext, result: CheckResult) -> list[dict[str, Any]]:
    """Every service in every cluster. A cluster whose services fail is recorded and skipped."""
    ecs = ctx.collector(EcsCollector)
    out: list[dict[str, Any]] = []
    for cluster_arn in ecs.cluster_arns():
        try:
            out.extend(ecs.services(cluster_arn))
        except AwsCallError as exc:
            ctx.record_error(result, exc)
    return out


def task_definitions(ctx: CheckContext, result: CheckResult) -> list[dict[str, Any]]:
    """Latest ACTIVE revision per family plus revisions in use by services."""
    ecs = ctx.collector(EcsCollector)
    arns = set(ecs.latest_task_definition_arns())
    try:
        for cluster_arn in ecs.cluster_arns():
            for svc in ecs.services(cluster_arn):
                if svc.get("taskDefinition"):
                    arns.add(str(svc["taskDefinition"]))
    except AwsCallError as exc:
        ctx.record_error(result, exc)
        result.note("Services could not be read; only the latest revision per family is checked.")
    out: list[dict[str, Any]] = []
    for arn in sorted(arns):
        try:
            out.append(ecs.task_definition(arn))
        except AwsCallError as exc:
            ctx.record_error(result, exc)
    return out


def each_task_definition(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any]], Verdict | None],
) -> CheckResult:
    """Add one resource per task definition; ``evaluate`` returns None to skip one."""
    tds = task_definitions(ctx, result)
    if not tds:
        result.note("No ACTIVE ECS task definitions in this region.")
    skipped = 0
    for td in tds:
        verdict = evaluate(td)
        if verdict is None:
            skipped += 1
            continue
        compliant, reason, details = verdict
        arn = str(td.get("taskDefinitionArn", ""))
        result.add(
            ctx.resource(
                "ecs-task-definition",
                name=f"{td.get('family')}:{td.get('revision')}",
                id=arn,
                arn=arn,
                compliant=compliant,
                reason=reason,
                details={
                    "network_mode": td.get("networkMode"),
                    "os_family": os_family(td),
                    "requires_compatibilities": td.get("requiresCompatibilities") or [],
                    **details,
                },
            )
        )
    if skipped:
        result.note(f"{skipped} task definition(s) not applicable to this check were skipped.")
    return result


def evaluate_containers(td: dict[str, Any], rule: ContainerRule) -> Verdict:
    """Fail a task definition when any of its containers breaks ``rule``."""
    containers = list(td.get("containerDefinitions") or [])
    failing: dict[str, str] = {}
    for c in containers:
        problem = rule(td, c)
        if problem:
            failing[str(c.get("name"))] = problem
    details = {"containers": [c.get("name") for c in containers], "failing": failing}
    if failing:
        names = ", ".join(sorted(failing))
        return False, f"{len(failing)} of {len(containers)} container(s) fail: {names}.", details
    return True, f"All {len(containers)} container(s) pass.", details


def container_rule(ctx: CheckContext, result: CheckResult, rule: ContainerRule) -> CheckResult:
    return each_task_definition(ctx, result, lambda td: evaluate_containers(td, rule))


def uses_fargate(svc: dict[str, Any]) -> bool:
    if svc.get("launchType") == "FARGATE":
        return True
    providers = {p.get("capacityProvider") for p in svc.get("capacityProviderStrategy") or []}
    return bool(providers) and providers <= FARGATE_PROVIDERS


def each_service(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any]], Verdict | None],
    applies_to: str = "",
) -> CheckResult:
    """One resource per service; ``evaluate`` returns None for services it does not apply to."""
    services = all_services(ctx, result)
    skipped = 0
    for svc in services:
        verdict = evaluate(svc)
        if verdict is None:
            skipped += 1
            continue
        compliant, reason, details = verdict
        arn = str(svc.get("serviceArn", ""))
        cluster = short_name(str(svc.get("clusterArn", "")))
        result.add(
            ctx.resource(
                "ecs-service",
                name=f"{cluster}/{svc.get('serviceName')}",
                id=arn,
                arn=arn,
                compliant=compliant,
                reason=reason,
                details={
                    "cluster": cluster,
                    "launch_type": svc.get("launchType"),
                    "capacity_provider_strategy": svc.get("capacityProviderStrategy") or [],
                    "task_definition": svc.get("taskDefinition"),
                    **details,
                },
            )
        )
    if not services and not result.errors:
        result.note("No ECS services in this region.")
    elif skipped and not result.resources:
        result.note(f"No {applies_to or 'applicable'} ECS services ({skipped} skipped).")
    elif skipped:
        result.note(f"{skipped} service(s) skipped: not {applies_to or 'applicable'}.")
    return result
