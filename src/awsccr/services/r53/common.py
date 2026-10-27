"""Helpers shared by the Route 53 checks (global; one resource per hosted zone)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.r53.collector import R53Collector, zone_id

# (compliant, reason, details) for one hosted zone; None skips the zone.
Verdict = tuple[bool, str, dict[str, Any]]


def domain(name: str) -> str:
    return name.rstrip(".").lower()


def is_private(zone: dict[str, Any]) -> bool:
    return bool((zone.get("Config") or {}).get("PrivateZone"))


def zone_arn(ctx: CheckContext, zid: str) -> str:
    return f"arn:{ctx.partition}:route53:::hostedzone/{zid}"


def zone_name(zone: dict[str, Any]) -> str:
    """Domain plus ID: public and private zones (or several private ones) share names."""
    return f"{domain(str(zone['Name']))} ({zone_id(zone)})"


def each_zone(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[R53Collector, dict[str, Any]], Verdict | None],
    skipped_note: str = "",
) -> CheckResult:
    r53 = ctx.collector(R53Collector)
    zones = r53.hosted_zones()
    if not zones:
        result.note("No Route 53 hosted zones in the account.")
    skipped = 0
    for zone in zones:
        zid = zone_id(zone)
        try:
            verdict = evaluate(r53, zone)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if verdict is None:
            skipped += 1
            continue
        compliant, reason, details = verdict
        result.add(
            ctx.resource(
                "route53-hosted-zone",
                name=zone_name(zone),
                id=zid,
                arn=zone_arn(ctx, zid),
                compliant=compliant,
                reason=reason,
                details={
                    "domain": domain(str(zone["Name"])),
                    "private": is_private(zone),
                    **details,
                },
            )
        )
    if skipped and skipped_note:
        result.note(f"{skipped} {skipped_note}")
    return result
