"""RDS-14: RDS instances are using Default ports."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import (
    DEFAULT_PORTS,
    Verdict,
    engine_family,
    evaluate_each,
    instances,
    no_resources,
)


def verdict(inst: dict[str, Any]) -> Verdict:
    port = (inst.get("Endpoint") or {}).get("Port") or inst.get("DbInstancePort")
    default = DEFAULT_PORTS.get(engine_family(inst.get("Engine")))
    details = {
        "port": port,
        "engine_default_port": default,
        "publicly_accessible": bool(inst.get("PubliclyAccessible")),  # rating condition
    }
    if port is None or default is None:
        return True, "Port or engine default unknown; not evaluated.", details
    if int(port) == default:
        return False, f"Uses the engine default port {default}.", details
    return True, f"Uses non-default port {port}.", details


class RdsInstancesAreUsingDefaultPorts(Check):
    id = "RDS-14"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), instances(ctx), verdict)
        no_resources(result)
        return result
