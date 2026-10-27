"""RDS-07: Transport Encryption Disabled (partial).

Decided from the parameter group for engines that enforce TLS through a
parameter; other engines (Oracle uses an option group) need manual review (D-041).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.collector import RdsCollector
from awsccr.services.rds.common import (
    Verdict,
    clusters,
    engine_family,
    evaluate_each,
    instances,
    no_resources,
)

# engine family -> (parameter, values that enforce TLS)
TLS_PARAMETERS = {
    "postgres": ("rds.force_ssl", {"1"}),
    "aurora-postgresql": ("rds.force_ssl", {"1"}),
    "sqlserver": ("rds.force_ssl", {"1"}),
    "mysql": ("require_secure_transport", {"1", "on"}),
    "mariadb": ("require_secure_transport", {"1", "on"}),
    "aurora-mysql": ("require_secure_transport", {"1", "on"}),
}


class TransportEncryptionDisabled(Check):
    id = "RDS-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        rds = ctx.collector(RdsCollector)
        cluster_groups = {
            c["DBClusterIdentifier"]: c.get("DBClusterParameterGroup") for c in clusters(ctx)
        }

        def evaluate(inst: dict[str, Any]) -> Verdict:
            family = engine_family(inst.get("Engine"))
            rule = TLS_PARAMETERS.get(family)
            if rule is None:
                return (
                    True,
                    f"{family}: verify TLS enforcement manually (option group).",
                    {"manual_verification_required": True},
                )
            param, good = rule
            cluster_id = inst.get("DBClusterIdentifier")
            if cluster_id and cluster_groups.get(cluster_id):
                group = str(cluster_groups[cluster_id])
                value = rds.cluster_parameters(group).get(param)
                source = f"cluster parameter group {group}"
            else:
                groups = [g["DBParameterGroupName"] for g in inst.get("DBParameterGroups", [])]
                group = groups[0] if groups else ""
                value = rds.parameters(group).get(param) if group else None
                source = f"parameter group {group or '(none)'}"
            details = {"parameter": param, "value": value, "source": source}
            if str(value).lower() in good:
                return True, f"{param}={value} in {source}.", details
            return False, f"TLS not enforced: {param}={value} in {source}.", details

        result = evaluate_each(ctx, ctx.result(), instances(ctx), evaluate)
        result.note("Parameter-based engines are decided automatically; others need manual review.")
        no_resources(result)
        return result
