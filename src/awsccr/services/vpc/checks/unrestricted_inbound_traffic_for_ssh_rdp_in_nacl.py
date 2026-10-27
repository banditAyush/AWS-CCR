"""VPC-05: Unrestricted inbound traffic for SSH/RDP in NACL.

Every network ACL (default and custom). The remark also asks for outbound:
both directions are evaluated for the admin ports (thresholds.admin_ports).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.services.vpc.common import acl_resource
from awsccr.services.vpc.nacl import world_decision

DEFAULT_ADMIN_PORTS = [22, 3389]


class UnrestrictedInboundTrafficForSshRdpInNacl(Check):
    id = "VPC-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ports = [int(p) for p in ctx.threshold("admin_ports", DEFAULT_ADMIN_PORTS)]
        acls = ctx.collector(VpcCollector).network_acls()
        if not acls:
            result.note("No network ACLs in this region.")
        for acl in acls:
            found: dict[str, list[str]] = {"inbound": [], "outbound": []}
            for egress, direction in ((False, "inbound"), (True, "outbound")):
                for port in ports:
                    rule = world_decision(acl, egress, "6", port)
                    if rule:
                        found[direction].append(f"port {port} via {rule.describe()}")
            parts = [f"{d}: {', '.join(v)}" for d, v in found.items() if v]
            reason = (
                "Admin ports open to anywhere (" + "; ".join(parts) + ")."
                if parts
                else "Admin ports are not open to 0.0.0.0/0 or ::/0."
            )
            result.add(
                acl_resource(
                    ctx, acl, not parts, reason, {"open_admin_ports": found, "ports": ports}
                )
            )
        return result
