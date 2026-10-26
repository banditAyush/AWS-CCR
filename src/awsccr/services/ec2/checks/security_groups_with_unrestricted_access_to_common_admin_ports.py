"""EC2-08: Security Groups with unrestricted access to Common Admin Ports (overlap owner)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.sg_exposure import evaluate_port_exposure

DEFAULT_ADMIN_PORTS = [22, 3389]


class SecurityGroupsWithUnrestrictedAccessToCommonAdminPorts(Check):
    id = "EC2-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        ports = [int(p) for p in ctx.threshold("admin_ports", DEFAULT_ADMIN_PORTS)]
        return evaluate_port_exposure(ctx, ports, "admin")
