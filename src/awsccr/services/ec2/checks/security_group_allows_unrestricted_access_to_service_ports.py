"""EC2-09: Security Group Allows unrestricted access to Service Ports (owner EC2-08)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.sg_exposure import evaluate_port_exposure

DEFAULT_SERVICE_PORTS = [21, 23, 25, 135, 139, 445, 1433, 1521, 2049, 3306, 5432, 6379, 9200, 27017]


class SecurityGroupAllowsUnrestrictedAccessToServicePorts(Check):
    id = "EC2-09"

    def run(self, ctx: CheckContext) -> CheckResult:
        ports = [int(p) for p in ctx.threshold("service_ports", DEFAULT_SERVICE_PORTS)]
        return evaluate_port_exposure(ctx, ports, "service")
