"""Elastic Load Balancing API access (regional): Classic (elb) and v2 (elbv2).

Load balancers are normalised to ``LoadBalancer`` records so checks treat both
generations alike (D-046).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from awsccr.core.collector import Collector


@dataclass
class LoadBalancer:
    name: str
    arn: str
    kind: str  # classic | application | network | gateway
    security_groups: list[str] = field(default_factory=list)
    scheme: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def resource_type(self) -> str:
        return "elb-classic" if self.kind == "classic" else f"elbv2-{self.kind}"


class ElbCollector(Collector):
    service = "elbv2"

    def v2_load_balancers(self) -> list[dict[str, Any]]:
        return self.memo("v2", lambda: self.paginate("describe_load_balancers", "LoadBalancers"))

    def classic_load_balancers(self) -> list[dict[str, Any]]:
        return self.memo(
            "classic",
            lambda: self.paginate(
                "describe_load_balancers", "LoadBalancerDescriptions", service="elb"
            ),
        )

    def load_balancers(self, arn_prefix: str) -> list[LoadBalancer]:
        """Classic and v2 load balancers. ``arn_prefix`` builds Classic ARNs."""
        out = [
            LoadBalancer(
                name=lb["LoadBalancerName"],
                arn=f"{arn_prefix}loadbalancer/{lb['LoadBalancerName']}",
                kind="classic",
                security_groups=list(lb.get("SecurityGroups", [])),
                scheme=lb.get("Scheme"),
                raw=lb,
            )
            for lb in self.classic_load_balancers()
        ]
        out += [
            LoadBalancer(
                name=lb["LoadBalancerName"],
                arn=lb["LoadBalancerArn"],
                kind=str(lb.get("Type", "application")),
                security_groups=list(lb.get("SecurityGroups", [])),
                scheme=lb.get("Scheme"),
                raw=lb,
            )
            for lb in self.v2_load_balancers()
        ]
        return out

    def v2_attributes(self, arn: str) -> dict[str, str]:
        return self.memo(
            ("v2attrs", arn),
            lambda: {
                a["Key"]: str(a.get("Value", ""))
                for a in self.call("describe_load_balancer_attributes", LoadBalancerArn=arn).get(
                    "Attributes", []
                )
            },
        )

    def classic_attributes(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("classic_attrs", name),
            lambda: dict(
                self.call(
                    "describe_load_balancer_attributes", service="elb", LoadBalancerName=name
                ).get("LoadBalancerAttributes", {})
            ),
        )

    def listeners(self, arn: str) -> list[dict[str, Any]]:
        return self.memo(
            ("listeners", arn),
            lambda: self.paginate("describe_listeners", "Listeners", LoadBalancerArn=arn),
        )

    def rules(self, listener_arn: str) -> list[dict[str, Any]]:
        """Listener rules, including the default rule (DescribeRules, up to 400 per call)."""
        return self.memo(
            ("rules", listener_arn),
            lambda: self.paginate(
                "describe_rules", "Rules", ListenerArn=listener_arn, PageSize=400
            ),
        )

    def ssl_policy_protocols(self, name: str) -> list[str]:
        def fetch() -> list[str]:
            policies = self.paginate("describe_ssl_policies", "SslPolicies", Names=[name])
            return [str(p) for p in (policies[0].get("SslProtocols", []) if policies else [])]

        return self.memo(("ssl_policy", name), fetch)

    def classic_policies(self, name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("classic_policies", name),
            lambda: list(
                self.call(
                    "describe_load_balancer_policies", service="elb", LoadBalancerName=name
                ).get("PolicyDescriptions", [])
            ),
        )
