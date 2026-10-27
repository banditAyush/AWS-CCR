"""ELB-03: App Load balancer using insecure SSL Protocols.

HTTPS/TLS listeners on Application and Network load balancers (security
policy protocols) and HTTPS/SSL listeners on Classic load balancers (policy
attributes). SSLv3, TLSv1 and TLSv1.1 are insecure (D-046).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import Verdict, evaluate_lbs, load_balancers

INSECURE = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
CLASSIC_ATTRS = {
    "Protocol-SSLv2": "SSLv2",
    "Protocol-SSLv3": "SSLv3",
    "Protocol-TLSv1": "TLSv1",
    "Protocol-TLSv1.1": "TLSv1.1",
}


def classic_insecure(elb: ElbCollector, lb: LoadBalancer) -> tuple[list[str], list[dict[str, Any]]]:
    secure_ports = [
        d
        for d in lb.raw.get("ListenerDescriptions", [])
        if str(d.get("Listener", {}).get("Protocol", "")).upper() in ("HTTPS", "SSL")
    ]
    if not secure_ports:
        return [], []
    policies = {p["PolicyName"]: p for p in elb.classic_policies(lb.name)}
    found: set[str] = set()
    listeners = []
    for d in secure_ports:
        protos: set[str] = set()
        for pname in d.get("PolicyNames", []):
            for attr in policies.get(pname, {}).get("PolicyAttributeDescriptions", []):
                name = attr.get("AttributeName")
                if name in CLASSIC_ATTRS and str(attr.get("AttributeValue")).lower() == "true":
                    protos.add(CLASSIC_ATTRS[name])
        found |= protos
        listeners.append(
            {
                "port": d["Listener"].get("LoadBalancerPort"),
                "policies": d.get("PolicyNames", []),
                "insecure": sorted(protos),
            }
        )
    return sorted(found), listeners


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict | None:
    if lb.kind == "gateway":
        return None
    if lb.kind == "classic":
        insecure, listeners = classic_insecure(elb, lb)
    else:
        insecure, listeners = [], []
        for listener in elb.listeners(lb.arn):
            policy = listener.get("SslPolicy")
            if not policy:
                continue
            bad = [p for p in elb.ssl_policy_protocols(str(policy)) if p in INSECURE]
            insecure += bad
            listeners.append(
                {
                    "port": listener.get("Port"),
                    "protocol": listener.get("Protocol"),
                    "ssl_policy": policy,
                    "insecure": bad,
                }
            )
        insecure = sorted(set(insecure))
    details = {"tls_listeners": listeners, "insecure_protocols": insecure}
    if not listeners:
        return None  # no HTTPS/TLS listener to evaluate
    if insecure:
        return False, f"TLS listeners allow {', '.join(insecure)}.", details
    return True, "TLS listeners allow TLS 1.2 or later only.", details


class AppLoadBalancerUsingInsecureSslProtocols(Check):
    id = "ELB-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_lbs(ctx, ctx.result(), load_balancers(ctx), verdict)
        if not result.resources and not result.errors:
            result.note("No HTTPS/TLS listeners in this region.")
        return result
