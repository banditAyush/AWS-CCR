"""EB-02: HTTPS not enforced for Beanstalk Load balancers.

Enforced when the load balancer has at least one encrypted listener and every
plaintext listener redirects to HTTPS. Application: HTTPS is encrypted; an HTTP
listener is accepted only if its default action and every listener rule
redirect to HTTPS (or return a fixed response) (D-053). Classic:
HTTPS/SSL encrypted, HTTP/TCP plaintext (Classic cannot redirect). Network:
TLS encrypted, TCP/UDP/TCP_UDP plaintext at the load balancer.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eb.common import Verdict, evaluate_environment_lbs
from awsccr.services.elb.collector import ElbCollector, LoadBalancer

SECURE = frozenset({"HTTPS", "SSL", "TLS"})


def redirects_to_https(actions: list[dict[str, Any]]) -> bool:
    return any(
        a.get("Type") == "redirect"
        and str((a.get("RedirectConfig") or {}).get("Protocol", "")).upper() == "HTTPS"
        for a in actions
    )


def http_rules_redirect(elb: ElbCollector, listener: dict[str, Any]) -> bool:
    """Default action and every rule redirect to HTTPS or return a fixed response."""
    if not redirects_to_https(listener.get("DefaultActions", [])):
        return False
    for rule in elb.rules(str(listener["ListenerArn"])):
        actions = rule.get("Actions", [])
        if not (
            redirects_to_https(actions) or all(a.get("Type") == "fixed-response" for a in actions)
        ):
            return False
    return True


def listener_summary(elb: ElbCollector, lb: LoadBalancer) -> list[dict[str, Any]]:
    if lb.kind == "classic":
        return [
            {"port": d["Listener"].get("LoadBalancerPort"), "protocol": d["Listener"]["Protocol"]}
            for d in lb.raw.get("ListenerDescriptions", [])
        ]
    return [
        {
            "port": item.get("Port"),
            "protocol": item.get("Protocol"),
            "redirects_to_https": str(item.get("Protocol", "")).upper() == "HTTP"
            and http_rules_redirect(elb, item),
        }
        for item in elb.listeners(lb.arn)
    ]


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict | None:
    if lb.kind == "gateway":
        return None
    listeners = listener_summary(elb, lb)
    secure = [x for x in listeners if str(x["protocol"]).upper() in SECURE]
    plain = [
        x
        for x in listeners
        if str(x["protocol"]).upper() not in SECURE and not x.get("redirects_to_https")
    ]
    details = {"listeners": listeners}
    if not secure:
        return False, "No HTTPS/TLS listener.", details
    if plain:
        ports = ", ".join(f"{x['protocol']}:{x['port']}" for x in plain)
        return False, f"Plaintext listener(s) without HTTPS redirect: {ports}.", details
    return True, "All listeners are encrypted or redirect to HTTPS.", details


class HttpsNotEnforcedForBeanstalkLoadBalancers(Check):
    id = "EB-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_environment_lbs(ctx, ctx.result(), verdict)
