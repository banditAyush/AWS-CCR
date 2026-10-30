"""AWS WAF API access.

WAFv2: REGIONAL web ACLs live in each region; CLOUDFRONT web ACLs live in
us-east-1. WAF Classic is read only by WAF-03, to find what still needs moving
to WAFv2, with one collector per client (D-072): ``waf-regional`` for regional
web ACLs and their associations, ``waf`` (global endpoint) for CloudFront ACLs.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

CLOUDFRONT_REGION = "us-east-1"
NOT_FOUND = "WAFNonexistentItemException"


class WafCollector(Collector):
    service = "wafv2"

    def _scoped_call(self, scope: str, method: str, **kwargs: Any) -> dict[str, Any]:
        region = CLOUDFRONT_REGION if scope == "CLOUDFRONT" else self.region
        return aws_helpers.call(self.client(region=region), method, **kwargs)

    def web_acls(self, scope: str) -> list[dict[str, Any]]:
        """Web ACL summaries for REGIONAL (this region) or CLOUDFRONT (us-east-1)."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            marker: str | None = None
            while True:
                kw: dict[str, Any] = {"Scope": scope, "Limit": 100}
                if marker:
                    kw["NextMarker"] = marker
                resp = self._scoped_call(scope, "list_web_acls", **kw)
                out.extend(resp.get("WebACLs", []))
                marker = resp.get("NextMarker")
                if not marker or not resp.get("WebACLs"):
                    return out

        return self.memo(("acls", scope), fetch)

    def web_acl_for_resource(self, resource_arn: str) -> dict[str, Any] | None:
        """The REGIONAL web ACL protecting a resource (ALB, API stage), or None."""

        def fetch() -> dict[str, Any] | None:
            try:
                resp = self.call("get_web_acl_for_resource", ResourceArn=resource_arn)
            except AwsCallError as exc:
                if exc.code == NOT_FOUND:
                    return None
                raise
            return resp.get("WebACL") or None

        return self.memo(("for_resource", resource_arn), fetch)

    def logging_configuration(self, scope: str, acl_arn: str) -> dict[str, Any] | None:
        def fetch() -> dict[str, Any] | None:
            try:
                resp = self._scoped_call(scope, "get_logging_configuration", ResourceArn=acl_arn)
            except AwsCallError as exc:
                if exc.code == NOT_FOUND:
                    return None
                raise
            return resp.get("LoggingConfiguration") or None

        return self.memo(("logging", acl_arn), fetch)


# ListResourcesForWebACL defaults to APPLICATION_LOAD_BALANCER only.
REGIONAL_RESOURCE_TYPES = ("APPLICATION_LOAD_BALANCER", "API_GATEWAY")


def _list_acls(list_page: Callable[..., dict[str, Any]]) -> list[dict[str, Any]]:
    """Follow NextMarker; ``list_page`` makes one ListWebACLs call."""
    out: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        kw: dict[str, Any] = {"Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        resp = list_page(**kw)
        out.extend(resp.get("WebACLs", []))
        marker = resp.get("NextMarker")
        if not marker or not resp.get("WebACLs"):
            return out


class WafClassicRegionalCollector(Collector):
    service = "waf-regional"

    def web_acls(self) -> list[dict[str, Any]]:
        return self.memo("acls", lambda: _list_acls(lambda **kw: self.call("list_web_acls", **kw)))

    def resources_for_acl(self, acl_id: str) -> list[str]:
        """ALB and API Gateway stage ARNs associated with a Classic web ACL."""

        def fetch() -> list[str]:
            arns: list[str] = []
            for rtype in REGIONAL_RESOURCE_TYPES:
                resp = self.call("list_resources_for_web_acl", WebACLId=acl_id, ResourceType=rtype)
                arns.extend(str(a) for a in resp.get("ResourceArns", []))
            return arns

        return self.memo(("resources", acl_id), fetch)


class WafClassicGlobalCollector(Collector):
    service = "waf"

    def web_acls(self) -> list[dict[str, Any]]:
        def page(**kw: Any) -> dict[str, Any]:
            return aws_helpers.call(self.client(region=CLOUDFRONT_REGION), "list_web_acls", **kw)

        return self.memo("acls", lambda: _list_acls(page))
