"""AWS WAF (v2) API access.

REGIONAL web ACLs live in each region; CLOUDFRONT web ACLs live in us-east-1.
WAF Classic is end-of-life and not read (D-047).
"""

from __future__ import annotations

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
