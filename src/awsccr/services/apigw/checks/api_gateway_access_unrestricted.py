"""APIGW-04: API Gateway access unrestricted (partial).

Per REST API: a non-PRIVATE endpoint with no resource policy, or with a policy
allowing Principal "*" without conditions, is unrestricted. Method-level
authorizers are left to the reviewer (remark) (D-048).
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.collector import ApiGatewayCollector
from awsccr.services.apigw.common import endpoint_types
from awsccr.shared.iam_policy import statements
from awsccr.shared.s3 import is_public_principal


def policy_doc(api: dict[str, Any]) -> dict[str, Any] | None:
    text = api.get("policy")
    if not text:
        return None
    try:
        doc = json.loads(str(text).replace('\\"', '"'))
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


class ApiGatewayAccessUnrestricted(Check):
    id = "APIGW-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        apis = ctx.collector(ApiGatewayCollector).rest_apis()
        if not apis:
            result.note("No API Gateway REST APIs in this region.")
        for api in apis:
            types = endpoint_types(api)
            doc = policy_doc(api)
            open_ = [
                str(s.get("Sid") or "(no Sid)")
                for s in statements(doc)
                if s.get("Effect") == "Allow"
                and is_public_principal(s.get("Principal"))
                and not s.get("Condition")
            ]
            private = "PRIVATE" in types
            if private:
                compliant, reason = True, "Private endpoint (reachable only through VPC endpoints)."
            elif doc is None:
                compliant, reason = False, "Public endpoint without a resource policy."
            elif open_:
                compliant, reason = False, f"Resource policy allows anyone ({', '.join(open_)})."
            else:
                compliant, reason = True, "Resource policy restricts access; review authorizers."
            arn = f"arn:{ctx.partition}:apigateway:{ctx.api_region}::/restapis/{api['id']}"
            result.add(
                ctx.resource(
                    "apigateway-rest-api",
                    name=str(api.get("name") or api["id"]),
                    id=arn,
                    arn=arn,
                    compliant=compliant,
                    reason=reason,
                    details={
                        "endpoint_types": types,
                        "has_resource_policy": doc is not None,
                        "public_unconditional_statements": open_,
                        "api_key_source": api.get("apiKeySource"),
                    },
                )
            )
        result.note("Review method authorizers and API keys manually (remark).")
        return result
