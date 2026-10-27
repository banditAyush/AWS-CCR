"""API Gateway (REST, v1) API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class ApiGatewayCollector(Collector):
    service = "apigateway"

    def rest_apis(self) -> list[dict[str, Any]]:
        return self.memo("rest_apis", lambda: self.paginate("get_rest_apis", "items"))

    def stages(self, api_id: str) -> list[dict[str, Any]]:
        return self.memo(
            ("stages", api_id),
            lambda: list(self.call("get_stages", restApiId=api_id).get("item", [])),
        )

    def client_certificates(self) -> list[dict[str, Any]]:
        return self.memo("client_certs", lambda: self.paginate("get_client_certificates", "items"))

    def v2_apis(self) -> list[dict[str, Any]]:
        return self.memo(
            "v2_apis", lambda: self.paginate("get_apis", "Items", service="apigatewayv2")
        )

    def v2_stages(self, api_id: str) -> list[dict[str, Any]]:
        return self.memo(
            ("v2_stages", api_id),
            lambda: self.paginate("get_stages", "Items", service="apigatewayv2", ApiId=api_id),
        )
