"""APIGW-06: API Gateway SSL Client Certs Expired."""

from __future__ import annotations

from awsccr.core import clock
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.collector import ApiGatewayCollector


class ApiGatewaySslClientCertsExpired(Check):
    id = "APIGW-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        certs = ctx.collector(ApiGatewayCollector).client_certificates()
        if not certs:
            result.note("No API Gateway client certificates in this region.")
        for cert in certs:
            cid = str(cert["clientCertificateId"])
            expires = clock.parse_timestamp(cert.get("expirationDate"))
            days = clock.age_days(expires)
            expired = days is None or days > 0
            result.add(
                ctx.resource(
                    "apigateway-client-certificate",
                    name=str(cert.get("description") or cid),
                    id=cid,
                    arn=f"arn:{ctx.partition}:apigateway:{ctx.api_region}::/clientcertificates/{cid}",
                    compliant=not expired,
                    reason=(
                        f"Expired on {expires.date().isoformat()}."
                        if expired and expires
                        else "Expiry date unknown."
                        if expired
                        else f"Valid until {expires.date().isoformat()}."
                        if expires
                        else ""
                    ),
                    details={"expiration_date": str(cert.get("expirationDate"))},
                )
            )
        return result
