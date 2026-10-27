"""Helpers shared by the ACM checks."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.models import Resource


def cert_name(cert: dict[str, Any]) -> str:
    """Domain plus the certificate ID suffix (several certificates can share a domain)."""
    arn = str(cert.get("CertificateArn", ""))
    return f"{cert.get('DomainName') or 'certificate'} ({arn.rsplit('/', 1)[-1]})"


def cert_resource(
    ctx: CheckContext,
    cert: dict[str, Any],
    compliant: bool,
    reason: str,
    details: dict[str, Any],
) -> Resource:
    arn = str(cert.get("CertificateArn", ""))
    return ctx.resource(
        "acm-certificate",
        name=cert_name(cert),
        id=arn,
        arn=arn,
        compliant=compliant,
        reason=reason,
        details={
            "domain": cert.get("DomainName"),
            "type": cert.get("Type"),
            "status": cert.get("Status"),
            "in_use_by": list(cert.get("InUseBy") or []),
            "not_after": str(cert.get("NotAfter")) if cert.get("NotAfter") else None,
            **details,
        },
    )
