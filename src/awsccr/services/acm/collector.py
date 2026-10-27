"""ACM API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class AcmCollector(Collector):
    service = "acm"

    def _key_types(self) -> list[str]:
        """Every key algorithm: ListCertificates returns only RSA_2048 by default."""
        shape = self.client().meta.service_model.shape_for("KeyAlgorithm")
        return [str(k) for k in getattr(shape, "enum", [])]

    def certificates(self) -> list[dict[str, Any]]:
        """Full DescribeCertificate details for every certificate (all statuses)."""

        def fetch() -> list[dict[str, Any]]:
            summaries = self.paginate(
                "list_certificates",
                "CertificateSummaryList",
                Includes={"keyTypes": self._key_types()},
            )
            return [self.describe(str(s["CertificateArn"])) for s in summaries]

        return self.memo("certificates", fetch)

    def describe(self, arn: str) -> dict[str, Any]:
        return self.memo(
            ("cert", arn),
            lambda: dict(
                self.call("describe_certificate", CertificateArn=arn).get("Certificate", {})
            ),
        )
