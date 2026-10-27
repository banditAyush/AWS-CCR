"""SES API access (regional, SES v2 API)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class SesCollector(Collector):
    service = "sesv2"

    def identities(self) -> list[dict[str, Any]]:
        """Every email/domain identity (ListEmailIdentities has no boto3 paginator)."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            token: str | None = None
            while True:
                kwargs: dict[str, Any] = {"PageSize": 1000}
                if token:
                    kwargs["NextToken"] = token
                resp = self.call("list_email_identities", **kwargs)
                out.extend(resp.get("EmailIdentities", []))
                token = resp.get("NextToken")
                if not token:
                    return out

        return self.memo("identities", fetch)

    def identity(self, name: str) -> dict[str, Any]:
        """GetEmailIdentity: DKIM, verification status and sending authorization policies."""
        return self.memo(
            ("identity", name), lambda: dict(self.call("get_email_identity", EmailIdentity=name))
        )
