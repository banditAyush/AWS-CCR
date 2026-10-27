"""Amazon Inspector (v2) API access (regional).

Inspector Classic is retired and not read.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class InspectorCollector(Collector):
    service = "inspector2"

    def account_status(self) -> dict[str, Any]:
        """This account's Inspector state and per-scan-type resource state.

        BatchGetAccountStatus is read-only but does not start with a read
        prefix; it needs a READ_ONLY_EXCEPTIONS entry (see agent notes).
        """

        def fetch() -> dict[str, Any]:
            resp = self.call("batch_get_account_status", accountIds=[self.account_id])
            for account in resp.get("accounts") or []:
                if account.get("accountId") == self.account_id:
                    return dict(account)
            return {}

        return self.memo("account_status", fetch)

    def filters(self) -> list[dict[str, Any]]:
        return self.memo("filters", lambda: self.paginate("list_filters", "filters"))

    def inactive_coverage(self) -> list[dict[str, Any]]:
        """Resources Inspector knows about but is not scanning (scan status INACTIVE)."""
        return self.memo(
            "inactive_coverage",
            lambda: self.paginate(
                "list_coverage",
                "coveredResources",
                filterCriteria={"scanStatusCode": [{"comparison": "EQUALS", "value": "INACTIVE"}]},
            ),
        )
