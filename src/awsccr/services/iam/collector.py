"""IAM and IAM Access Analyzer API access."""

from __future__ import annotations

import csv
import io
import time
from typing import Any

from awsccr.core.aws_helpers import AwsCallError, NotFound
from awsccr.core.collector import Collector
from awsccr.shared.iam_policy import AuthorizationDetails

ROOT_USER = "<root_account>"
REPORT_POLL_SECONDS = 2.0
REPORT_TIMEOUT_SECONDS = 120.0
REPORT_RETRY_CODES = frozenset({"ReportInProgress", "ReportNotPresent", "ReportExpired"})


class CredentialReportTimeout(AwsCallError):
    error_type = "CredentialReportTimeout"


class IamCollector(Collector):
    """IAM is global: one instance per account at the global home region."""

    service = "iam"
    sleep = staticmethod(time.sleep)

    def authorization_details(self) -> AuthorizationDetails:
        return self.memo(
            "auth_details",
            lambda: AuthorizationDetails.from_pages(
                self.pages(
                    "get_account_authorization_details",
                    Filter=["User", "Role", "Group", "LocalManagedPolicy", "AWSManagedPolicy"],
                )
            ),
        )

    def credential_report(self) -> list[dict[str, str]]:
        """Generate (if needed) and return the credential report rows, cached per account."""
        return self.memo("credential_report", self._fetch_credential_report)

    def _fetch_credential_report(self) -> list[dict[str, str]]:
        deadline = time.monotonic() + REPORT_TIMEOUT_SECONDS
        self.call("generate_credential_report")
        while True:
            try:
                content = self.call("get_credential_report")["Content"]
                break
            except AwsCallError as exc:
                if exc.code not in REPORT_RETRY_CODES:
                    raise
                if time.monotonic() > deadline:
                    raise CredentialReportTimeout(
                        "iam", "GetCredentialReport", exc.code, "credential report not ready"
                    ) from exc
                if exc.code != "ReportInProgress":
                    self.call("generate_credential_report")
                self.sleep(REPORT_POLL_SECONDS)
        text = content.decode("utf-8") if isinstance(content, bytes) else str(content)
        return list(csv.DictReader(io.StringIO(text)))

    def root_report_row(self) -> dict[str, str] | None:
        return next((r for r in self.credential_report() if r.get("user") == ROOT_USER), None)

    def user_report_rows(self) -> list[dict[str, str]]:
        return [r for r in self.credential_report() if r.get("user") != ROOT_USER]

    def account_summary(self) -> dict[str, int]:
        return self.memo(
            "account_summary", lambda: dict(self.call("get_account_summary")["SummaryMap"])
        )

    def virtual_mfa_devices(self) -> list[dict[str, Any]]:
        return self.memo(
            "virtual_mfa",
            lambda: self.paginate(
                "list_virtual_mfa_devices", "VirtualMFADevices", AssignmentStatus="Assigned"
            ),
        )

    def mfa_devices(self, user_name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("mfa", user_name),
            lambda: self.paginate("list_mfa_devices", "MFADevices", UserName=user_name),
        )

    def password_policy(self) -> dict[str, Any] | None:
        """The account password policy, or None when no policy is set."""

        def fetch() -> dict[str, Any] | None:
            try:
                policy: dict[str, Any] = self.call("get_account_password_policy")["PasswordPolicy"]
            except NotFound:
                return None
            return policy

        return self.memo("password_policy", fetch)

    def access_keys(self, user_name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("access_keys", user_name),
            lambda: self.paginate("list_access_keys", "AccessKeyMetadata", UserName=user_name),
        )

    def access_key_last_used(self, access_key_id: str) -> dict[str, Any]:
        return self.memo(
            ("key_last_used", access_key_id),
            lambda: dict(
                self.call("get_access_key_last_used", AccessKeyId=access_key_id).get(
                    "AccessKeyLastUsed", {}
                )
            ),
        )

    def ssh_public_keys(self, user_name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("ssh_keys", user_name),
            lambda: self.paginate("list_ssh_public_keys", "SSHPublicKeys", UserName=user_name),
        )


class AccessAnalyzerCollector(Collector):
    """IAM Access Analyzer is regional."""

    service = "accessanalyzer"

    def analyzers(self) -> list[dict[str, Any]]:
        return self.memo("analyzers", lambda: self.paginate("list_analyzers", "analyzers"))
