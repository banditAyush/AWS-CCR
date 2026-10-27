"""GLUE-01: Data CataLog Encryption.

One resource per region (the Data Catalog). Compliant only when metadata is
encrypted at rest with a customer managed key and connection passwords are
encrypted. At-rest encryption off, or connection password encryption off, is
"No encryption present"; at rest with the AWS managed key (aws/glue) is
"Encryption present, not using CMK".
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.glue.collector import GlueCollector
from awsccr.shared.kms_keys import CUSTOMER, key_manager

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


class DataCatalogEncryption(Check):
    id = "GLUE-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        settings = ctx.collector(GlueCollector).catalog_encryption()
        at_rest = settings.get("EncryptionAtRest") or {}
        mode = str(at_rest.get("CatalogEncryptionMode") or "DISABLED")
        key = at_rest.get("SseAwsKmsKeyId") or None
        pwd = settings.get("ConnectionPasswordEncryption") or {}
        pwd_on = bool(pwd.get("ReturnConnectionPasswordEncrypted"))
        details: dict[str, Any] = {
            "catalog_encryption_mode": mode,
            "kms_key_id": key,
            "connection_password_encryption": pwd_on,
            "connection_password_kms_key_id": pwd.get("AwsKmsKeyId"),
        }
        problems: list[str] = []
        condition: str | None = None
        if mode == "DISABLED":
            problems.append("metadata encryption at rest is disabled")
            condition = NO_ENCRYPTION
        else:
            # A key that cannot be described raises: the runner records ERROR.
            manager = key_manager(ctx, key) if key else "AWS"
            details["key_manager"] = manager
            if manager != CUSTOMER:
                problems.append("metadata is encrypted with the AWS managed key, not a CMK")
                condition = NOT_CMK
        if not pwd_on:
            problems.append("connection password encryption is disabled")
            condition = NO_ENCRYPTION
        summary = "; ".join(problems)
        if condition:
            details["rating_condition"] = condition
        result.add(
            ctx.resource(
                "glue-data-catalog",
                name=f"Glue Data Catalog ({ctx.api_region})",
                id=ctx.account_id,
                arn=ctx.arn("glue", "catalog"),
                compliant=not problems,
                reason=(
                    summary[:1].upper() + summary[1:] + "."
                    if problems
                    else "Metadata encrypted with a customer managed key; passwords encrypted."
                ),
                details=details,
            )
        )
        return result
