"""SSM-01: Parameter encryption.

String and StringList parameters are "No encryption present" (every one is
flagged; ``name_suggests_secret`` helps the reviewer triage). SecureString with
the AWS managed key (alias/aws/ssm) is "Encryption present, not using CMK".
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ssm.collector import SsmCollector
from awsccr.shared.kms_keys import CUSTOMER, key_manager

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"
SECRET_HINT = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|"
    r"credential|cred|auth|conn(ection)?[-_]?str",
    re.IGNORECASE,
)


class ParameterEncryption(Check):
    id = "SSM-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        params = ctx.collector(SsmCollector).parameters()
        if not params:
            result.note("No SSM parameters in this region.")
        for param in params:
            name = str(param["Name"])
            kind = str(param.get("Type") or "String")
            key = param.get("KeyId") or None
            details: dict[str, Any] = {
                "type": kind,
                "tier": param.get("Tier"),
                "kms_key_id": key,
                "name_suggests_secret": bool(SECRET_HINT.search(name)),
            }
            if kind != "SecureString":
                details["rating_condition"] = NO_ENCRYPTION
                compliant, reason = False, f"{kind} parameter is stored unencrypted."
            else:
                try:
                    manager = key_manager(ctx, str(key or "alias/aws/ssm"))
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
                    continue
                details["key_manager"] = manager
                if manager == CUSTOMER:
                    compliant, reason = True, "SecureString encrypted with a customer managed key."
                else:
                    details["rating_condition"] = NOT_CMK
                    compliant = False
                    reason = "SecureString encrypted with the AWS managed key (aws/ssm)."
            path = name if name.startswith("/") else f"/{name}"
            result.add(
                ctx.resource(
                    "ssm-parameter",
                    name=name,
                    id=name,
                    arn=str(param.get("ARN") or ctx.arn("ssm", f"parameter{path}")),
                    compliant=compliant,
                    reason=reason,
                    details=details,
                )
            )
        if any(r.details.get("type") != "SecureString" for r in result.vulnerable_resources):
            result.note(
                "Reviewer: every String/StringList parameter is flagged; "
                "name_suggests_secret marks likely sensitive names."
            )
        return result
