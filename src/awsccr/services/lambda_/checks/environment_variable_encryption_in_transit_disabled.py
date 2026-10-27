"""LAMBDA-04: Environment variable encryption in-transit disabled.

In-transit protection means encryption helpers: each value is KMS ciphertext
(base64 starting with the KMS blob header). Values are tested in memory only;
only variable names appear in the output (D-045).
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions

KMS_BLOB_HEADERS = (b"\x01\x02\x01\x00", b"\x01\x02\x02\x00", b"\x01\x02\x03\x00")


def looks_kms_encrypted(value: str) -> bool:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) > 40 and raw.startswith(KMS_BLOB_HEADERS)


def verdict(_: LambdaCollector, fn: dict[str, Any]) -> Verdict:
    variables: dict[str, str] = (fn.get("Environment") or {}).get("Variables") or {}
    plain = sorted(k for k, v in variables.items() if not looks_kms_encrypted(str(v)))
    details = {"variable_count": len(variables), "plaintext_variable_names": plain}
    if not variables:
        return True, "No environment variables.", details
    if plain:
        return (
            False,
            f"{len(plain)} variable(s) not encrypted with helpers: {', '.join(plain)}.",
            details,
        )
    return True, "All environment variables are KMS-encrypted (encryption helpers).", details


class EnvironmentVariableEncryptionInTransitDisabled(Check):
    id = "LAMBDA-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_functions(ctx, ctx.result(), verdict)
