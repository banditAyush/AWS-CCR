"""EKS-06: EKS Secrets Not encrypted using CMKs (envelope encryption of secrets)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.services.eks.common import Verdict, evaluate_clusters


def verdict(_: EksCollector, cluster: dict[str, Any]) -> Verdict:
    keys = [
        (c.get("provider") or {}).get("keyArn")
        for c in cluster.get("encryptionConfig") or []
        if "secrets" in (c.get("resources") or [])
    ]
    details = {"secrets_kms_keys": [k for k in keys if k]}
    if any(keys):
        return True, "Kubernetes secrets use envelope encryption with a KMS key.", details
    return False, "Kubernetes secrets are not encrypted with a customer managed KMS key.", details


class EksSecretsNotEncryptedUsingCmks(Check):
    id = "EKS-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_clusters(ctx, ctx.result(), verdict)
