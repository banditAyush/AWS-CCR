"""EMR-02: EMR Cluster Encryption (security configuration at rest and in transit).

No security configuration, or at-rest encryption off, is "No encryption
present". At rest with SSE-S3 or without a KMS key for local disks is "not
using CMK". In-transit encryption off is vulnerable too (D-049).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.emr.collector import EmrCollector
from awsccr.services.emr.common import Verdict, each_cluster

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


def verdict(emr: EmrCollector, cluster: dict[str, Any]) -> Verdict:
    name = cluster.get("SecurityConfiguration")
    enc = (emr.security_configuration(str(name)) if name else {}).get(
        "EncryptionConfiguration"
    ) or {}
    at_rest = bool(enc.get("EnableAtRestEncryption"))
    in_transit = bool(enc.get("EnableInTransitEncryption"))
    rest_cfg = enc.get("AtRestEncryptionConfiguration") or {}
    s3_mode = (rest_cfg.get("S3EncryptionConfiguration") or {}).get("EncryptionMode")
    disk = rest_cfg.get("LocalDiskEncryptionConfiguration") or {}
    details: dict[str, Any] = {
        "security_configuration": name,
        "at_rest": at_rest,
        "in_transit": in_transit,
        "s3_encryption_mode": s3_mode,
        "local_disk_provider": disk.get("EncryptionKeyProviderType"),
    }
    problems = []
    if not at_rest:
        details["rating_condition"] = NO_ENCRYPTION
        problems.append("at-rest encryption is off")
    elif s3_mode == "SSE-S3" or disk.get("EncryptionKeyProviderType") not in ("AwsKms", "Custom"):
        details["rating_condition"] = NOT_CMK
        problems.append("at-rest encryption does not use a KMS CMK for S3 and local disks")
    if not in_transit:
        problems.append("in-transit encryption is off")
    if problems:
        return False, "; ".join(problems).capitalize() + ".", details
    return True, "At-rest (KMS) and in-transit encryption are enabled.", details


class EmrClusterEncryption(Check):
    id = "EMR-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_cluster(ctx, ctx.result(), verdict)
