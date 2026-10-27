"""WORKSPACES-01: Workspaces Storage Encryption.

A WorkSpace whose root or user volume is not encrypted is "No encryption
present". Both volumes encrypted with the AWS managed key (alias/aws/
workspaces) or with no key reported is "Encryption present, not using CMK".
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, labelled, no_resources
from awsccr.services.workspaces.collector import WorkSpacesCollector
from awsccr.shared.kms_keys import cmk_verdict


def ident(ws: dict[str, Any]) -> Ident:
    wid = str(ws["WorkspaceId"])
    return labelled(ws.get("UserName") or ws.get("WorkspaceName"), wid), wid, ""


class WorkspacesStorageEncryption(Check):
    id = "WORKSPACES-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(ws: dict[str, Any]) -> Verdict:
            root = bool(ws.get("RootVolumeEncryptionEnabled"))
            user = bool(ws.get("UserVolumeEncryptionEnabled"))
            plain = [v for v, on in (("root", root), ("user", user)) if not on]
            compliant, reason, details = cmk_verdict(
                ctx,
                not plain,
                ws.get("VolumeEncryptionKey"),
                unencrypted=f"Unencrypted volume(s): {', '.join(plain)}.",
                default_key="Volumes are encrypted but no KMS key is reported; not a CMK.",
            )
            details.update(
                {
                    "root_volume_encrypted": root,
                    "user_volume_encrypted": user,
                    "directory_id": ws.get("DirectoryId"),
                    "state": ws.get("State"),
                }
            )
            return compliant, reason, details

        result = ctx.result()
        items = ctx.collector(WorkSpacesCollector).workspaces()
        evaluate_items(ctx, result, "workspace", items, ident, evaluate)
        return no_resources(result, "WorkSpaces")
