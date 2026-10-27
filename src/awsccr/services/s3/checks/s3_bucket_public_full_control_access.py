"""S3-05: S3 Bucket Public 'Full Control' Access.

The remark asks for public write access through the ACL or the policy:
FULL_CONTROL, WRITE or WRITE_ACP granted to AllUsers or AuthenticatedUsers, or
a public bucket policy statement allowing a write action.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, account_block, evaluate_buckets
from awsccr.shared.s3 import WRITE_PERMISSIONS, public_access, public_write_statements


class S3BucketPublicFullControlAccess(Check):
    id = "S3-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        block = account_block(ctx, result)

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            access = public_access(s3, bucket, block)
            acl_write = [
                g for g in access.effective_public_grants if g["permission"] in WRITE_PERMISSIONS
            ]
            policy_write = (
                public_write_statements(access.policy) if access.policy_effective_public else []
            )
            details = {
                "public_acl_write_grants": acl_write,
                "public_policy_write_statements": [
                    s.get("Sid") or "(no Sid)" for s in policy_write
                ],
                "block_public_access_effective": access.effective_block,
            }
            found = [f"ACL grants {g['grantee']} {g['permission']}" for g in acl_write]
            if policy_write:
                found.append(f"public policy allows write ({len(policy_write)} statement(s))")
            if found:
                return False, "Public write access: " + "; ".join(found) + ".", details
            return True, "No public write or full-control access.", details

        return evaluate_buckets(ctx, result, evaluate)
