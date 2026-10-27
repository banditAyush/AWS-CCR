"""S3-02: S3 Authenticated Users Bucket Access Enabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, account_block, evaluate_buckets
from awsccr.shared.s3 import public_access


class S3AuthenticatedUsersBucketAccessEnabled(Check):
    id = "S3-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        block = account_block(ctx, result)
        result.note("AuthenticatedUsers means any AWS account, not only this account's users.")

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            access = public_access(s3, bucket, block)
            granted = sorted(
                {
                    g["permission"]
                    for g in access.public_grants
                    if g["grantee"] == "AuthenticatedUsers"
                }
            )
            details = {
                "authenticated_users_permissions": granted,
                "acl_effective": access.acl_effective,
                "acls_disabled_bucket_owner_enforced": access.acls_disabled,
                "ignore_public_acls": access.effective_block["IgnorePublicAcls"],
            }
            if granted and access.acl_effective:
                return False, f"ACL grants AuthenticatedUsers {', '.join(granted)}.", details
            if granted:
                return True, "ACL grants AuthenticatedUsers, but ACLs are not in effect.", details
            return True, "No AuthenticatedUsers grant in the bucket ACL.", details

        return evaluate_buckets(ctx, result, evaluate)
