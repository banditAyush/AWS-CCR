"""S3 API access.

S3 is listed globally (the collector lives in ``global_home_region``), but
every per-bucket call goes to the bucket's own region. Settings that are not
configured come back from S3 as errors; those specific codes become ``None``
here so checks can tell "not configured" from "could not read" (D-039).
"""

from __future__ import annotations

from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

# Error codes that mean "this setting is not configured on the bucket/account".
NOT_CONFIGURED = frozenset(
    {
        "NoSuchBucketPolicy",
        "NoSuchPublicAccessBlockConfiguration",
        "ServerSideEncryptionConfigurationNotFoundError",
        "ObjectLockConfigurationNotFoundError",
        "OwnershipControlsNotFoundError",
    }
)


def location_to_region(constraint: str | None) -> str:
    """GetBucketLocation's LocationConstraint to a region name."""
    if not constraint:
        return "us-east-1"
    return "eu-west-1" if constraint == "EU" else constraint


class S3Collector(Collector):
    service = "s3"

    def buckets(self) -> list[dict[str, Any]]:
        return self.memo("buckets", lambda: self.paginate("list_buckets", "Buckets"))

    def bucket_region(self, bucket: dict[str, Any]) -> str:
        name = bucket["Name"]
        if bucket.get("BucketRegion"):
            return str(bucket["BucketRegion"])
        return self.memo(
            ("region", name),
            lambda: location_to_region(
                self.call("get_bucket_location", Bucket=name).get("LocationConstraint")
            ),
        )

    def _bucket_call(
        self, bucket: dict[str, Any], method: str, optional: bool = False
    ) -> dict[str, Any] | None:
        """Per-bucket call in the bucket's region. ``optional``: not configured -> None."""
        name = bucket["Name"]

        def fetch() -> dict[str, Any] | None:
            client = self.client(region=self.bucket_region(bucket))
            try:
                return aws_helpers.call(client, method, Bucket=name)
            except AwsCallError as exc:
                if optional and exc.code in NOT_CONFIGURED:
                    return None
                raise

        return self.memo((method, name), fetch)

    def acl(self, bucket: dict[str, Any]) -> dict[str, Any]:
        return self._bucket_call(bucket, "get_bucket_acl") or {}

    def policy(self, bucket: dict[str, Any]) -> str | None:
        resp = self._bucket_call(bucket, "get_bucket_policy", optional=True)
        return None if resp is None else str(resp.get("Policy") or "")

    def policy_status(self, bucket: dict[str, Any]) -> bool:
        """AWS's own evaluation of whether the bucket policy makes the bucket public."""
        resp = self._bucket_call(bucket, "get_bucket_policy_status", optional=True)
        return bool(resp and resp.get("PolicyStatus", {}).get("IsPublic"))

    def public_access_block(self, bucket: dict[str, Any]) -> dict[str, Any] | None:
        resp = self._bucket_call(bucket, "get_public_access_block", optional=True)
        return None if resp is None else resp.get("PublicAccessBlockConfiguration", {})

    def ownership_controls(self, bucket: dict[str, Any]) -> list[str]:
        resp = self._bucket_call(bucket, "get_bucket_ownership_controls", optional=True)
        rules = (resp or {}).get("OwnershipControls", {}).get("Rules", [])
        return [str(r.get("ObjectOwnership")) for r in rules]

    def logging(self, bucket: dict[str, Any]) -> dict[str, Any]:
        return self._bucket_call(bucket, "get_bucket_logging") or {}

    def versioning(self, bucket: dict[str, Any]) -> dict[str, Any]:
        return self._bucket_call(bucket, "get_bucket_versioning") or {}

    def encryption_rules(self, bucket: dict[str, Any]) -> list[dict[str, Any]] | None:
        resp = self._bucket_call(bucket, "get_bucket_encryption", optional=True)
        if resp is None:
            return None
        return list(resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", []))

    def object_lock(self, bucket: dict[str, Any]) -> dict[str, Any] | None:
        resp = self._bucket_call(bucket, "get_object_lock_configuration", optional=True)
        return None if resp is None else resp.get("ObjectLockConfiguration", {})

    def account_public_access_block(self) -> dict[str, Any] | None:
        """Account-level Block Public Access (S3 Control, home region)."""

        def fetch() -> dict[str, Any] | None:
            try:
                resp = self.call(
                    "get_public_access_block", service="s3control", AccountId=self.account_id
                )
            except AwsCallError as exc:
                if exc.code in NOT_CONFIGURED:
                    return None
                raise
            return dict(resp.get("PublicAccessBlockConfiguration", {}))

        return self.memo("account_pab", fetch)
