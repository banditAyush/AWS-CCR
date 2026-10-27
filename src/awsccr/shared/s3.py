"""S3 bucket evaluation shared by the S3 checks and the CloudTrail bucket checks.

Owners: S3-01 (public access, reused by CT-09) and S3-06 (MFA Delete, reused by
CT-06). Public access is decided from the effective Block Public Access
settings (account OR bucket, flag by flag), the bucket ACL (unless ACLs are
disabled by BucketOwnerEnforced or ignored by IgnorePublicAcls), and AWS's own
policy evaluation (GetBucketPolicyStatus, unless RestrictPublicBuckets) (D-040).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from awsccr.services.s3.collector import S3Collector
from awsccr.shared.iam_policy import as_list, statements

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
PUBLIC_GROUPS = {ALL_USERS: "AllUsers", AUTHENTICATED_USERS: "AuthenticatedUsers"}
BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
WRITE_PERMISSIONS = frozenset({"FULL_CONTROL", "WRITE", "WRITE_ACP"})
# Representative write actions; a public statement matching any of them grants write.
WRITE_ACTIONS = (
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:PutObjectAcl",
    "s3:PutBucketAcl",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:DeleteBucket",
)


def bucket_arn(partition: str, name: str) -> str:
    return f"arn:{partition}:s3:::{name}"


def parse_policy(text: str | None) -> dict[str, Any] | None:
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in [str(p) for p in as_list(principal.get("AWS"))]
    return False


def public_write_statements(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Allow statements for any principal that grant a write action (NotAction counts)."""
    found = []
    for stmt in statements(doc):
        if stmt.get("Effect") != "Allow" or not is_public_principal(stmt.get("Principal")):
            continue
        if "NotAction" in stmt:
            found.append(stmt)
            continue
        patterns = [str(a).lower() for a in as_list(stmt.get("Action"))]
        if any(fnmatchcase(w.lower(), p) for p in patterns for w in WRITE_ACTIONS):
            found.append(stmt)
    return found


def _false(value: Any) -> bool:
    return any(str(v).lower() == "false" for v in as_list(value))


def denies_insecure_transport(doc: dict[str, Any] | None) -> bool:
    """A Deny for every principal on all S3 actions when aws:SecureTransport is false."""
    for stmt in statements(doc):
        if stmt.get("Effect") != "Deny" or not is_public_principal(stmt.get("Principal")):
            continue
        actions = {str(a).lower() for a in as_list(stmt.get("Action"))}
        if not actions & {"*", "s3:*"}:
            continue
        for operator, block in (stmt.get("Condition") or {}).items():
            if operator.lower() not in {"bool", "boolifexists"} or not isinstance(block, dict):
                continue
            if any(k.lower() == "aws:securetransport" and _false(v) for k, v in block.items()):
                return True
    return False


@dataclass
class PublicAccess:
    bucket: str
    account_block: dict[str, Any] | None
    bucket_block: dict[str, Any] | None
    acls_disabled: bool
    public_grants: list[dict[str, str]] = field(default_factory=list)
    policy_public: bool = False
    policy: dict[str, Any] | None = None

    @property
    def effective_block(self) -> dict[str, bool]:
        acct = self.account_block or {}
        bkt = self.bucket_block or {}
        return {f: bool(acct.get(f)) or bool(bkt.get(f)) for f in BPA_FLAGS}

    @property
    def block_fully_on(self) -> bool:
        return all(self.effective_block.values())

    @property
    def missing_block_flags(self) -> list[str]:
        return [f for f, on in self.effective_block.items() if not on]

    @property
    def acl_effective(self) -> bool:
        """Whether public ACL grants take effect at all."""
        return not self.acls_disabled and not self.effective_block["IgnorePublicAcls"]

    @property
    def effective_public_grants(self) -> list[dict[str, str]]:
        return self.public_grants if self.acl_effective else []

    @property
    def policy_effective_public(self) -> bool:
        return self.policy_public and not self.effective_block["RestrictPublicBuckets"]

    @property
    def is_public(self) -> bool:
        return bool(self.effective_public_grants) or self.policy_effective_public

    def public_via(self) -> list[str]:
        via = [f"ACL grants {g['grantee']} {g['permission']}" for g in self.effective_public_grants]
        if self.policy_effective_public:
            via.append("bucket policy is public")
        return via

    def details(self) -> dict[str, Any]:
        return {
            "is_public": self.is_public,
            "public_via": self.public_via(),
            "block_public_access_effective": self.effective_block,
            "block_public_access_account": self.account_block,
            "block_public_access_bucket": self.bucket_block,
            "acls_disabled_bucket_owner_enforced": self.acls_disabled,
            "public_acl_grants": self.public_grants,
            "policy_is_public": self.policy_public,
        }


def public_grants(acl: dict[str, Any]) -> list[dict[str, str]]:
    grants = []
    for grant in acl.get("Grants", []):
        uri = grant.get("Grantee", {}).get("URI")
        if uri in PUBLIC_GROUPS:
            grants.append(
                {"grantee": PUBLIC_GROUPS[uri], "permission": str(grant.get("Permission"))}
            )
    return grants


def public_access(
    s3: S3Collector, bucket: dict[str, Any], account_block: dict[str, Any] | None
) -> PublicAccess:
    """Evaluate one bucket. Raises AwsCallError if a deciding call fails."""
    return PublicAccess(
        bucket=bucket["Name"],
        account_block=account_block,
        bucket_block=s3.public_access_block(bucket),
        acls_disabled="BucketOwnerEnforced" in s3.ownership_controls(bucket),
        public_grants=public_grants(s3.acl(bucket)),
        policy_public=s3.policy_status(bucket),
        policy=parse_policy(s3.policy(bucket)),
    )


@dataclass
class MfaDelete:
    versioning: str  # Enabled | Suspended | Disabled (never enabled)
    mfa_delete: bool

    def reason(self) -> str:
        if self.mfa_delete:
            return "MFA Delete is enabled."
        return f"MFA Delete is not enabled (versioning {self.versioning})."


def mfa_delete(s3: S3Collector, bucket: dict[str, Any]) -> MfaDelete:
    resp = s3.versioning(bucket)
    return MfaDelete(
        versioning=str(resp.get("Status") or "Disabled"),
        mfa_delete=resp.get("MFADelete") == "Enabled",
    )
