"""IAM policy evaluation (owner: IAM-05; reused by IAM-06, IAM-10, LAMBDA-02, EKS-05, CFN-01).

Pure functions over policy documents and ``GetAccountAuthorizationDetails``
data. No API calls here.
"""

from __future__ import annotations

import fnmatch
import json
import re
import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

ADMIN_POLICY_SUFFIX = ":policy/AdministratorAccess"
SERVICE_LINKED_PATH = "/aws-service-role/"


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_aws_managed(arn: str) -> bool:
    """True for AWS-managed policy ARNs (``arn:<partition>:iam::aws:policy/...``)."""
    return ":iam::aws:policy/" in arn


def _date_text(value: Any) -> str:
    if value is None:
        return ""
    iso = getattr(value, "isoformat", None)
    return str(iso()) if callable(iso) else str(value)


def normalize_document(doc: Any) -> dict[str, Any]:
    """Return a policy document as a dict (accepts dict, JSON, or URL-encoded JSON)."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        text = doc.strip()
        if text.startswith("%7B") or text.startswith("%7b"):
            text = urllib.parse.unquote(text)
        loaded = json.loads(text)
        return loaded if isinstance(loaded, dict) else {}
    return {}


def statements(doc: Any) -> list[dict[str, Any]]:
    return [s for s in as_list(normalize_document(doc).get("Statement")) if isinstance(s, dict)]


@dataclass(frozen=True)
class StatementFinding:
    kind: str  # full_admin | service_wildcard | not_action
    statement_index: int
    sid: str | None
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    has_condition: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "statement_index": self.statement_index,
            "sid": self.sid,
            "actions": list(self.actions),
            "resources": list(self.resources),
            "has_condition": self.has_condition,
        }


def _all_resources(stmt: dict[str, Any]) -> bool:
    if "NotResource" in stmt:
        return True  # everything except the listed resources
    return "*" in as_list(stmt.get("Resource"))


def permissive_findings(doc: Any) -> list[StatementFinding]:
    """Allow statements granting ``*``, ``service:*`` or ``NotAction`` on all resources.

    Definition logged as D-030. Conditions do not exempt a statement; they are
    recorded for the reviewer.
    """
    out: list[StatementFinding] = []
    for i, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") != "Allow" or not _all_resources(stmt):
            continue
        resources = tuple(str(r) for r in as_list(stmt.get("Resource") or stmt.get("NotResource")))
        has_cond = bool(stmt.get("Condition"))
        sid = stmt.get("Sid")
        if "NotAction" in stmt:
            out.append(
                StatementFinding(
                    "not_action",
                    i,
                    sid,
                    tuple(str(a) for a in as_list(stmt["NotAction"])),
                    resources,
                    has_cond,
                )
            )
            continue
        actions = [str(a) for a in as_list(stmt.get("Action"))]
        full = [a for a in actions if a in {"*", "*:*"}]
        svc = [a for a in actions if a not in full and a.endswith(":*")]
        if full:
            out.append(StatementFinding("full_admin", i, sid, tuple(full), resources, has_cond))
        elif svc:
            out.append(
                StatementFinding("service_wildcard", i, sid, tuple(svc), resources, has_cond)
            )
    return out


def is_full_admin(doc: Any) -> bool:
    """True if any Allow statement grants every action on every resource."""
    return any(f.kind == "full_admin" for f in permissive_findings(doc))


def _matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def allows_action(doc: Any, action: str) -> bool:
    """True if an Allow statement covers ``action`` (any resource). Denies are ignored."""
    for stmt in statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        if "NotAction" in stmt:
            if not any(_matches(str(p), action) for p in as_list(stmt["NotAction"])):
                return True
            continue
        if any(_matches(str(p), action) for p in as_list(stmt.get("Action"))):
            return True
    return False


# ------------------------------------------------------------------ identities


@dataclass(frozen=True)
class PolicySource:
    """One policy that applies to an identity."""

    kind: str  # inline | managed
    name: str
    arn: str | None
    via_group: str | None
    document: dict[str, Any]

    def label(self) -> str:
        where = f" (via group {self.via_group})" if self.via_group else ""
        return f"{self.kind}:{self.name}{where}"

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name, "arn": self.arn, "via_group": self.via_group}


@dataclass
class AuthorizationDetails:
    users: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    roles: list[dict[str, Any]] = field(default_factory=list)
    policy_documents: dict[str, dict[str, Any]] = field(default_factory=dict)  # arn -> default doc
    policy_names: dict[str, str] = field(default_factory=dict)
    # Customer-managed policy ARN -> its non-default versions (D-093), each
    # {version_id, is_default, create_date, document}. AWS-managed policies are skipped.
    policy_versions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    @classmethod
    def from_pages(cls, pages: Iterable[dict[str, Any]]) -> AuthorizationDetails:
        details = cls()
        for page in pages:
            details.users.extend(page.get("UserDetailList", []))
            details.groups.extend(page.get("GroupDetailList", []))
            details.roles.extend(page.get("RoleDetailList", []))
            for pol in page.get("Policies", []):
                arn = pol["Arn"]
                default = pol.get("DefaultVersionId")
                for ver in pol.get("PolicyVersionList", []):
                    if ver.get("IsDefaultVersion") or ver.get("VersionId") == default:
                        details.policy_documents[arn] = normalize_document(ver.get("Document"))
                    elif not is_aws_managed(arn):
                        details.policy_versions.setdefault(arn, []).append(
                            {
                                "version_id": str(ver.get("VersionId") or ""),
                                "is_default": False,
                                "create_date": _date_text(ver.get("CreateDate")),
                                "document": normalize_document(ver.get("Document")),
                            }
                        )
                details.policy_names[arn] = pol.get("PolicyName") or arn.rsplit("/", 1)[-1]
        return details

    def group(self, name: str) -> dict[str, Any] | None:
        return next((g for g in self.groups if g.get("GroupName") == name), None)

    def _managed(self, attached: Iterable[dict[str, Any]], via: str | None) -> list[PolicySource]:
        out = []
        for a in attached:
            arn = a["PolicyArn"]
            out.append(
                PolicySource(
                    "managed",
                    a.get("PolicyName") or self.policy_names.get(arn, arn),
                    arn,
                    via,
                    self.policy_documents.get(arn, {}),
                )
            )
        return out

    @staticmethod
    def _inline(policies: Iterable[dict[str, Any]], via: str | None) -> list[PolicySource]:
        return [
            PolicySource(
                "inline", p["PolicyName"], None, via, normalize_document(p["PolicyDocument"])
            )
            for p in policies
        ]

    def user_policies(
        self, user: dict[str, Any], include_groups: bool = True
    ) -> list[PolicySource]:
        out = self._inline(user.get("UserPolicyList", []), None)
        out += self._managed(user.get("AttachedManagedPolicies", []), None)
        if include_groups:
            for gname in user.get("GroupList", []):
                group = self.group(gname)
                if group:
                    out += self.group_policies(group, via=gname)
        return out

    def group_policies(self, group: dict[str, Any], via: str | None = None) -> list[PolicySource]:
        return self._inline(group.get("GroupPolicyList", []), via) + self._managed(
            group.get("AttachedManagedPolicies", []), via
        )

    def role_policies(self, role: dict[str, Any]) -> list[PolicySource]:
        return self._inline(role.get("RolePolicyList", []), None) + self._managed(
            role.get("AttachedManagedPolicies", []), None
        )

    def role_by_arn(self, arn: str) -> dict[str, Any] | None:
        return next((r for r in self.roles if r.get("Arn") == arn), None)

    def missing_documents(self, sources: Iterable[PolicySource]) -> list[str]:
        """Managed policies whose document was not returned (cannot be evaluated)."""
        return sorted({s.arn for s in sources if s.kind == "managed" and s.arn and not s.document})


def is_service_linked(role: dict[str, Any]) -> bool:
    return str(role.get("Path", "")).startswith(SERVICE_LINKED_PATH)


def admin_sources(sources: Iterable[PolicySource]) -> list[PolicySource]:
    """Policies that make an identity an administrator (AdministratorAccess or full wildcard)."""
    return [
        s
        for s in sources
        if (s.arn and s.arn.endswith(ADMIN_POLICY_SUFFIX)) or is_full_admin(s.document)
    ]


def permissive_by_source(sources: Iterable[PolicySource]) -> list[dict[str, Any]]:
    """Per policy, the permissive statements found (empty list if none)."""
    out = []
    for s in sources:
        findings = permissive_findings(s.document)
        if findings:
            out.append({**s.as_dict(), "findings": [f.as_dict() for f in findings]})
    return out


ACCOUNT_IN_ARN = re.compile(r"^arn:[^:]+:(?:iam|sts)::(\d{12}):")
BARE_ACCOUNT = re.compile(r"^\d{12}$")


def principal_account(principal: str) -> str | None:
    """Account of an AWS principal, '*' for everyone, or None if unrecognised."""
    if principal == "*":
        return "*"
    if BARE_ACCOUNT.match(principal):
        return principal
    m = ACCOUNT_IN_ARN.match(principal)
    return m.group(1) if m else None
