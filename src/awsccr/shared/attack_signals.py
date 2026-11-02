"""Attack signals (D-090): trust and configuration patterns attackers exploit.

A post-process step (order 85). Like the exposure inventory (D-079) it reads only
data the run's checks already fetched (``CollectorCache.cached`` + ``Collector.peek``),
never calls AWS, and lists every source that was not collected or failed, so a
partial scan never reads as "no signals".

Signals (one row per resource and signal):

- ``oidc_trust_without_sub``: role trusts an OIDC provider for
  ``sts:AssumeRoleWithWebIdentity`` without pinning the ``<host>:sub`` claim.
- ``cognito_trust_without_aud``: role trusts Cognito identity without an ``aud``
  (identity pool) condition, or without an ``amr`` condition (CVE-2024-28056).
- ``wildcard_trust_principal``: role trust allows ``Principal: "*"``.
- ``imds_hop_limit``: instance metadata reachable from containers (hop limit > 1).
- ``external_lambda_layer``: function uses a layer published by another account.
- ``cloudfront_s3_origin_not_owned``: CloudFront S3 origin bucket not owned by the
  account (dangling bucket takeover, or a third-party bucket).

Findings link to the attack catalog through ``sig:<signal>`` refs (``ids_for``).
Written as ``attack_signals.json`` / ``attack_signals.csv`` next to ``summary.json``.
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awsccr.core.postprocess import PostContext, step
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.ec2.collector import INACTIVE_STATES, Ec2Collector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.s3.collector import S3Collector
from awsccr.shared import iam_analysis as iam_mod
from awsccr.shared.attack_catalog import ids_for
from awsccr.shared.aws_resources import name_from_tags
from awsccr.shared.exposure import NO_REGIONS, Account, Inventory, Missing
from awsccr.shared.iam_policy import (
    AuthorizationDetails,
    allows_action,
    as_list,
    is_service_linked,
    normalize_document,
    statements,
)

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

ARTIFACT = "attack_signals"
GLOBAL = "global"

OIDC_NO_SUB = "oidc_trust_without_sub"
COGNITO_NO_AUD = "cognito_trust_without_aud"
WILDCARD_TRUST = "wildcard_trust_principal"
IMDS_HOP_LIMIT = "imds_hop_limit"
EXTERNAL_LAYER = "external_lambda_layer"
CF_S3_NOT_OWNED = "cloudfront_s3_origin_not_owned"
SIGNALS: tuple[str, ...] = (
    OIDC_NO_SUB,
    COGNITO_NO_AUD,
    WILDCARD_TRUST,
    IMDS_HOP_LIMIT,
    EXTERNAL_LAYER,
    CF_S3_NOT_OWNED,
)
SEVERITIES = ("Critical", "High", "Medium", "Low")

# Catalog checks a signal relates to (all verified in data/checks_catalog.csv).
RELATED: dict[str, tuple[str, ...]] = {
    OIDC_NO_SUB: (),
    COGNITO_NO_AUD: (),
    WILDCARD_TRUST: ("IAM-10",),
    IMDS_HOP_LIMIT: ("EC2-04",),
    EXTERNAL_LAYER: ("LAMBDA-03",),
    CF_S3_NOT_OWNED: ("CF-06",),
}

LIMITATIONS = (
    "Trust policies are read statement by statement: Deny statements, permission "
    "boundaries, SCPs and RCPs that might block an assumption are not evaluated.",
    "OIDC subject pinning is a heuristic: a sub value counts as restricting only when its "
    "first identifying part (after claim words such as repo:, project_path:, "
    "organization:, system:serviceaccount:) is a literal without wildcards. Provider-"
    "specific claims beyond that part (branch, environment, workspace) are not validated.",
    "Only positive string operators (StringEquals, StringLike and their IgnoreCase and "
    "ForAnyValue: forms) count as restricting; IfExists, ForAllValues: and negated "
    "operators never do.",
    "Lambda layers and CloudFront origin buckets from another account are flagged even "
    "when that account is trusted (AWS-published layers included); the reviewer confirms "
    "the publisher or bucket owner.",
    "A CloudFront S3 origin outside this account's bucket list may be deleted (takeover "
    "risk) or owned by a third party; bucket existence is not probed.",
    "AMIs shared from other accounts are not covered.",
)

OIDC_ACTION = "sts:AssumeRoleWithWebIdentity"
ASSUME_ACTIONS = ("sts:AssumeRole", OIDC_ACTION, "sts:AssumeRoleWithSAML")
COGNITO = "cognito-identity.amazonaws.com"
GITHUB = "token.actions.githubusercontent.com"
RESTRICTING_KEYS = frozenset(
    k.lower()
    for k in (
        "aws:PrincipalOrgID",
        "aws:PrincipalAccount",
        "aws:PrincipalArn",
        "aws:SourceAccount",
        "aws:SourceArn",
        "aws:SourceOrgID",
        "sts:ExternalId",
    )
)
# Leading claim words that name a claim, not the subject (``repo:``, ``org/``).
CLAIM_WORDS = frozenset(
    {"repo", "project_path", "organization", "org", "project", "system", "serviceaccount",
     "user", "workspace"}
)  # fmt: skip
POSITIVE_OPS = frozenset(
    {"stringequals", "stringlike", "stringequalsignorecase", "arnequals", "arnlike"}
)
PROVIDERS = (
    (GITHUB, "github"),
    ("gitlab", "gitlab"),
    ("app.terraform.io", "terraform_cloud"),
    ("bitbucket", "bitbucket"),
    ("circleci", "circleci"),
    ("oidc.eks.", "eks"),
    ("accounts.google.com", "public_idp"),
    ("graph.facebook.com", "public_idp"),
    ("www.amazon.com", "public_idp"),
)
S3_ORIGIN = re.compile(
    r"^(?P<bucket>.+?)\.s3(?:-website)?(?:[.-](?:dualstack\.)?[a-z0-9-]+)?"
    r"\.amazonaws\.com(?:\.cn)?$",
    re.IGNORECASE,
)
LAYER_ACCOUNT = re.compile(r"^arn:[^:]+:lambda:[^:]*:(\d{12}):layer:")
FUNCTION_ACCOUNT = re.compile(r"^arn:[^:]+:lambda:[^:]*:(\d{12}):function:")


# ------------------------------------------------------------------ conditions


@dataclass(frozen=True)
class Cond:
    operator: str  # as written
    key: str  # as written
    values: tuple[str, ...]

    @property
    def restricting(self) -> bool:
        """A positive match (the request must equal/like one of the values)."""
        op = self.operator.lower()
        if op.endswith("ifexists") or op.startswith("forallvalues:"):
            return False
        return op.removeprefix("foranyvalue:") in POSITIVE_OPS


def conditions(stmt: dict[str, Any]) -> list[Cond]:
    """Flatten a statement's Condition block; keys keep their case, lists or strings."""
    out: list[Cond] = []
    block = stmt.get("Condition") or {}
    if not isinstance(block, dict):
        return out
    for op, pairs in block.items():
        if not isinstance(pairs, dict):
            continue
        for key, value in pairs.items():
            out.append(Cond(str(op), str(key), tuple(str(v) for v in as_list(value))))
    return out


def find(conds: Iterable[Cond], key: str) -> list[Cond]:
    """Conditions on ``key`` (case-insensitive)."""
    low = key.lower()
    return [c for c in conds if c.key.lower() == low]


def broad_subject(value: str) -> bool:
    """True if a sub value does not pin a subject (``*``, ``repo:*``, ``repo:*:env:x``)."""
    parts = re.split(r"[:/]", value.strip())
    while parts and parts[0].lower() in CLAIM_WORDS:
        parts.pop(0)
    if not parts or not parts[0]:
        return True
    return any(ch in parts[0] for ch in "*?")


def _wildcard(value: str) -> bool:
    return value.strip() in ("", "*")


def _trust_statements(role: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    doc = normalize_document(role.get("AssumeRolePolicyDocument") or {})
    return [(i, s) for i, s in enumerate(statements(doc)) if s.get("Effect") == "Allow"]


def _allows(stmt: dict[str, Any], action: str) -> bool:
    return allows_action({"Statement": [stmt]}, action)


def provider_kind(host: str) -> str:
    low = host.lower()
    return next((kind for needle, kind in PROVIDERS if needle in low), "other")


def _federated_hosts(stmt: dict[str, Any]) -> list[str]:
    principal = stmt.get("Principal")
    if not isinstance(principal, dict):
        return []
    hosts = []
    for fed in as_list(principal.get("Federated")):
        text = str(fed)
        if "oidc-provider/" in text:
            hosts.append(text.split("oidc-provider/", 1)[1])
        elif not text.startswith("arn:") and text.lower() != COGNITO:
            hosts.append(text)  # public web identity providers (accounts.google.com, ...)
    return hosts


# ------------------------------------------------------------------ pure rules


@dataclass
class Hit:
    signal: str
    severity: str
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)


def oidc_hits(role: dict[str, Any]) -> list[Hit]:
    hits: list[Hit] = []
    for idx, stmt in _trust_statements(role):
        if not _allows(stmt, OIDC_ACTION):
            continue
        conds = conditions(stmt)
        for host in _federated_hosts(stmt):
            sub = find(conds, f"{host}:sub")
            pinned = [c for c in sub if c.restricting]
            broad = [v for c in pinned for v in c.values if broad_subject(v)]
            if pinned and not broad:
                continue
            kind = provider_kind(host)
            github = kind == "github"
            evidence: dict[str, Any] = {
                "statement_index": idx,
                "provider_kind": kind,
                "provider_arn": next(
                    (str(f) for f in as_list((stmt.get("Principal") or {}).get("Federated"))
                     if str(f).endswith(host)), host),
                "sub_condition": "missing" if not sub else
                ("not restricting" if not pinned else "wildcard values"),
                "sub_operators": sorted({c.operator for c in sub}),
                "subject_names": sorted({v for c in sub for v in c.values}),
            }  # fmt: skip
            if github:
                aud = [c for c in find(conds, f"{host}:aud") if c.restricting]
                evidence["aud_condition_missing"] = not aud
                if not aud:
                    evidence["aud_detail"] = (
                        "Medium: no aud condition (expected sts.amazonaws.com)."
                    )
            who = "GitHub Actions workflow" if github else f"{kind} identity"
            what = (
                "has no condition on the sub claim"
                if not pinned
                else "only matches wildcard sub values"
            )
            hits.append(
                Hit(
                    OIDC_NO_SUB,
                    "Critical" if github else "High",
                    f"Role trust lets any {who} assume it: the OIDC trust for {host} "
                    f"{what}, so tokens from other repositories, projects or tenants are "
                    "accepted.",
                    evidence,
                )
            )
    return hits


def cognito_hits(role: dict[str, Any]) -> list[Hit]:
    hits: list[Hit] = []
    for idx, stmt in _trust_statements(role):
        principal = stmt.get("Principal")
        feds = as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        if COGNITO not in {str(f).lower() for f in feds} or not _allows(stmt, OIDC_ACTION):
            continue
        conds = conditions(stmt)
        aud = [
            c
            for c in find(conds, f"{COGNITO}:aud")
            if c.restricting and not any(_wildcard(v) for v in c.values)
        ]
        amr = find(conds, f"{COGNITO}:amr")
        amr_values = sorted({v for c in amr for v in c.values})
        evidence = {
            "statement_index": idx,
            "aud_condition": "present" if aud else "missing",
            "amr_condition": "present" if amr else "missing",
            "amr_values": amr_values,
            "identity_pools": sorted({v for c in aud for v in c.values}),
        }
        if not aud:
            hits.append(
                Hit(
                    COGNITO_NO_AUD,
                    "Critical",
                    "Role trusts Cognito identity without a cognito-identity.amazonaws.com:aud "
                    "condition: an identity from any identity pool, in any account, can assume "
                    "it (CVE-2024-28056 pattern).",
                    evidence,
                )
            )
        elif not amr:
            hits.append(
                Hit(
                    COGNITO_NO_AUD,
                    "Medium",
                    "Role trusts Cognito identity pinned to an identity pool but without a "
                    "cognito-identity.amazonaws.com:amr condition: both authenticated and "
                    "unauthenticated (guest) identities of the pool may assume it.",
                    evidence,
                )
            )
    return hits


def wildcard_hits(role: dict[str, Any]) -> list[Hit]:
    hits: list[Hit] = []
    for idx, stmt in _trust_statements(role):
        principal = stmt.get("Principal")
        if principal != "*" and not (
            isinstance(principal, dict) and "*" in {str(a) for a in as_list(principal.get("AWS"))}
        ):
            continue
        if not any(_allows(stmt, a) for a in ASSUME_ACTIONS):
            continue
        conds = conditions(stmt)
        restricting = sorted(
            {
                c.key
                for c in conds
                if c.key.lower() in RESTRICTING_KEYS
                and not c.operator.lower().startswith(("stringnot", "arnnot"))
                and not c.operator.lower().endswith("ifexists")
                and c.values
                and not all(_wildcard(v) for v in c.values)
            }
        )
        evidence = {
            "statement_index": idx,
            "principal": "*",
            "restricting_condition_keys": restricting,
            "condition_keys": sorted({c.key for c in conds}),
        }
        if restricting:
            hits.append(
                Hit(
                    WILDCARD_TRUST,
                    "Medium",
                    "Role trust allows any AWS principal (Principal *), limited only by "
                    f"conditions on {', '.join(restricting)}; review that they pin the "
                    "intended organisation, account or caller.",
                    evidence,
                )
            )
        else:
            hits.append(
                Hit(
                    WILDCARD_TRUST,
                    "Critical",
                    "Role trust allows any AWS principal (Principal *) with no condition on "
                    "organisation, account, source or external ID: anyone with AWS "
                    "credentials can assume it.",
                    evidence,
                )
            )
    return hits


def trust_hits(role: dict[str, Any]) -> list[Hit]:
    if is_service_linked(role):
        return []
    return oidc_hits(role) + cognito_hits(role) + wildcard_hits(role)


def imds_evidence(inst: dict[str, Any]) -> dict[str, Any] | None:
    """Metadata options when the endpoint is on and the PUT hop limit exceeds 1."""
    if (inst.get("State") or {}).get("Name") in INACTIVE_STATES:
        return None
    opts = inst.get("MetadataOptions") or {}
    if str(opts.get("HttpEndpoint") or "enabled").lower() == "disabled":
        return None
    try:
        hops = int(opts.get("HttpPutResponseHopLimit") or 1)
    except (TypeError, ValueError):
        return None
    if hops <= 1:
        return None
    return {
        "hop_limit": hops,
        "http_tokens": str(opts.get("HttpTokens") or ""),
        "http_endpoint": str(opts.get("HttpEndpoint") or "enabled"),
        "state": str((inst.get("State") or {}).get("Name") or ""),
        "instance_profile_arn": str((inst.get("IamInstanceProfile") or {}).get("Arn") or ""),
    }


def function_account(fn: dict[str, Any]) -> str:
    m = FUNCTION_ACCOUNT.match(str(fn.get("FunctionArn") or ""))
    return m.group(1) if m else ""


def external_layers(fn: dict[str, Any], account_id: str = "") -> list[tuple[str, str]]:
    """(layer ARN, publisher account) for layers from another account."""
    own = function_account(fn) or account_id
    out = []
    for layer in fn.get("Layers") or []:
        arn = str((layer or {}).get("Arn") or "")
        m = LAYER_ACCOUNT.match(arn)
        if m and m.group(1) != own:
            out.append((arn, m.group(1)))
    return out


def origin_bucket(domain: str) -> str | None:
    """The bucket name of an S3 (REST or website) origin domain, else ``None``."""
    m = S3_ORIGIN.match(domain.strip().rstrip("."))
    return m.group("bucket") if m else None


def s3_origins(dist: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(origin id, domain, bucket) for every S3 origin of a distribution."""
    out = []
    for origin in (dist.get("Origins") or {}).get("Items") or []:
        domain = str(origin.get("DomainName") or "")
        bucket = origin_bucket(domain)
        if bucket:
            out.append((str(origin.get("Id") or ""), domain, bucket))
    return out


# ------------------------------------------------------------------ the step


@dataclass
class Signals:
    inv: Inventory
    rows: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, AuthorizationDetails | None] = field(default_factory=dict)
    _caps: dict[str, dict[str, dict[str, Any]] | None] = field(default_factory=dict)
    _buckets: dict[str, set[str] | None] = field(default_factory=dict)

    def add(self, ident: dict[str, str], hit: Hit) -> None:
        related = sorted(RELATED[hit.signal])
        catalog = ids_for(f"sig:{hit.signal}")
        self.rows.append(
            {
                **ident,
                "signal": hit.signal,
                "severity_hint": hit.severity,
                "reason": hit.reason,
                "evidence": hit.evidence,
                "attack_catalog_ids": catalog,
                "attack_catalog": ", ".join(catalog),
                "related_check_ids": related,
                "related_checks": ", ".join(related),
            }
        )

    # ------------------------------------------------------------- inputs

    def auth_details(self, acct: Account) -> AuthorizationDetails | None:
        if acct.account_id not in self.details:
            run = self.inv.run
            col = iam_mod.auth_collector(self.inv.ctx, acct.name, run.info.global_home_region)
            try:
                value = self.inv.fetch_from(iam_mod.SOURCE, col, iam_mod.MEMO_KEY, acct, GLOBAL)
            except Missing:
                value = None
            self.details[acct.account_id] = value
        return self.details[acct.account_id]

    def capabilities(self, acct: Account) -> dict[str, dict[str, Any]] | None:
        """Principal ARN -> IAM analysis summary (from the iam_analysis artifact if present)."""
        if acct.account_id not in self._caps:
            art = self.inv.run.artifacts.get(iam_mod.ARTIFACT) or {}
            caps: dict[str, dict[str, Any]] | None = None
            if acct.account_id in (art.get("accounts_analysed") or []):
                caps = {
                    str(p.get("principal_arn")): p
                    for p in art.get("principals") or []
                    if p.get("account_id") == acct.account_id
                }
            else:
                details = self.details.get(acct.account_id)
                if details is not None:
                    analysis = iam_mod.analyse(details, acct.account_id)
                    caps = {arn: p.as_dict() for arn, p in analysis.principals.items()}
            self._caps[acct.account_id] = caps
        return self._caps[acct.account_id]

    def bucket_names(self, acct: Account) -> set[str] | None:
        if acct.account_id not in self._buckets:
            try:
                buckets = self.inv.fetch(
                    "s3_buckets", S3Collector, "buckets", acct, self.inv.run.info.global_home_region
                )
                self._buckets[acct.account_id] = {str(b.get("Name")) for b in buckets}
            except Missing:
                self._buckets[acct.account_id] = None
        return self._buckets[acct.account_id]

    # ------------------------------------------------------------ sources

    def roles(self, acct: Account) -> None:
        details = self.auth_details(acct)
        for role in details.roles if details else []:
            for hit in trust_hits(role):
                self.add(
                    {
                        "resource_type": "iam-role",
                        "resource_name": str(role.get("RoleName") or ""),
                        "resource_id": str(role.get("RoleId") or role.get("RoleName") or ""),
                        "resource_arn": str(role.get("Arn") or ""),
                        "account_id": acct.account_id,
                        "region": GLOBAL,
                    },
                    hit,
                )

    def instances(self, acct: Account, region: str) -> None:
        instances = self.inv.fetch("ec2_instances", Ec2Collector, "instances", acct, region)
        part = self.inv.partition(acct, region)
        for inst in instances:
            evidence = imds_evidence(inst)
            if evidence is None:
                continue
            severity, why = "Medium", ""
            profile = evidence["instance_profile_arn"]
            details = self.details.get(acct.account_id)
            if not profile:
                evidence["role"] = "no instance profile"
            elif details is None:
                evidence["role_analysis"] = "IAM data not collected; severity kept at Medium"
            else:
                role_arn = next(
                    (
                        str(r.get("Arn"))
                        for r in details.roles
                        for ip in r.get("InstanceProfileList") or []
                        if ip.get("Arn") == profile
                    ),
                    "",
                )
                caps = (self.capabilities(acct) or {}).get(role_arn) if role_arn else None
                evidence["role_arn"] = role_arn
                if caps is None:
                    evidence["role_analysis"] = "role not found in IAM data"
                else:
                    cats = set(caps.get("categories") or [])
                    admin = bool(caps.get("is_admin")) or iam_mod.FULL_ADMIN in cats
                    escalates = admin or iam_mod.PRIVESC in cats
                    evidence["role_is_admin"] = admin
                    evidence["role_can_escalate"] = escalates
                    if escalates:
                        severity = "High"
                        why = (
                            " The instance role is an administrator."
                            if admin
                            else " The instance role can escalate privileges."
                        )
            iid = str(inst.get("InstanceId") or "")
            self.add(
                {
                    "resource_type": "ec2-instance",
                    "resource_name": name_from_tags(inst.get("Tags"), iid),
                    "resource_id": iid,
                    "resource_arn": f"arn:{part}:ec2:{region}:{acct.account_id}:instance/{iid}",
                    "account_id": acct.account_id,
                    "region": region,
                },
                Hit(
                    IMDS_HOP_LIMIT,
                    severity,
                    f"Instance metadata PUT hop limit is {evidence['hop_limit']} (above 1): "
                    "containers on the instance can reach IMDS and take the instance role's "
                    f"credentials.{why}",
                    evidence,
                ),
            )

    def functions(self, acct: Account, region: str) -> None:
        fns = self.inv.fetch("lambda_functions", LambdaCollector, "functions", acct, region)
        scanned = {a.get("account_id") for a in self.inv.run.info.accounts}
        for fn in fns:
            for arn, publisher in external_layers(fn, acct.account_id):
                name = str(fn.get("FunctionName") or "")
                self.add(
                    {
                        "resource_type": "lambda-function",
                        "resource_name": name,
                        "resource_id": name,
                        "resource_arn": str(fn.get("FunctionArn") or ""),
                        "account_id": acct.account_id,
                        "region": region,
                    },
                    Hit(
                        EXTERNAL_LAYER,
                        "Medium",
                        f"Function uses a layer published by another account ({publisher}); "
                        "layer code runs with the function's role. Review the publisher.",
                        {
                            "layer_arn": arn,
                            "publisher_account": publisher,
                            "publisher_in_scan": publisher in scanned,
                        },
                    ),
                )

    def distributions(self, acct: Account, all_accounts: list[Account]) -> None:
        home = self.inv.run.info.global_home_region
        dists = self.inv.fetch(
            "cloudfront_distributions", CloudFrontCollector, "distributions", acct, home
        )
        own = self.bucket_names(acct)
        if own is None:
            return
        for dist in dists:
            for origin_id, domain, bucket in s3_origins(dist):
                if bucket in own:
                    continue
                elsewhere = sorted(
                    a.account_id
                    for a in all_accounts
                    if a.account_id != acct.account_id
                    and bucket in (self._buckets.get(a.account_id) or set())
                )
                did = str(dist.get("Id") or "")
                self.add(
                    {
                        "resource_type": "cloudfront-distribution",
                        "resource_name": did,
                        "resource_id": did,
                        "resource_arn": str(dist.get("ARN") or ""),
                        "account_id": acct.account_id,
                        "region": GLOBAL,
                    },
                    Hit(
                        CF_S3_NOT_OWNED,
                        "Medium",
                        "CloudFront S3 origin points at a bucket that is not in this "
                        "account's bucket list: it may be dangling (anyone can create it and "
                        "serve content) or a third-party bucket. Verify ownership.",
                        {
                            "origin_id": origin_id,
                            "origin_domain": domain,
                            "bucket": bucket,
                            "owned_by_scanned_account": elsewhere,
                        },
                    ),
                )

    # ------------------------------------------------------------- output

    def document(self) -> dict[str, Any]:
        rows = sorted(
            self.rows,
            key=lambda r: (
                SEVERITIES.index(r["severity_hint"]),
                SIGNALS.index(r["signal"]),
                r["account_id"],
                r["region"],
                r["resource_name"],
            ),
        )
        counts = Counter(r["signal"] for r in rows)
        doc = self.inv.document()
        return {
            "generated_from": "cached collector data",
            "limitations": list(LIMITATIONS),
            "severity_hint_note": "severity_hint is advisory for the reviewer; it is not a "
            "catalog rating and is never written to the tracker.",
            "signals": list(SIGNALS),
            "resources": rows,
            "counts": {s: counts[s] for s in SIGNALS if counts[s]},
            "not_collected": doc["not_collected"],
            "errors": doc["errors"],
        }


def build(run: RunResult, ctx: PostContext) -> dict[str, Any]:
    sig = Signals(Inventory(run, ctx))
    accounts = [
        Account(
            str(a.get("name") or ""), str(a.get("account_id") or ""), list(a.get("regions") or [])
        )
        for a in run.info.accounts
    ]
    for acct in accounts:
        sig.roles(acct)
        sig.bucket_names(acct)
    for acct in accounts:
        if not acct.regions:
            for source_name in ("ec2_instances", "lambda_functions"):
                sig.inv.not_collected[(source_name, acct.account_id, "", NO_REGIONS)] += 1
        for region in acct.regions:
            for source in (sig.instances, sig.functions):
                with contextlib.suppress(Missing):
                    source(acct, region)
        with contextlib.suppress(Missing):
            sig.distributions(acct, accounts)
    return sig.document()


@step(85)
def attack_signals(run: RunResult, ctx: PostContext) -> None:
    doc = build(run, ctx)
    run.artifacts[ARTIFACT] = doc
    run.summary_extras[ARTIFACT] = {
        "total": len(doc["resources"]),
        "by_signal": doc["counts"],
        "not_collected": len(doc["not_collected"]),
        "errors": len(doc["errors"]),
    }
