"""Attack paths / toxic combinations (D-082): findings that chain into a real path.

A post-process step (order 90). It joins what the run already produced - the
exposure inventory (D-079), the IAM analysis (D-081), check results and cached
collector data (``CollectorCache.cached`` + ``Collector.peek``) - and never calls
AWS. Each rule in ``RULES`` is reviewable data: an entry point (an exposed asset
or a weak identity) plus conditions that must all hold for the same resource or
the role it runs as.

Joins use the resource ARN when both sides have one, otherwise
``(account, region, type, id)``. Muted (accepted-risk) resources still take part;
the path is marked ``includes_accepted_risk`` (flag more, never less). Every rule
whose inputs were not collected for some account or region is listed under
``not_evaluated``, so a missing path never reads as "no path".

Written as ``attack_paths.json`` / ``attack_paths.csv`` next to ``summary.json``:
one row per path with the entry resource's identity; the ordered ``steps`` are in
the JSON only.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awsccr.core.collector import Collector
from awsccr.core.postprocess import PostContext, step
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.ecs.collector import EcsCollector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.shared import detection, role_graph
from awsccr.shared import iam_analysis as iam_mod

if TYPE_CHECKING:
    from awsccr.core.models import Resource
    from awsccr.core.runner import RunResult

ARTIFACT = "attack_paths"
SEVERITIES = ("Critical", "High", "Medium", "Low")
STAGES = ("entry", "weakness", "privilege", "target")
ADMIN_PORTS = (22, 3389)
PORT_RE = re.compile(r"^(?P<proto>[a-z0-9-]+)/(?P<span>\S+) from ")
TYPE_ALIASES = {"ec2-ami": "ami"}  # exposure resource_type -> check resource_type
IDENTITY = ("resource_type", "resource_name", "resource_id", "resource_arn", "account_id", "region")
GLOBAL = "global"
MAX_RULES_IN_TEXT = 3

LIMITATIONS = (
    "Paths are built only from data the run already collected; no AWS call is made. A rule "
    "listed under not_evaluated may hide paths: absence of a path is not evidence of safety.",
    "Role and user capabilities come from the IAM analysis (D-081) and inherit its "
    "limitations: permission boundaries, SCPs and session policies are not evaluated.",
    "Network reachability is taken from the exposure inventory (public IP, security groups "
    "open to 0.0.0.0/0 or ::/0); NACLs, route tables, WAF and host firewalls are not evaluated.",
    "An instance whose metadata endpoint is disabled is not treated as IMDSv1-reachable; a "
    "missing MetadataOptions block is treated as IMDSv1 allowed.",
    "Accepted risks (mutes) never remove a path; such paths are marked "
    "includes_accepted_risk=true.",
    "severity is advisory for the reviewer; it is not a catalog rating and is never written "
    "to the tracker. Role-chain rules (D-091) raise their base severity when the start is a "
    "weak identity (IAM-04, IAM-08) or anyone / an unconditional federated provider.",
    "Role chains (D-091) assume the first hop from another account, federated provider or "
    "'*' is allowed by policies this scan cannot see; chains longer than the IAM analysis "
    "depth limit are not searched.",
    "Detection (D-092) is configuration posture from the CloudTrail, GuardDuty, CloudWatch, "
    "Security Hub, Config and VPC checks of this run, not live telemetry. undetected=true "
    "means CloudTrail does not log there, or GuardDuty is off and no CloudTrail alarm is set; "
    "a check that did not run or failed gives detection_unknown. An organization trail or "
    "delegated GuardDuty in another account is only counted when this account's checks see it.",
)


# ------------------------------------------------------------------ model


@dataclass
class Entry:
    """An entry point: an exposed asset (from the exposure inventory) or a weak identity."""

    kind: str
    ident: dict[str, str]
    evidence: str
    check_id: str = ""
    source: str = "exposure"
    row: dict[str, Any] = field(default_factory=dict)
    muted: bool = False
    display: str = ""  # name used in the narrative when not resource_name


@dataclass
class Hit:
    """A condition that holds: the steps proving it and the words it adds to the narrative."""

    steps: list[dict[str, Any]]
    words: dict[str, str] = field(default_factory=dict)
    severity: str = ""  # raises the rule's severity for this path (role chains, D-091)


Finder = Callable[["Graph"], Iterable[Entry]]
Test = Callable[["Graph", Entry], Hit | None]


@dataclass(frozen=True)
class EntryKind:
    label: str
    find: Finder
    inputs: tuple[str, ...]  # "exposure:<source>", "check:<id>", "iam", "collector:<what>"


@dataclass(frozen=True)
class Condition:
    test: Test
    inputs: tuple[str, ...] = ()


@dataclass(frozen=True)
class PathRule:
    """One reviewable row: entry point + conditions that must all hold (none of ``excludes``)."""

    name: str
    severity: str
    entry: str
    requires: tuple[str, ...]
    title: str
    narrative: str  # {entry}, {entry_type} plus the words the conditions add
    excludes: tuple[str, ...] = ()


# ------------------------------------------------------------------ helpers


def _region(value: Any) -> str:
    return str(value or GLOBAL)


def ident_of(resource: Resource) -> dict[str, str]:
    return {
        "resource_type": resource.resource_type,
        "resource_name": resource.name,
        "resource_id": resource.id,
        "resource_arn": resource.arn,
        "account_id": resource.account_id,
        "region": _region(resource.region),
    }


def _key(ident: dict[str, str]) -> tuple[str, str, str, str]:
    rtype = ident.get("resource_type", "")
    return (
        ident.get("account_id", ""),
        _region(ident.get("region")),
        TYPE_ALIASES.get(rtype, rtype),
        ident.get("resource_id", ""),
    )


def make_step(
    stage: str,
    ident: dict[str, str],
    evidence: str,
    *,
    check_id: str = "",
    source: str = "check",
    muted: bool = False,
) -> dict[str, Any]:
    return {
        "stage": stage,
        **{k: str(ident.get(k) or "") for k in IDENTITY},
        "evidence": evidence,
        "check_id": check_id,
        "source": source,
        "muted": muted,
    }


def admin_ports(open_ports: Iterable[str]) -> list[str]:
    """Open-ingress entries that include SSH (22) or RDP (3389)."""
    found: list[str] = []
    for text in open_ports:
        if text.startswith("all traffic"):
            found.append(text)
            continue
        m = PORT_RE.match(text)
        if not m or m["proto"] != "tcp":
            continue
        span = m["span"]
        if span in ("all", "-1"):
            found.append(text)
            continue
        low, _, high = span.partition("-")
        try:
            lo, hi = int(low), int(high or low)
        except ValueError:
            continue
        if any(lo <= port <= hi for port in ADMIN_PORTS):
            found.append(text)
    return found


def is_admin(p: dict[str, Any]) -> bool:
    return bool(p.get("is_admin")) or iam_mod.FULL_ADMIN in (p.get("categories") or [])


def is_privileged(p: dict[str, Any]) -> bool:
    return is_admin(p) or iam_mod.PRIVESC in (p.get("categories") or [])


def capability_text(p: dict[str, Any]) -> str:
    if is_admin(p):
        return "has administrator access"
    rules = list(p.get("privesc_rules") or [])
    shown = ", ".join(rules[:MAX_RULES_IN_TEXT])
    more = f" and {len(rules) - MAX_RULES_IN_TEXT} more" if len(rules) > MAX_RULES_IN_TEXT else ""
    return f"can escalate to administrator ({shown}{more})"


# ------------------------------------------------------------------ the graph


class Graph:
    """Read-only view of a run's results, artifacts and cached collector data."""

    def __init__(self, run: RunResult, ctx: PostContext) -> None:
        self.run = run
        self.ctx = ctx
        self.account_ids = {
            str(a.get("name") or ""): str(a.get("account_id") or "") for a in run.info.accounts
        }
        self.exposure: dict[str, Any] | None = run.artifacts.get("exposure")
        self.iam: dict[str, Any] | None = run.artifacts.get(iam_mod.ARTIFACT)
        self.principals: dict[str, dict[str, Any]] = {
            str(p.get("principal_arn")): p for p in (self.iam or {}).get("principals") or []
        }
        self.iam_accounts = set((self.iam or {}).get("accounts_analysed") or [])
        self.outcomes = {o.entry.check_id: o for o in run.outcomes}
        self.runtime_gaps: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
        self._index: dict[tuple[str, bool], tuple[dict[str, list[Resource]], dict[Any, Any]]] = {}
        self._entries: dict[str, list[Entry]] = {}
        self._hits: dict[tuple[str, int], Hit | None] = {}
        self._profiles: dict[str, dict[str, str] | None] = {}
        self.chains: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.posture = detection.Posture.from_run(run)
        for c in (self.iam or {}).get("role_chains") or []:
            self.chains[(str(c.get("account_id") or ""), str(c.get("start") or ""))].append(c)

    # ---------------------------------------------------------- check results

    def resources(self, check_id: str, *, vulnerable: bool = True) -> list[Resource]:
        outcome = self.outcomes.get(check_id)
        if outcome is None:
            return []
        return list(outcome.vulnerable_resources if vulnerable else outcome.resources)

    def match(
        self, check_id: str, ident: dict[str, str], *, vulnerable: bool = True
    ) -> list[Resource]:
        """Resources of ``check_id`` for the same resource: by ARN, else composite key."""
        key = (check_id, vulnerable)
        if key not in self._index:
            by_arn: dict[str, list[Resource]] = defaultdict(list)
            by_key: dict[tuple[str, str, str, str], list[Resource]] = defaultdict(list)
            for r in self.resources(check_id, vulnerable=vulnerable):
                if r.arn:
                    by_arn[r.arn].append(r)
                by_key[_key(ident_of(r))].append(r)
            self._index[key] = (by_arn, by_key)
        by_arn, by_key = self._index[key]
        arn = ident.get("resource_arn") or ""
        if arn and arn in by_arn:
            return by_arn[arn]
        return list(by_key.get(_key(ident), []))

    def muted(self, ident: dict[str, str], check_ids: Iterable[str]) -> bool:
        return any(
            r.mute is not None for c in check_ids for r in self.match(c, ident, vulnerable=False)
        )

    # ------------------------------------------------------- collector data

    def cached(self, cls: type[Collector], account_id: str, region: str, key: Any) -> Any:
        """A successfully cached collector value, or ``None``. Never calls AWS."""
        for col in self.ctx.collectors.cached(cls):
            if self.account_ids.get(col.session.name) != account_id or col.region != region:
                continue
            value = col.peek(key)
            if value is not None and value[0]:
                return value[1]
        return None

    def instance(self, ident: dict[str, str]) -> dict[str, Any] | None:
        items = self.cached(Ec2Collector, ident["account_id"], ident["region"], "instances") or []
        return next((i for i in items if i.get("InstanceId") == ident["resource_id"]), None)

    def instance_profiles(self, account_id: str) -> dict[str, str] | None:
        """Instance-profile ARN -> role ARN for the account (``None`` if not collected)."""
        if account_id not in self._profiles:
            mapping: dict[str, str] | None = None
            for name, acct in self.account_ids.items():
                if acct != account_id:
                    continue
                col = iam_mod.auth_collector(self.ctx, name, self.run.info.global_home_region)
                cached = col.peek(iam_mod.MEMO_KEY) if col else None
                if cached and cached[0]:
                    mapping = {
                        str(ip.get("Arn")): str(role.get("Arn"))
                        for role in cached[1].roles
                        for ip in role.get("InstanceProfileList") or []
                    }
            self._profiles[account_id] = mapping
        return self._profiles[account_id]

    def ecs_service(self, ident: dict[str, str]) -> dict[str, Any] | None:
        acct, region = ident["account_id"], ident["region"]
        for cluster in self.cached(EcsCollector, acct, region, "cluster_arns") or []:
            for svc in self.cached(EcsCollector, acct, region, ("services", cluster)) or []:
                if svc.get("serviceArn") == ident["resource_arn"]:
                    return dict(svc)
        return None

    # ---------------------------------------------------------- principals

    def principal_ident(self, arn: str) -> dict[str, str]:
        p = self.principals[arn]
        return {
            "resource_type": f"iam-{p.get('principal_type', 'role')}",
            "resource_name": str(p.get("principal_name") or ""),
            "resource_id": str(p.get("principal_id") or p.get("principal_name") or ""),
            "resource_arn": arn,
            "account_id": str(p.get("account_id") or ""),
            "region": GLOBAL,
        }

    def principal_step(self, arn: str, stage: str = "privilege") -> dict[str, Any]:
        p = self.principals[arn]
        cats = sorted(p.get("categories") or [])
        evidence = capability_text(p) if is_privileged(p) else ""
        if iam_mod.DATA_EXFIL in cats:
            evidence = "; ".join(e for e in (evidence, "can read data on all resources") if e)
        return make_step(
            stage,
            self.principal_ident(arn),
            evidence or "categories: " + (", ".join(cats) or "none"),
            source="iam_analysis",
        )

    def node_name(self, node: str) -> str:
        p = self.principals.get(node)
        if p is not None:
            return str(p.get("principal_name") or node)
        return role_graph.node_label(node)

    def chains_from(self, account_id: str, start: str) -> list[dict[str, Any]]:
        return self.chains.get((account_id, start), [])

    def entry_principal(self, entry: Entry) -> str | None:
        """The role (or user) an entry acts as, when it can be resolved."""
        ident = entry.ident
        if entry.kind == "public_ec2":
            inst = self.instance(ident)
            profile = str(((inst or {}).get("IamInstanceProfile") or {}).get("Arn") or "")
            if not profile:
                return None
            mapping = self.instance_profiles(ident["account_id"])
            return mapping.get(profile) if mapping else None
        if entry.kind in ("lambda_url_none",):
            fns = self.cached(LambdaCollector, ident["account_id"], ident["region"], "functions")
            fn: dict[str, Any] = next(
                (f for f in fns or [] if f.get("FunctionArn") == ident["resource_arn"]), {}
            )
            return str(fn.get("Role") or "") or None
        if entry.kind == "public_ecs_service":
            svc = self.ecs_service(ident)
            td_arn = str((svc or {}).get("taskDefinition") or "")
            if not td_arn:
                return None
            td = self.cached(
                EcsCollector, ident["account_id"], ident["region"], ("task_definition", td_arn)
            )
            if td is None:
                self.runtime_gaps["collector:ecs_task_definition"].add(
                    (ident["account_id"], ident["region"], "task definition not fetched")
                )
                return None
            return str(td.get("taskRoleArn") or "") or None
        if entry.kind in ("console_no_mfa", "old_access_key", "cross_account_role"):
            return ident["resource_arn"] or None
        return None

    # ------------------------------------------------------------- evaluation

    def entries(self, kind: str) -> list[Entry]:
        if kind not in self._entries:
            self._entries[kind] = list(ENTRY_KINDS[kind].find(self))
        return self._entries[kind]

    def condition(self, name: str, entry: Entry) -> Hit | None:
        key = (name, id(entry))
        if key not in self._hits:
            self._hits[key] = CONDITIONS[name].test(self, entry)
        return self._hits[key]

    # ------------------------------------------------------------------ gaps

    def gaps(self, inputs: Iterable[str]) -> list[dict[str, str]]:
        found: set[tuple[str, str, str, str]] = set()
        for inp in inputs:
            found.update((inp, *g) for g in self._input_gaps(inp))
        return [
            {"input": i, "account_id": a, "region": r, "reason": why}
            for i, a, r, why in sorted(found)
        ]

    def _input_gaps(self, inp: str) -> set[tuple[str, str, str]]:
        kind, _, name = inp.partition(":")
        out: set[tuple[str, str, str]] = set()
        if kind == "exposure":
            if self.exposure is None:  # reported once, under the bare "exposure" input
                return set() if name else {("", "", "exposure inventory not produced by this run")}
            for n in self.exposure.get("not_collected") or []:
                if n.get("source") == name:
                    out.add((n.get("account_id", ""), n.get("region") or "", n.get("reason", "")))
            for e in self.exposure.get("errors") or []:
                if e.get("source") == name:
                    why = f"collection error {e.get('error_type')} {e.get('operation')}".strip()
                    out.add((e.get("account_id", ""), e.get("region") or "", why))
        elif kind == "check":
            outcome = self.outcomes.get(name)
            if outcome is None:
                return {("", "", f"check {name} not in this run")}
            for res in outcome.results:
                if res.errors:
                    why = f"check {name} reported {len(res.errors)} error(s)"
                    out.add((res.account_id, _region(res.region), why))
        elif kind == "iam":
            if self.iam is None:
                return {("", GLOBAL, "IAM analysis not produced by this run")}
            reasons = {
                str(n.get("account_id")): str(n.get("reason") or "")
                for n in self.iam.get("not_collected") or []
            } | {
                str(e.get("account_id")): f"IAM data error {e.get('error_type')}"
                for e in self.iam.get("errors") or []
            }
            for acct in self.account_ids.values():
                if acct not in self.iam_accounts:
                    why = reasons.get(acct) or "account not analysed"
                    out.add((acct, GLOBAL, f"IAM analysis: {why}"))
        elif kind == "collector":
            out.update(self.runtime_gaps.get(inp, set()))
        return out


# ------------------------------------------------------------------ entry points


def _exposed(g: Graph, kind: str, keep: Callable[[dict[str, Any]], bool]) -> Iterable[Entry]:
    for row in (g.exposure or {}).get("resources") or []:
        if not keep(row):
            continue
        ident = {k: str(row.get(k) or "") for k in IDENTITY}
        ident["region"] = _region(row.get("region"))
        bits = [str(row.get("exposure_type", "")).replace("_", " ")]
        if row.get("endpoint"):
            bits.append(f"endpoint {row['endpoint']}")
        if row.get("auth"):
            bits.append(f"auth {row['auth']}")
        if row.get("open_ports"):
            bits.append("open to the internet: " + "; ".join(row["open_ports"]))
        yield Entry(
            kind=kind,
            ident=ident,
            evidence=", ".join(bits),
            row=row,
            muted=g.muted(ident, row.get("related_check_ids") or []),
        )


def _from_check(g: Graph, kind: str, check_id: str, display: str = "") -> Iterable[Entry]:
    for r in g.resources(check_id):
        yield Entry(
            kind=kind,
            ident=ident_of(r),
            evidence=r.reason,
            check_id=check_id,
            source="check",
            muted=r.mute is not None,
            display=str(r.details.get(display) or "") if display else "",
        )


def _row_type(*types: str) -> Callable[[dict[str, Any]], bool]:
    return lambda row: row.get("resource_type") in types


def _exposure_type(*types: str) -> Callable[[dict[str, Any]], bool]:
    return lambda row: row.get("exposure_type") in types


# ---- role chains (D-091): starts come from iam_analysis "role_chains"

WORKLOAD_KINDS = ("public_ec2", "lambda_url_none", "public_ecs_service")


def best_chain(chains: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Admin targets first, then the shortest, unconditional chain (stable by target)."""
    return min(
        chains,
        key=lambda c: (
            c.get("target_capability") != role_graph.ADMIN,
            int(c.get("length") or 0),
            bool(c.get("conditional")),
            str(c.get("target") or ""),
        ),
        default=None,
    )


def external_ident(node: str, account_id: str) -> dict[str, str]:
    """Identity of an external start node (another account, '*', a federated provider)."""
    kind = role_graph.node_kind(node)
    value = node.split(":", 1)[1] if ":" in node and kind != "wildcard" else node
    rtype = {
        "account": "aws-account",
        "wildcard": "any-principal",
        "federated": "iam-federated-provider",
    }.get(kind, kind)
    name = role_graph.node_label(node) if kind == "federated" else value
    return {
        "resource_type": rtype,
        "resource_name": name,
        "resource_id": value,
        "resource_arn": value if value.startswith("arn:") else "",
        "account_id": account_id,
        "region": GLOBAL,
    }


def _chain_starts(g: Graph, external: bool) -> Iterable[Entry]:
    for (acct, start), chains in sorted(g.chains.items()):
        if role_graph.is_external(start) != external:
            continue
        if external:
            chains = [c for c in chains if int(c.get("length") or 0) >= 2]
            if not chains:
                continue
            ident = external_ident(start, acct)
            evidence = "trusted by role policies of the account from outside it"
            display = role_graph.node_label(start)
        else:
            if start not in g.principals or is_admin(g.principals[start]):
                continue
            ident = g.principal_ident(start)
            evidence = "not an administrator; can assume other roles"
            display = ""
        yield Entry(
            kind="chain_start",
            ident=ident,
            evidence=evidence,
            source="iam_analysis",
            row={"chain_start": start, "chain_account": acct},
            display=display,
        )


def _workloads(g: Graph) -> Iterable[Entry]:
    for kind in WORKLOAD_KINDS:
        yield from g.entries(kind)


ENTRY_KINDS: dict[str, EntryKind] = {
    "public_ec2": EntryKind(
        "EC2 instance",
        lambda g: _exposed(g, "public_ec2", _row_type("ec2-instance")),
        ("exposure", "exposure:ec2_instances"),
    ),
    "lambda_url_none": EntryKind(
        "Lambda function",
        lambda g: _exposed(
            g,
            "lambda_url_none",
            lambda r: r.get("exposure_type") == "lambda_url" and r.get("auth") == "NONE",
        ),
        ("exposure", "exposure:lambda_functions", "exposure:lambda_url_configs"),
    ),
    "public_bucket": EntryKind(
        "S3 bucket",
        lambda g: _exposed(g, "public_bucket", _exposure_type("public_bucket")),
        (
            "exposure",
            "exposure:s3_buckets",
            "exposure:s3_account_public_access_block",
            "exposure:s3_bucket_access",
        ),
    ),
    "public_data_store": EntryKind(
        "data store",
        lambda g: _exposed(
            g,
            "public_data_store",
            _row_type("rds-instance", "redshift-cluster", "emr-cluster", "mq-broker"),
        ),
        (
            "exposure",
            "exposure:rds_instances",
            "exposure:redshift_clusters",
            "exposure:emr_clusters",
            "exposure:mq_brokers",
        ),
    ),
    "public_snapshot": EntryKind(
        "snapshot or image",
        lambda g: _exposed(g, "public_snapshot", _exposure_type("public_snapshot", "public_ami")),
        (
            "exposure",
            "exposure:ec2_snapshots",
            "exposure:ec2_snapshot_permissions",
            "exposure:ec2_images",
            "exposure:rds_snapshots",
            "exposure:rds_snapshots_attributes",
            "exposure:rds_cluster_snapshots",
            "exposure:rds_cluster_snapshots_attributes",
        ),
    ),
    "public_ecs_service": EntryKind(
        "ECS service",
        lambda g: _exposed(g, "public_ecs_service", _exposure_type("ecs_public_ip")),
        ("exposure", "exposure:ecs_cluster_arns", "exposure:ecs_services"),
    ),
    "public_eks": EntryKind(
        "EKS cluster",
        lambda g: _exposed(g, "public_eks", _exposure_type("eks_public_endpoint")),
        ("exposure", "exposure:eks_cluster_names", "exposure:eks_clusters"),
    ),
    "console_no_mfa": EntryKind(
        "IAM user",
        lambda g: _from_check(g, "console_no_mfa", "IAM-04"),
        ("check:IAM-04",),
    ),
    "old_access_key": EntryKind(
        "IAM user",
        lambda g: _from_check(g, "old_access_key", "IAM-08", "user"),
        ("check:IAM-08",),
    ),
    "cross_account_role": EntryKind(
        "IAM role",
        lambda g: _from_check(g, "cross_account_role", "IAM-10"),
        ("check:IAM-10",),
    ),
    "chain_principal": EntryKind(
        "IAM principal", lambda g: _chain_starts(g, external=False), ("iam",)
    ),
    "chain_external": EntryKind(
        "external principal", lambda g: _chain_starts(g, external=True), ("iam",)
    ),
}
# Exposed workloads that run with a role: the union of their entry kinds (same Entry objects).
ENTRY_KINDS["exposed_workload"] = EntryKind(
    "exposed workload",
    _workloads,
    tuple(dict.fromkeys(i for k in WORKLOAD_KINDS for i in ENTRY_KINDS[k].inputs)),
)


# ------------------------------------------------------------------ conditions


def _principal(
    g: Graph, entry: Entry, keep: Callable[[dict[str, Any]], bool], words: Callable[..., str]
) -> Hit | None:
    arn = g.entry_principal(entry)
    p = g.principals.get(arn or "")
    if not arn or p is None or not keep(p):
        return None
    return Hit(
        [g.principal_step(arn)],
        {"principal": str(p.get("principal_name") or arn), "capability": words(p)},
    )


def principal_privileged(g: Graph, entry: Entry) -> Hit | None:
    return _principal(g, entry, is_privileged, capability_text)


def principal_admin(g: Graph, entry: Entry) -> Hit | None:
    return _principal(g, entry, is_admin, capability_text)


def principal_data_exfil(g: Graph, entry: Entry) -> Hit | None:
    return _principal(
        g,
        entry,
        lambda p: iam_mod.DATA_EXFIL in (p.get("categories") or []),
        lambda p: "can read data on all resources",
    )


def imdsv1(g: Graph, entry: Entry) -> Hit | None:
    inst = g.instance(entry.ident)
    if inst is None:
        return None
    opts = inst.get("MetadataOptions") or {}
    if opts.get("HttpTokens") == "required" or opts.get("HttpEndpoint") == "disabled":
        return None
    tokens = opts.get("HttpTokens") or "unknown"
    linked = g.match("EC2-04", entry.ident, vulnerable=False)
    return Hit(
        [
            make_step(
                "weakness",
                entry.ident,
                f"IMDSv1 allowed (HttpTokens={tokens}): instance credentials reachable via SSRF",
                check_id="EC2-04" if linked else "",
                source="check" if linked else "collector",
                muted=any(r.mute is not None for r in linked),
            )
        ]
    )


def open_admin_port(g: Graph, entry: Entry) -> Hit | None:
    ports = admin_ports(entry.row.get("open_ports") or [])
    if not ports:
        return None
    return Hit(
        [
            make_step(
                "weakness",
                entry.ident,
                "administrative port open to the internet: " + "; ".join(ports),
                check_id="EC2-08" if "EC2-08" in g.outcomes else "",
                source="exposure",
            )
        ],
        {"ports": "; ".join(ports)},
    )


def _vulnerable_in(g: Graph, entry: Entry, check_ids: Iterable[str], stage: str) -> Hit | None:
    steps = [
        make_step(stage, ident_of(r), r.reason, check_id=cid, muted=r.mute is not None)
        for cid in check_ids
        for r in g.match(cid, entry.ident)
    ]
    if not steps:
        return None
    return Hit(steps, {"weakness": "; ".join(s["evidence"].rstrip(".") for s in steps)})


def user_data_secrets(g: Graph, entry: Entry) -> Hit | None:
    return _vulnerable_in(g, entry, ("EC2-05",), "weakness")


def s3_weak(g: Graph, entry: Entry) -> Hit | None:
    return _vulnerable_in(g, entry, ("S3-04", "S3-07", "S3-08"), "weakness")


def store_unencrypted(g: Graph, entry: Entry) -> Hit | None:
    return _vulnerable_in(g, entry, ("RDS-10", "REDSHIFT-01", "EMR-02"), "weakness")


def store_open_sg(g: Graph, entry: Entry) -> Hit | None:
    hit = _vulnerable_in(g, entry, ("RDS-02", "REDSHIFT-03"), "weakness")
    if hit:
        return hit
    ports = list(entry.row.get("open_ports") or [])
    if not ports:
        return None
    text = "security group open to the internet: " + "; ".join(ports)
    return Hit([make_step("weakness", entry.ident, text, source="exposure")], {"weakness": text})


def cloudtrail_bucket(g: Graph, entry: Entry) -> Hit | None:
    name = entry.ident["resource_name"]
    steps = [
        make_step(
            "target",
            ident_of(r),
            f"bucket stores the logs of trail {r.name}",
            check_id="CT-09",
            muted=r.mute is not None,
        )
        for r in g.resources("CT-09", vulnerable=False)
        if r.account_id == entry.ident["account_id"] and r.details.get("s3_bucket") == name
    ]
    if not steps:
        return None
    return Hit(steps, {"trail": ", ".join(s["resource_name"] for s in steps)})


def snapshot_unencrypted(g: Graph, entry: Entry) -> Hit | None:
    steps = [
        make_step("weakness", ident_of(r), r.reason, check_id=cid, muted=r.mute is not None)
        for cid in ("EC2-01", "EC2-03", "RDS-03")
        for r in g.match(cid, entry.ident, vulnerable=False)
        if r.details.get("encrypted") is False
    ]
    return Hit(steps) if steps else None


def ecs_privileged_container(g: Graph, entry: Entry) -> Hit | None:
    svc = g.ecs_service(entry.ident)
    td_arn = str((svc or {}).get("taskDefinition") or "")
    if not td_arn:
        return None
    ident = {**entry.ident, "resource_type": "ecs-task-definition", "resource_arn": td_arn}
    ident["resource_id"] = td_arn
    steps = [
        make_step("weakness", ident_of(r), r.reason, check_id="ECS-08", muted=r.mute is not None)
        for r in g.match("ECS-08", ident)
    ]
    if not steps:
        return None
    return Hit(steps, {"weakness": "; ".join(s["evidence"].rstrip(".") for s in steps)})


def eks_admin_nodes(g: Graph, entry: Entry) -> Hit | None:
    steps: list[dict[str, Any]] = []
    roles: list[str] = []
    for r in g.resources("EKS-05"):
        if (
            r.account_id != entry.ident["account_id"]
            or _region(r.region) != entry.ident["region"]
            or r.details.get("cluster") != entry.ident["resource_name"]
        ):
            continue
        role_arn = str(r.details.get("role_arn") or "")
        p = g.principals.get(role_arn)
        if not (r.details.get("admin_policies") or (p is not None and is_privileged(p))):
            continue
        steps.append(
            make_step(
                "weakness", ident_of(r), r.reason, check_id="EKS-05", muted=r.mute is not None
            )
        )
        if p is not None:
            steps.append(g.principal_step(role_arn))
        roles.append(str(r.details.get("role_name") or role_arn))
    if not steps:
        return None
    return Hit(steps, {"principal": ", ".join(roles)})


def _hop_evidence(g: Graph, hop: dict[str, Any]) -> str:
    via = str(hop.get("via") or "")
    text = f"assumable from {g.node_name(str(hop.get('from') or ''))} ({via} trust"
    if hop.get("identity_policy"):
        text += "; identity policy allows sts:AssumeRole"
    if hop.get("assumes_external_policy"):
        text += "; caller's own policies unknown"
    text += ")"
    if hop.get("conditional"):
        keys = ", ".join(hop.get("condition_keys") or []) or "identity policy condition"
        text += f"; conditional on {keys}"
    return text


def chain_hit(g: Graph, chain: dict[str, Any], others: int) -> Hit:
    """Steps for each hop of a chain and the words it adds to the narrative."""
    steps: list[dict[str, Any]] = []
    hops = list(chain.get("hops") or [])
    target = str(chain.get("target") or "")
    for i, hop in enumerate(hops):
        to = str(hop.get("to") or "")
        if to not in g.principals:
            continue
        evidence = _hop_evidence(g, hop)
        if i == len(hops) - 1:
            evidence += "; " + capability_text(g.principals[to])
        steps.append(make_step("privilege", g.principal_ident(to), evidence, source="iam_analysis"))
    more = f" (and {others} other privileged role(s))" if others else ""
    first = hops[0] if hops else {}
    trust = str(first.get("via") or "")
    if first.get("conditional"):
        trust += ", conditional"
    return Hit(
        steps,
        {
            "chain": " -> ".join(
                g.node_name(n) for n in [chain.get("start"), *(h.get("to") for h in hops)] if n
            ),
            "target": g.node_name(target),
            "first": g.node_name(str(first.get("to") or "")),
            "trust": f"{trust} trust",
            "capability": capability_text(g.principals[target])
            if target in g.principals
            else "is privileged",
            "more": more,
        },
    )


def _weak_identity(g: Graph, arn: str) -> list[dict[str, Any]]:
    """IAM-08 (old key) / IAM-04 (console without MFA) results for a user, when they ran."""
    return [
        make_step("weakness", ident_of(r), r.reason, check_id=cid, muted=r.mute is not None)
        for cid in ("IAM-08", "IAM-04")
        for r in g.resources(cid)
        if r.arn == arn
    ]


def role_chain(g: Graph, entry: Entry) -> Hit | None:
    start = str(entry.row.get("chain_start") or "")
    chains = g.chains_from(str(entry.row.get("chain_account") or ""), start)
    if role_graph.is_external(start):
        chains = [c for c in chains if int(c.get("length") or 0) >= 2]
    chain = best_chain(chains)
    if chain is None:
        return None
    hit = chain_hit(g, chain, len(chains) - 1)
    hit.words["weak"] = ""
    if role_graph.is_external(start):
        first = (chain.get("hops") or [{}])[0]
        kind = role_graph.node_kind(start)
        # Anyone (*) or a federated provider with an unconditional first hop is Critical;
        # a condition (e.g. aws:PrincipalOrgID) keeps the rule's High (aligned with D-090).
        if kind in ("wildcard", "federated") and not first.get("conditional"):
            hit.severity = "Critical"
        return hit
    hit.words["start_type"] = "IAM user" if ":user/" in start else "IAM role"
    weak = _weak_identity(g, start) if ":user/" in start else []
    if weak:
        hit.steps = weak + hit.steps
        hit.severity = "High"
        hit.words["weak"] = (
            " The user also has " + "; ".join(s["evidence"].rstrip(".") for s in weak) + "."
        )
    return hit


def principal_chain_to_admin(g: Graph, entry: Entry) -> Hit | None:
    """The entry's role is not an administrator but reaches one through a role chain."""
    arn = g.entry_principal(entry)
    p = g.principals.get(arn or "")
    if not arn or p is None or is_admin(p):
        return None
    chains = g.chains_from(str(p.get("account_id") or entry.ident["account_id"]), arn)
    chain = best_chain(chains)
    if chain is None:
        return None
    hit = chain_hit(g, chain, len(chains) - 1)
    hit.steps = [g.principal_step(arn), *hit.steps]
    hit.words["principal"] = str(p.get("principal_name") or arn)
    return hit


CONDITIONS: dict[str, Condition] = {
    "principal_privileged": Condition(principal_privileged, ("iam",)),
    "principal_admin": Condition(principal_admin, ("iam",)),
    "principal_data_exfil": Condition(principal_data_exfil, ("iam",)),
    "imdsv1": Condition(imdsv1),
    "open_admin_port": Condition(open_admin_port, ("exposure:ec2_security_groups",)),
    "user_data_secrets": Condition(user_data_secrets, ("check:EC2-05",)),
    "s3_weak": Condition(s3_weak, ("check:S3-04", "check:S3-07", "check:S3-08")),
    "cloudtrail_bucket": Condition(cloudtrail_bucket, ("check:CT-09",)),
    "store_unencrypted": Condition(
        store_unencrypted, ("check:RDS-10", "check:REDSHIFT-01", "check:EMR-02")
    ),
    "store_open_sg": Condition(
        store_open_sg, ("check:RDS-02", "check:REDSHIFT-03", "exposure:ec2_security_groups")
    ),
    "snapshot_unencrypted": Condition(
        snapshot_unencrypted, ("check:EC2-01", "check:EC2-03", "check:RDS-03")
    ),
    "ecs_privileged_container": Condition(ecs_privileged_container, ("check:ECS-08",)),
    "eks_admin_nodes": Condition(eks_admin_nodes, ("check:EKS-05",)),
    "role_chain": Condition(role_chain, ("iam",)),
    "principal_chain_to_admin": Condition(principal_chain_to_admin, ("iam",)),
}
# Role resolution for ECS needs the task definition (fetched only by ECS task-definition checks).
ROLE_INPUTS = {
    "public_ecs_service": ("collector:ecs_task_definition",),
    "exposed_workload": ("collector:ecs_task_definition",),
}


# ------------------------------------------------------------------ the rules

# Reviewable data, one row per path. Conditions are checked in order; the first
# condition's steps follow the entry step. Severity is advisory (not a catalog rating).
RULES: tuple[PathRule, ...] = (
    PathRule("ec2_imdsv1_privileged_role", "Critical", "public_ec2",
             ("imdsv1", "principal_privileged"),
             "Public EC2 instance with IMDSv1 and a privileged role",
             "Internet-reachable EC2 instance {entry} allows IMDSv1, so an SSRF flaw can steal "
             "the credentials of its role {principal}, which {capability}."),
    PathRule("ec2_admin_role", "High", "public_ec2", ("principal_admin",),
             "Public EC2 instance with an administrator role",
             "Internet-reachable EC2 instance {entry} runs with role {principal}, which "
             "{capability}; compromising the instance gives control of the account.",
             excludes=("imdsv1",)),
    PathRule("ec2_admin_port_privileged_role", "High", "public_ec2",
             ("open_admin_port", "principal_privileged"),
             "Public EC2 instance with an open admin port and a privileged role",
             "EC2 instance {entry} exposes an administrative port ({ports}) to the internet and "
             "runs with role {principal}, which {capability}."),
    PathRule("ec2_user_data_secrets", "High", "public_ec2", ("user_data_secrets",),
             "Public EC2 instance with secrets in user data",
             "Internet-reachable EC2 instance {entry} has possible secrets in its user data "
             "({weakness}), readable by anyone who gains a foothold on the instance."),
    PathRule("lambda_url_privileged_role", "Critical", "lambda_url_none",
             ("principal_privileged",),
             "Unauthenticated Lambda URL with a privileged role",
             "Lambda function {entry} has a public function URL without authentication and runs "
             "with role {principal}, which {capability}."),
    PathRule("lambda_url_data_role", "High", "lambda_url_none", ("principal_data_exfil",),
             "Unauthenticated Lambda URL with a data-access role",
             "Lambda function {entry} has a public function URL without authentication and runs "
             "with role {principal}, which {capability}.",
             excludes=("principal_privileged",)),
    PathRule("s3_public_weak_bucket", "Medium", "public_bucket", ("s3_weak",),
             "Public S3 bucket with weak data protection",
             "Public S3 bucket {entry} also has weak data protection ({weakness}), increasing "
             "the impact of data exposure."),
    PathRule("s3_public_cloudtrail_bucket", "High", "public_bucket", ("cloudtrail_bucket",),
             "Public S3 bucket holding CloudTrail logs",
             "S3 bucket {entry} stores the CloudTrail logs of trail {trail} and is public, "
             "exposing the audit trail to anyone."),
    PathRule("data_store_public_unencrypted", "High", "public_data_store",
             ("store_unencrypted",),
             "Public data store with weak encryption at rest",
             "Publicly accessible {entry_type} {entry} also has weak or missing encryption at "
             "rest ({weakness})."),
    PathRule("data_store_public_open_sg", "High", "public_data_store", ("store_open_sg",),
             "Public data store reachable from the internet",
             "Publicly accessible {entry_type} {entry} accepts traffic from the internet "
             "({weakness})."),
    PathRule("snapshot_public_unencrypted", "High", "public_snapshot",
             ("snapshot_unencrypted",),
             "Public unencrypted snapshot or image",
             "Public {entry_type} {entry} is not encrypted, so anyone can copy its data."),
    PathRule("ecs_public_privileged_role", "High", "public_ecs_service",
             ("principal_privileged",),
             "Public ECS service with a privileged task role",
             "ECS service {entry} gives its tasks public IP addresses and runs them with task "
             "role {principal}, which {capability}."),
    PathRule("ecs_public_privileged_container", "High", "public_ecs_service",
             ("ecs_privileged_container",),
             "Public ECS service running privileged containers",
             "ECS service {entry} gives its tasks public IP addresses and runs privileged "
             "containers ({weakness}), so a compromised container can take over its host."),
    PathRule("eks_public_admin_nodes", "High", "public_eks", ("eks_admin_nodes",),
             "Public EKS endpoint with over-privileged node roles",
             "EKS cluster {entry} has a public API endpoint and its node groups run with "
             "over-privileged role(s) {principal}."),
    PathRule("iam_console_no_mfa_privileged", "Critical", "console_no_mfa",
             ("principal_privileged",),
             "Console user without MFA who is privileged",
             "IAM user {entry} can sign in to the console without MFA and {capability}; a "
             "phished or guessed password gives control of the account."),
    PathRule("iam_old_key_admin", "High", "old_access_key", ("principal_admin",),
             "Old access key on an administrator",
             "IAM user {entry} has an old access key ({entry_evidence}) and {capability}; a "
             "leaked key gives control of the account."),
    PathRule("iam_cross_account_privileged", "Critical", "cross_account_role",
             ("principal_privileged",),
             "Cross-account role without ExternalId or MFA that is privileged",
             "Role {entry} can be assumed from another account without ExternalId or MFA and "
             "{capability}."),
    # ---- role chains (D-091); base severity, raised per path (see role_chain)
    PathRule("role_chain_to_admin", "Medium", "chain_principal", ("role_chain",),
             "Non-admin principal reaches an administrator role through a role chain",
             "{start_type} {entry} is not an administrator but can assume a chain of roles "
             "({chain}) ending at role {target}, which {capability}{more}.{weak}"),
    PathRule("cross_account_chain_to_admin", "High", "chain_external", ("role_chain",),
             "External principal reaches an administrator role through a role chain",
             "{entry} can assume role {first} from outside the account ({trust}) and from "
             "there a chain of roles ({chain}) ending at role {target}, which "
             "{capability}{more}."),
    PathRule("workload_role_chain_to_admin", "High", "exposed_workload",
             ("principal_chain_to_admin",),
             "Exposed workload whose role reaches an administrator role through a chain",
             "Internet-exposed {entry_type} {entry} runs with role {principal}, which is not "
             "an administrator but can assume a chain of roles ({chain}) ending at role "
             "{target}, which {capability}{more}."),
)  # fmt: skip


# ------------------------------------------------------------------ building


def rule_inputs(rule: PathRule) -> list[str]:
    inputs = list(ENTRY_KINDS[rule.entry].inputs)
    for name in (*rule.requires, *rule.excludes):
        inputs += CONDITIONS[name].inputs
        if name.startswith("principal_"):
            inputs += ROLE_INPUTS.get(rule.entry, ())
    return list(dict.fromkeys(inputs))


class _Words(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "?"


def _path(rule: PathRule, entry: Entry, hits: list[Hit]) -> dict[str, Any]:
    entry_label = ENTRY_KINDS[rule.entry].label
    first = make_step(
        "entry",
        entry.ident,
        entry.evidence,
        check_id=entry.check_id,
        source=entry.source,
        muted=entry.muted,
    )
    steps: list[dict[str, Any]] = [first]
    seen = {(first["stage"], first["resource_arn"], first["resource_id"], first["check_id"])}
    for hit in hits:
        for s in hit.steps:
            key = (s["stage"], s["resource_arn"], s["resource_id"], s["check_id"])
            if key not in seen:
                seen.add(key)
                steps.append(s)
    if any(s["stage"] == "privilege" for s in steps):
        acct = entry.ident["account_id"]
        steps.append(
            make_step(
                "target",
                {
                    "resource_type": "aws-account",
                    "resource_name": acct,
                    "resource_id": acct,
                    "account_id": acct,
                    "region": GLOBAL,
                },
                "control of the account's resources through the principal's permissions",
                source="impact",
            )
        )
    words = _Words(
        entry=entry.display or entry.ident["resource_name"] or entry.ident["resource_id"],
        entry_type=entry.ident["resource_type"].replace("-", " ") or entry_label,
        entry_evidence=entry.evidence.rstrip("."),
    )
    for hit in hits:
        words.update(hit.words)
    related = sorted(
        {s["check_id"] for s in steps if s["check_id"]}
        | set(entry.row.get("related_check_ids") or [])
    )
    digest = hashlib.sha256(
        "|".join(
            [
                rule.name,
                *(entry.ident[k] for k in IDENTITY),
                *sorted(f"{s['stage']}:{s['resource_arn'] or s['resource_id']}" for s in steps),
            ]
        ).encode()
    ).hexdigest()[:16]
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    severity = min(
        [rule.severity, *(h.severity for h in hits if h.severity in rank)],
        key=lambda s: rank.get(s, len(SEVERITIES)),
    )
    return {
        "id": f"AP-{digest}",
        "rule": rule.name,
        "severity": severity,
        "title": rule.title,
        "narrative": rule.narrative.format_map(words),
        **entry.ident,
        "entry_kind": rule.entry,
        "step_count": len(steps),
        "steps": steps,
        "related_check_ids": related,
        "related_checks": ", ".join(related),
        "includes_accepted_risk": any(s["muted"] for s in steps),
    }


def evaluate(g: Graph) -> list[dict[str, Any]]:
    paths: list[dict[str, Any]] = []
    for rule in RULES:
        for entry in g.entries(rule.entry):
            hits = [g.condition(name, entry) for name in rule.requires]
            if any(h is None for h in hits):
                continue
            if any(g.condition(name, entry) is not None for name in rule.excludes):
                continue
            paths.append(_path(rule, entry, [h for h in hits if h is not None]))
    posture = g.posture
    for p in paths:
        detection.annotate(p, posture)
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    paths.sort(
        key=lambda p: (
            rank.get(p["severity"], len(SEVERITIES)),
            0 if p["undetected"] else 1 if p["detection_unknown"] else 2,
            p["rule"],
            p["account_id"],
            p["region"],
            p["resource_name"],
            p["id"],
        )
    )
    return paths


def build(run: RunResult, ctx: PostContext) -> dict[str, Any]:
    g = Graph(run, ctx)
    paths = evaluate(g)
    not_evaluated = []
    for rule in RULES:
        gaps = g.gaps(rule_inputs(rule))
        if gaps:
            not_evaluated.append(
                {"rule": rule.name, "severity": rule.severity, "title": rule.title, "gaps": gaps}
            )
    counts = Counter(p["severity"] for p in paths)
    return {
        "generated_from": "exposure inventory, IAM analysis, check results and cached "
        "collector data",
        "limitations": list(LIMITATIONS),
        "resources": paths,
        "not_evaluated": not_evaluated,
        "rules": [
            {
                "rule": r.name,
                "severity": r.severity,
                "title": r.title,
                "entry": r.entry,
                "requires": list(r.requires),
                "excludes": list(r.excludes),
                "inputs": rule_inputs(r),
            }
            for r in RULES
        ],
        "counts": {s: counts[s] for s in SEVERITIES if counts[s]},
        "undetected": sum(1 for p in paths if p["undetected"]),
        "detection_unknown": sum(1 for p in paths if p["detection_unknown"]),
        "detection_posture": g.posture.table(),
    }


@step(90)
def attack_paths(run: RunResult, ctx: PostContext) -> None:
    doc = build(run, ctx)
    run.artifacts[ARTIFACT] = doc
    run.summary_extras[ARTIFACT] = {
        "total": len(doc["resources"]),
        "by_severity": doc["counts"],
        "not_evaluated": len(doc["not_evaluated"]),
        "undetected": doc["undetected"],
        "detection_unknown": doc["detection_unknown"],
    }
