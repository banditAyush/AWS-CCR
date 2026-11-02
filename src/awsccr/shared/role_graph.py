"""Role-assumption graph and multi-hop role chains (D-091). Pure: no AWS calls.

Built from one account's cached ``GetAccountAuthorizationDetails`` and its IAM
analysis (D-081). Nodes are the account's users and roles (by ARN) plus external
nodes named in role trust policies: ``account:<id>`` (another AWS account),
``service:<name>``, ``federated:<provider>`` and ``*`` (anyone).

An edge P -> R means "P can become role R":

* R's trust policy allows P: by P's exact ARN (``exact``), by P's account root or
  bare account id (``account_root``), by ``*`` (``wildcard``), or by a federated
  provider / service principal. Trust Conditions never remove an edge; the edge is
  ``conditional`` and the condition keys are listed. Only an unconditional Deny
  naming P (or ``*``) and covering the action removes it.
* For P inside the scanned account: when the trust names P's exact ARN (or ``*``)
  the trust policy alone grants access (same-account resource-policy rule) and the
  identity policy is not required; when it names the account root, P's identity
  policies must allow ``sts:AssumeRole`` on R's ARN (``Evaluator.allows``). An
  unconditional Deny of ``sts:AssumeRole`` on ``*`` in P's policies removes P's edges.
* External nodes have unknown policies: only the trust policy is checked and the
  hop is marked ``assumes_external_policy``.

``chains`` runs a bounded breadth-first search (``MAX_DEPTH`` hops) from every
start that is not already an administrator (service principals are not starts) and
keeps the shortest path to every role that is an administrator or can escalate.
Paths are not extended beyond an administrator role (it can already do anything).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from awsccr.shared.iam_analysis import FULL_ADMIN, PRIVESC, Evaluator, IamAnalysis
from awsccr.shared.iam_policy import (
    BARE_ACCOUNT,
    AuthorizationDetails,
    _matches,
    as_list,
    is_service_linked,
    normalize_document,
    principal_account,
    statements,
)

MAX_DEPTH = 4
ASSUME = "sts:AssumeRole"
FEDERATED_ACTIONS = (
    "sts:AssumeRoleWithWebIdentity",
    "sts:AssumeRoleWithSAML",
    ASSUME,
)
WILDCARD = "*"

EXACT = "exact"
ACCOUNT_ROOT = "account_root"
WILDCARD_TRUST = "wildcard"
FEDERATED = "federated"
SERVICE = "service"
# Preference when several trust statements give the same edge.
VIA_ORDER = (EXACT, WILDCARD_TRUST, ACCOUNT_ROOT, FEDERATED, SERVICE)

ADMIN = "admin"
ESCALATION = "escalation"


def node_kind(node: str) -> str:
    """``user | role | account | wildcard | federated | service`` for a node id."""
    if node == WILDCARD:
        return "wildcard"
    prefix, _, _ = node.partition(":")
    if prefix in ("account", "federated", "service"):
        return prefix
    return "user" if ":user/" in node else "role"


def is_external(node: str) -> bool:
    return node_kind(node) not in ("user", "role")


def node_label(node: str, names: dict[str, str] | None = None) -> str:
    """Short display name of a node."""
    kind = node_kind(node)
    if kind == "wildcard":
        return "anyone (*)"
    if kind == "account":
        return "account " + node.split(":", 1)[1]
    if kind in ("federated", "service"):
        value = node.split(":", 1)[1]
        return value.rsplit("/", 1)[-1] if value.startswith("arn:") else value
    if names and node in names:
        return names[node]
    return node.rsplit("/", 1)[-1]


# ------------------------------------------------------------------ model


@dataclass(frozen=True)
class Hop:
    source: str
    target: str
    via: str
    conditional: bool = False
    condition_keys: tuple[str, ...] = ()
    identity_policy: bool = False  # the hop relies on P's identity policy
    assumes_external_policy: bool = False
    trusted_principal: str = ""  # the trust-policy principal that matched

    def rank(self) -> tuple[bool, int]:
        return (self.conditional, VIA_ORDER.index(self.via))

    def as_dict(self) -> dict[str, Any]:
        return {
            "from": self.source,
            "to": self.target,
            "via": self.via,
            "conditional": self.conditional,
            "condition_keys": list(self.condition_keys),
            "identity_policy": self.identity_policy,
            "assumes_external_policy": self.assumes_external_policy,
            "trusted_principal": self.trusted_principal,
        }


@dataclass(frozen=True)
class Chain:
    start: str
    target: str
    hops: tuple[Hop, ...]
    target_capability: str  # admin | escalation
    account_id: str = ""

    @property
    def length(self) -> int:
        return len(self.hops)

    @property
    def start_kind(self) -> str:
        return node_kind(self.start)

    @property
    def conditional(self) -> bool:
        return any(h.conditional for h in self.hops)

    @property
    def nodes(self) -> list[str]:
        return [self.start, *(h.target for h in self.hops)]

    def text(self, names: dict[str, str] | None = None) -> str:
        return " -> ".join(node_label(n, names) for n in self.nodes)

    def as_dict(self, names: dict[str, str] | None = None) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "start": self.start,
            "start_kind": self.start_kind,
            "start_label": node_label(self.start, names),
            "target": self.target,
            "target_label": node_label(self.target, names),
            "target_capability": self.target_capability,
            "length": self.length,
            "conditional": self.conditional,
            "path_text": self.text(names),
            "hops": [h.as_dict() for h in self.hops],
        }


# ------------------------------------------------------------------ trust policies


@dataclass(frozen=True)
class TrustStatement:
    effect: str
    principals: tuple[tuple[str, str], ...]  # (AWS|Federated|Service|*, value)
    not_principal: bool
    actions: tuple[str, ...]
    not_action: bool
    condition_keys: tuple[str, ...]

    @classmethod
    def parse(cls, raw: dict[str, Any]) -> TrustStatement:
        not_principal = "NotPrincipal" in raw
        principal = raw.get("NotPrincipal" if not_principal else "Principal")
        found: list[tuple[str, str]] = []
        if principal == WILDCARD:
            found.append((WILDCARD, WILDCARD))
        elif isinstance(principal, dict):
            for ptype in ("AWS", "Federated", "Service"):
                for value in as_list(principal.get(ptype)):
                    text = str(value).strip()
                    found.append((WILDCARD, WILDCARD) if text == WILDCARD else (ptype, text))
        not_action = "NotAction" in raw
        keys: set[str] = set()
        cond = raw.get("Condition")
        if isinstance(cond, dict):
            for block in cond.values():
                if isinstance(block, dict):
                    keys.update(str(k) for k in block)
        return cls(
            str(raw.get("Effect", "")),
            tuple(found),
            not_principal,
            tuple(str(a) for a in as_list(raw.get("NotAction" if not_action else "Action"))),
            not_action,
            tuple(sorted(keys)),
        )

    @property
    def conditional(self) -> bool:
        return bool(self.condition_keys)

    def covers(self, action: str) -> bool:
        hit = any(_matches(p, action) for p in self.actions)
        return not hit if self.not_action else hit

    def covers_any(self, actions: Iterable[str]) -> bool:
        return any(self.covers(a) for a in actions)


def trust_statements(role: dict[str, Any]) -> list[TrustStatement]:
    doc = normalize_document(role.get("AssumeRolePolicyDocument") or {})
    return [TrustStatement.parse(s) for s in statements(doc)]


def _actions_for(ptype: str) -> tuple[str, ...]:
    return FEDERATED_ACTIONS if ptype in ("Federated", WILDCARD) else (ASSUME,)


# ------------------------------------------------------------------ the graph


@dataclass
class Principal:
    arn: str
    principal_id: str
    name: str
    kind: str  # user | role
    evaluator: Evaluator


@dataclass
class RoleGraph:
    account_id: str
    principals: dict[str, Principal] = field(default_factory=dict)  # in-account, by ARN
    edges: dict[str, dict[str, Hop]] = field(default_factory=dict)  # source -> target -> hop

    def add(self, hop: Hop) -> None:
        if hop.source == hop.target:
            return
        out = self.edges.setdefault(hop.source, {})
        current = out.get(hop.target)
        if current is None or hop.rank() < current.rank():
            out[hop.target] = hop

    def nodes(self) -> set[str]:
        found = set(self.principals)
        for src, targets in self.edges.items():
            found.add(src)
            found.update(targets)
        return found


def _account_of(arn: str) -> str:
    acct = principal_account(arn)
    return acct if acct and acct != WILDCARD else ""


def build_graph(
    details: AuthorizationDetails, analysis: IamAnalysis, account_id: str = ""
) -> RoleGraph:
    """The role-assumption graph of one account. Pure."""
    roles = [r for r in details.roles if not is_service_linked(r) and r.get("Arn")]
    acct = account_id or next(
        (a for r in roles if (a := _account_of(str(r["Arn"])))),
        next((a for u in details.users if (a := _account_of(str(u.get("Arn") or "")))), ""),
    )
    graph = RoleGraph(acct)
    for user in details.users:
        arn = str(user.get("Arn") or "")
        if arn and arn in analysis.principals:
            graph.principals[arn] = Principal(
                arn,
                str(user.get("UserId") or ""),
                str(user.get("UserName") or ""),
                "user",
                Evaluator(details.user_policies(user, include_groups=True)),
            )
    for role in roles:
        arn = str(role["Arn"])
        if arn in analysis.principals:
            graph.principals[arn] = Principal(
                arn,
                str(role.get("RoleId") or ""),
                str(role.get("RoleName") or ""),
                "role",
                Evaluator(details.role_policies(role)),
            )
    by_id = {p.principal_id: p for p in graph.principals.values() if p.principal_id}
    # Principals that hold sts:AssumeRole somewhere (candidates for account-root trusts).
    assumers = [p for p in graph.principals.values() if p.evaluator.grant(ASSUME) is not None]
    for role in roles:
        arn = str(role["Arn"])
        if arn not in graph.principals:
            continue
        _role_edges(graph, arn, trust_statements(role), by_id, assumers)
    return graph


def _resolve_exact(graph: RoleGraph, value: str, by_id: dict[str, Principal]) -> str | None:
    """The in-account principal an exact trust principal names, if any."""
    if value in graph.principals:
        return value
    if value in by_id:
        return by_id[value].arn
    if ":assumed-role/" in value and _account_of(value) == graph.account_id:
        role_name = value.split(":assumed-role/", 1)[1].split("/", 1)[0]
        return next(
            (p.arn for p in graph.principals.values() if p.kind == "role" and p.name == role_name),
            None,
        )
    return None


def _denied(denies: list[TrustStatement], forms: set[str], actions: tuple[str, ...]) -> bool:
    """An unconditional trust Deny naming one of ``forms`` (or ``*``) for the action."""
    for d in denies:
        if not d.covers_any(actions):
            continue
        if any(value in forms or ptype == WILDCARD for ptype, value in d.principals):
            return True
    return False


def _role_edges(
    graph: RoleGraph,
    role_arn: str,
    trust: list[TrustStatement],
    by_id: dict[str, Principal],
    assumers: list[Principal],
) -> None:
    denies = [s for s in trust if s.effect == "Deny" and not s.conditional and not s.not_principal]
    for stmt in trust:
        if stmt.effect != "Allow":
            continue
        principals = stmt.principals
        if stmt.not_principal:  # Allow + NotPrincipal: everyone except the listed ones
            principals = ((WILDCARD, WILDCARD),)
        keys = stmt.condition_keys
        cond = stmt.conditional or stmt.not_principal
        for ptype, value in principals:
            actions = _actions_for(ptype)
            if not stmt.covers_any(actions):
                continue
            if ptype == WILDCARD:
                if not _denied(denies, {WILDCARD}, actions):
                    graph.add(Hop(WILDCARD, role_arn, WILDCARD_TRUST, cond, keys, False, True, "*"))
                # Same-account principals: '*' grants through the trust policy alone.
                for p in graph.principals.values():
                    _in_account(graph, p, role_arn, WILDCARD_TRUST, cond, keys, denies, "*")
            elif ptype == "Federated":
                node = f"federated:{value}"
                if not _denied(denies, {value}, actions):
                    graph.add(Hop(node, role_arn, FEDERATED, cond, keys, False, True, value))
            elif ptype == "Service":
                node = f"service:{value}"
                if not _denied(denies, {value}, actions):
                    graph.add(Hop(node, role_arn, SERVICE, cond, keys, False, True, value))
            else:
                _aws_principal(graph, role_arn, value, cond, keys, denies, by_id, assumers)


def _aws_principal(
    graph: RoleGraph,
    role_arn: str,
    value: str,
    cond: bool,
    keys: tuple[str, ...],
    denies: list[TrustStatement],
    by_id: dict[str, Principal],
    assumers: list[Principal],
) -> None:
    acct = principal_account(value)
    root = BARE_ACCOUNT.match(value) is not None or value.endswith(":root")
    if acct and acct == graph.account_id:
        if root:
            for p in assumers:
                _in_account(graph, p, role_arn, ACCOUNT_ROOT, cond, keys, denies, value)
            return
        arn = _resolve_exact(graph, value, by_id)
        if arn:
            p = graph.principals[arn]
            _in_account(graph, p, role_arn, EXACT, cond, keys, denies, value)
        return
    if acct is None:  # a unique ID (deleted principal) or something unrecognised
        arn = by_id[value].arn if value in by_id else None
        if arn:
            _in_account(graph, graph.principals[arn], role_arn, EXACT, cond, keys, denies, value)
        return
    forms = {value, acct, f"arn:aws:iam::{acct}:root"}
    if _denied(denies, forms, (ASSUME,)):
        return
    via = ACCOUNT_ROOT if root else EXACT
    graph.add(Hop(f"account:{acct}", role_arn, via, cond, keys, False, True, value))


def _in_account(
    graph: RoleGraph,
    p: Principal,
    role_arn: str,
    via: str,
    cond: bool,
    keys: tuple[str, ...],
    denies: list[TrustStatement],
    trusted: str,
) -> None:
    if p.arn == role_arn or _denied(denies, {p.arn, p.principal_id}, (ASSUME,)):
        return
    if p.evaluator.denied(ASSUME):
        return
    identity = via == ACCOUNT_ROOT
    if identity:
        grant = p.evaluator.allows(ASSUME, role_arn)
        if grant is None:
            return
        cond = cond or grant.conditional
    graph.add(Hop(p.arn, role_arn, via, cond, keys, identity, False, trusted))


# ------------------------------------------------------------------ search


def _capability(analysis: IamAnalysis, arn: str) -> str | None:
    p = analysis.principals.get(arn)
    if p is None or p.principal_type != "role":
        return None
    if p.is_admin:
        return ADMIN
    return ESCALATION if p.categories & {FULL_ADMIN, PRIVESC} else None


def search(graph: RoleGraph, analysis: IamAnalysis, max_depth: int = MAX_DEPTH) -> list[Chain]:
    targets = {n: c for n in graph.principals if (c := _capability(analysis, n))}
    admins = {n for n, c in targets.items() if c == ADMIN}
    starts = [
        n
        for n in sorted(graph.nodes())
        if node_kind(n) != "service"
        and not (n in graph.principals and analysis.principals[n].is_admin)
        and graph.edges.get(n)
    ]
    out: list[Chain] = []
    for start in starts:
        parent: dict[str, Hop] = {}
        depth = {start: 0}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            if depth[node] >= max_depth or (node != start and node in admins):
                continue
            for nxt, hop in sorted(graph.edges.get(node, {}).items()):
                if nxt in depth:
                    continue
                depth[nxt] = depth[node] + 1
                parent[nxt] = hop
                queue.append(nxt)
        for target in sorted(t for t in parent if t in targets):
            hops: list[Hop] = []
            node = target
            while node != start:
                hop = parent[node]
                hops.append(hop)
                node = hop.source
            out.append(
                Chain(start, target, tuple(reversed(hops)), targets[target], graph.account_id)
            )
    return out


def chains(
    details: AuthorizationDetails,
    analysis: IamAnalysis,
    account_id: str = "",
    max_depth: int = MAX_DEPTH,
) -> list[Chain]:
    """Shortest chain per (start, target) to an admin or escalating role. Pure."""
    return search(build_graph(details, analysis, account_id), analysis, max_depth)


def names(analysis: IamAnalysis) -> dict[str, str]:
    return {arn: p.name for arn, p in analysis.principals.items()}
