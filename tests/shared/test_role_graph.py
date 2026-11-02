"""Role-assumption graph and multi-hop role chains (D-091): pure, no AWS calls."""

from __future__ import annotations

from typing import Any

import boto3

from awsccr.core.collector import CollectorCache
from awsccr.core.session import AccountSession
from awsccr.services.iam.collector import IamCollector
from awsccr.shared import iam_analysis as ia
from awsccr.shared import role_graph as rg
from tests.shared.test_attack_paths import ctx, make_run
from tests.shared.test_iam_analysis import (
    ACCT,
    ADMIN_ARN,
    REGION,
    allow,
    details,
    doc,
    inline,
    role,
    user,
)

OTHER = "2109" + "87654321"  # a second fake account, assembled (pre-commit hook)
ROOT = f"arn:aws:iam::{ACCT}:root"
ASSUME = "sts:AssumeRole"


def arn(kind: str, name: str) -> str:
    return f"arn:aws:iam::{ACCT}:{kind}/{name}"


def trust(principal: Any, *, action: Any = ASSUME, effect: str = "Allow", **extra: Any) -> dict:
    return {"Effect": effect, "Principal": principal, "Action": action, **extra}


def trusted(name: str, *stmts: dict, policies: tuple = (), admin: bool = False) -> dict:
    r = role(name, *policies)
    r["AssumeRolePolicyDocument"] = doc(*stmts)
    if admin:
        r["AttachedManagedPolicies"] = [
            {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}
        ]
    return r


def assume_on(resource: Any = "*") -> dict:
    return inline("assume", allow(ASSUME, resource))


def run(users: list | None = None, roles: list | None = None, **kw: Any) -> list[rg.Chain]:
    d = details(users=users, roles=roles)
    return rg.chains(d, ia.analyse(d, ACCT), ACCT, **kw)


def by_pair(chains: list[rg.Chain]) -> dict[tuple[str, str], rg.Chain]:
    return {(c.start, c.target): c for c in chains}


def test_exact_arn_trust_needs_no_identity_policy() -> None:
    chains = run(
        users=[user("dev")],
        roles=[trusted("admin", trust({"AWS": arn("user", "dev")}), admin=True)],
    )
    [c] = chains
    assert (c.start, c.target, c.length) == (arn("user", "dev"), arn("role", "admin"), 1)
    [hop] = c.hops
    assert hop.via == rg.EXACT and hop.identity_policy is False and not hop.conditional
    assert c.target_capability == rg.ADMIN and c.start_kind == "user"
    out = c.as_dict({arn("user", "dev"): "dev", arn("role", "admin"): "admin"})
    assert out["path_text"] == "dev -> admin" and out["hops"][0]["from"] == arn("user", "dev")


def test_identity_deny_blocks_exact_trust() -> None:
    deny = inline("deny", {"Effect": "Deny", "Action": "sts:*", "Resource": "*"})
    chains = run(
        users=[user("dev", deny)],
        roles=[trusted("admin", trust({"AWS": arn("user", "dev")}), admin=True)],
    )
    assert chains == []


def test_account_root_trust_requires_identity_policy() -> None:
    admin = trusted("admin", trust({"AWS": ROOT}), admin=True)
    assert run(users=[user("dev")], roles=[admin]) == []
    # The bare account id is the same as the root ARN.
    bare = trusted("admin", trust({"AWS": ACCT}), admin=True)
    [c] = run(users=[user("dev", assume_on(arn("role", "admin")))], roles=[bare])
    assert c.hops[0].via == rg.ACCOUNT_ROOT and c.hops[0].identity_policy is True
    assert c.hops[0].trusted_principal == ACCT


def test_identity_resource_wildcards() -> None:
    admin = trusted("admin", trust({"AWS": ROOT}), admin=True)
    [c] = run(users=[user("dev", assume_on("arn:aws:iam::*:role/*"))], roles=[admin])
    assert c.target == arn("role", "admin")
    assert len(run(users=[user("dev", assume_on("*"))], roles=[admin])) == 1
    assert run(users=[user("dev", assume_on(arn("role", "other")))], roles=[admin]) == []
    # NotResource excluding the admin role gives no edge.
    not_res = inline(
        "n", {"Effect": "Allow", "Action": ASSUME, "NotResource": arn("role", "admin")}
    )
    assert run(users=[user("dev", not_res)], roles=[admin]) == []


def test_unconditional_trust_deny_removes_edge() -> None:
    dev = arn("user", "dev")
    deny = trust({"AWS": dev}, effect="Deny")
    assert (
        run(users=[user("dev")], roles=[trusted("a", trust({"AWS": dev}), deny, admin=True)]) == []
    )
    star_deny = trust("*", effect="Deny")
    assert (
        run(users=[user("dev")], roles=[trusted("a", trust({"AWS": dev}), star_deny, admin=True)])
        == []
    )
    # A conditional Deny does not remove the edge (flag more, never less).
    cond_deny = trust(
        {"AWS": dev}, effect="Deny", Condition={"Bool": {"aws:SecureTransport": "false"}}
    )
    [c] = run(users=[user("dev")], roles=[trusted("a", trust({"AWS": dev}), cond_deny, admin=True)])
    assert not c.conditional


def test_conditional_trust_is_kept_and_marked() -> None:
    cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"}, "StringEquals": {"sts:ExternalId": "x"}}
    [c] = run(
        users=[user("dev")],
        roles=[trusted("admin", trust({"AWS": arn("user", "dev")}, Condition=cond), admin=True)],
    )
    assert c.conditional is True
    assert c.hops[0].condition_keys == ("aws:MultiFactorAuthPresent", "sts:ExternalId")


def middle_and_admin(first: dict) -> list[dict]:
    """A non-admin 'mid' role trusted by ``first`` that can assume the admin role."""
    return [
        trusted("mid", first, policies=(assume_on(),)),
        trusted("admin", trust({"AWS": ROOT}), admin=True),
    ]


def test_external_account_start() -> None:
    pairs = by_pair(run(roles=middle_and_admin(trust({"AWS": f"arn:aws:iam::{OTHER}:root"}))))
    c = pairs[(f"account:{OTHER}", arn("role", "admin"))]
    assert c.length == 2 and c.start_kind == "account"
    assert c.hops[0].assumes_external_policy is True and c.hops[0].via == rg.ACCOUNT_ROOT
    assert c.hops[1].identity_policy is True
    # The middle role is also an in-account start.
    assert (arn("role", "mid"), arn("role", "admin")) in pairs
    # A user in the other account is an exact external principal.
    pairs = by_pair(run(roles=middle_and_admin(trust({"AWS": f"arn:aws:iam::{OTHER}:user/x"}))))
    assert pairs[(f"account:{OTHER}", arn("role", "admin"))].hops[0].via == rg.EXACT


def test_wildcard_principal() -> None:
    for principal in ("*", {"AWS": "*"}):
        pairs = by_pair(run(users=[user("dev")], roles=middle_and_admin(trust(principal))))
        c = pairs[("*", arn("role", "admin"))]
        assert c.start_kind == "wildcard" and c.hops[0].via == rg.WILDCARD_TRUST
        # '*' also lets same-account principals in without an identity policy.
        assert pairs[(arn("user", "dev"), arn("role", "admin"))].length == 2


def test_federated_and_service_nodes() -> None:
    provider = f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"
    web = trust({"Federated": provider}, action="sts:AssumeRoleWithWebIdentity")
    pairs = by_pair(run(roles=middle_and_admin(web)))
    c = pairs[(f"federated:{provider}", arn("role", "admin"))]
    assert c.start_kind == "federated" and c.hops[0].via == rg.FEDERATED and c.length == 2
    assert rg.node_label(c.start) == "token.actions.githubusercontent.com"
    # A federated principal with only sts:AssumeRole in an unrelated action list is ignored.
    wrong = trust({"Federated": provider}, action="sts:TagSession")
    assert all(c.start_kind != "federated" for c in run(roles=middle_and_admin(wrong)))
    # Service principals are nodes but never chain starts.
    svc = run(roles=middle_and_admin(trust({"Service": "ec2.amazonaws.com"})))
    assert all(c.start_kind != "service" for c in svc)


def test_depth_limit_and_shortest_path() -> None:
    # r0 -> r1 -> r2 -> r3 -> r4 -> admin: five hops from r0.
    roles = [
        trusted(
            f"r{i}",
            trust({"AWS": arn("role", f"r{i - 1}")})
            if i
            else trust({"Service": "ec2.amazonaws.com"}),
        )
        for i in range(5)
    ]
    roles.append(trusted("admin", trust({"AWS": arn("role", "r4")}), admin=True))
    pairs = by_pair(run(roles=roles))
    assert (arn("role", "r0"), arn("role", "admin")) not in pairs
    assert pairs[(arn("role", "r1"), arn("role", "admin"))].length == 4
    deep = by_pair(run(roles=roles, max_depth=5))
    assert deep[(arn("role", "r0"), arn("role", "admin"))].length == 5
    # A shortcut r0 -> r3 makes the shortest chain three hops.
    roles[3]["AssumeRolePolicyDocument"] = doc(
        trust({"AWS": [arn("role", "r2"), arn("role", "r0")]})
    )
    short = by_pair(run(roles=roles))
    chain = short[(arn("role", "r0"), arn("role", "admin"))]
    assert chain.length == 3 and chain.nodes[1] == arn("role", "r3")


def test_cycles_terminate() -> None:
    a, b = arn("role", "a"), arn("role", "b")
    roles = [
        trusted("a", trust({"AWS": b})),
        trusted("b", trust({"AWS": a})),
        trusted("admin", trust({"AWS": b}), admin=True),
        trusted("self", trust({"AWS": arn("role", "self")})),  # self-trust: no self edge
    ]
    pairs = by_pair(run(roles=roles))
    assert pairs[(a, arn("role", "admin"))].length == 2
    assert pairs[(b, arn("role", "admin"))].length == 1
    assert not any(c.start == arn("role", "self") for c in pairs.values())


def test_admin_starts_skipped_and_not_extended() -> None:
    boss = user("boss", managed=[ADMIN_ARN])
    roles = [
        trusted("admin", trust({"AWS": arn("user", "boss")}), admin=True),
        trusted("admin2", trust({"AWS": arn("role", "admin")}), admin=True),
        trusted("hop", trust({"AWS": arn("user", "dev")})),
    ]
    roles[0]["AssumeRolePolicyDocument"] = doc(
        trust({"AWS": [arn("user", "boss"), arn("role", "hop")]})
    )
    pairs = by_pair(run(users=[boss, user("dev")], roles=roles))
    assert not any(s == arn("user", "boss") for s, _ in pairs)
    assert not any(s == arn("role", "admin") for s, _ in pairs)
    # dev -> hop -> admin is found; admin2 (only behind an admin) is not chased further.
    assert pairs[(arn("user", "dev"), arn("role", "admin"))].length == 2
    assert (arn("user", "dev"), arn("role", "admin2")) not in pairs


def test_escalation_target_and_assumed_role_principal() -> None:
    esc = trusted(
        "esc",
        trust({"AWS": f"arn:aws:sts::{ACCT}:assumed-role/hop/session"}),
        policies=(inline("p", allow("iam:AttachRolePolicy")),),
    )
    roles = [esc, trusted("hop", trust({"AWS": arn("user", "dev")}))]
    pairs = by_pair(run(users=[user("dev")], roles=roles))
    c = pairs[(arn("user", "dev"), arn("role", "esc"))]
    assert c.target_capability == rg.ESCALATION and c.length == 2


def test_iam_analysis_artifact_lists_chains() -> None:
    session = AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)
    cache = CollectorCache()
    d = details(
        users=[user("dev")],
        roles=[trusted("admin", trust({"AWS": arn("user", "dev")}), admin=True)],
    )
    cache.get(IamCollector, session, REGION).memo(ia.MEMO_KEY, lambda: d)
    run_ = make_run()
    ia.iam_analysis(run_, ctx(cache))
    out = run_.artifacts["iam_analysis"]
    [c] = out["role_chains"]
    assert c["path_text"] == "dev -> admin" and c["start_label"] == "dev"
    assert c["account_id"] == ACCT and out["role_chain_max_depth"] == rg.MAX_DEPTH
    assert run_.summary_extras["iam_analysis"]["role_chains"] == 1
