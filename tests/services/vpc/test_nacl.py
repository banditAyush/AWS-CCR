"""Unit tests for services/vpc/nacl.py."""

from __future__ import annotations

from typing import Any

from awsccr.services.vpc.nacl import allows_all, shadowed_denies, world_decision


def entry(
    n: int,
    action: str,
    cidr: str = "0.0.0.0/0",
    proto: str = "-1",
    ports: tuple[int, int] | None = None,
    egress: bool = False,
) -> dict[str, Any]:
    e: dict[str, Any] = {
        "RuleNumber": n,
        "RuleAction": action,
        "CidrBlock": cidr,
        "Protocol": proto,
        "Egress": egress,
    }
    if ":" in cidr:
        e["Ipv6CidrBlock"] = e.pop("CidrBlock")
    if ports:
        e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e


def acl(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"Entries": [*entries, entry(32767, "deny"), entry(32767, "deny", egress=True)]}


def test_allows_all_respects_order() -> None:
    assert [r.number for r in allows_all(acl(entry(100, "allow")), egress=False)] == [100]
    assert allows_all(acl(entry(50, "deny"), entry(100, "allow")), egress=False) == []
    assert allows_all(acl(entry(100, "allow", proto="6", ports=(0, 65535))), egress=False) == []
    ipv6 = acl(entry(100, "allow", cidr="::/0"))
    assert [r.cidr for r in allows_all(ipv6, egress=False)] == ["::/0"]


def test_world_decision() -> None:
    open_ssh = acl(entry(100, "allow", proto="6", ports=(22, 22)))
    assert world_decision(open_ssh, False, "6", 22) is not None
    assert world_decision(open_ssh, False, "6", 3389) is None
    narrow_deny_first = acl(
        entry(90, "deny", cidr="1.2.3.0/24", proto="6", ports=(22, 22)), entry(100, "allow")
    )
    assert world_decision(narrow_deny_first, False, "6", 22) is not None
    world_deny_first = acl(entry(90, "deny", proto="6", ports=(0, 1024)), entry(100, "allow"))
    assert world_decision(world_deny_first, False, "6", 22) is None
    assert world_decision(acl(entry(100, "allow", egress=True)), True, "6", 3389) is not None


def test_shadowed_denies() -> None:
    shadow = acl(
        entry(100, "allow"), entry(200, "deny", cidr="10.0.0.0/8", proto="6", ports=(22, 22))
    )
    pairs = shadowed_denies(shadow)
    assert [(d.number, a.number) for d, a in pairs] == [(200, 100)]
    effective = acl(entry(100, "deny", cidr="10.0.0.0/8"), entry(200, "allow"))
    assert shadowed_denies(effective) == []
    partial = acl(
        entry(100, "allow", proto="6", ports=(80, 80)),
        entry(200, "deny", proto="6", ports=(0, 1024)),
    )
    assert shadowed_denies(partial) == []
    other_family = acl(entry(100, "allow", cidr="::/0"), entry(200, "deny", cidr="10.0.0.0/8"))
    assert shadowed_denies(other_family) == []
