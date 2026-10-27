"""Network ACL rule evaluation for the VPC checks (D-043).

NACL entries are evaluated in ascending rule number per direction; the first
matching rule decides. Rule 32767 is the implicit deny-all.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

WORLD = ("0.0.0.0/0", "::/0")
ALL_PROTOCOLS = "-1"
PORT_PROTOCOLS = {"6": "tcp", "17": "udp"}
PROTOCOL_NAMES = {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
DEFAULT_RULE = 32767


@dataclass(frozen=True)
class Rule:
    number: int
    egress: bool
    allow: bool
    protocol: str
    cidr: str
    from_port: int
    to_port: int

    @classmethod
    def from_entry(cls, entry: dict[str, Any]) -> Rule:
        proto = str(entry.get("Protocol", ALL_PROTOCOLS))
        ports = entry.get("PortRange") or {}
        has_ports = proto in PORT_PROTOCOLS and ports
        return cls(
            number=int(entry["RuleNumber"]),
            egress=bool(entry.get("Egress")),
            allow=entry.get("RuleAction") == "allow",
            protocol=proto,
            cidr=str(entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or ""),
            from_port=int(ports.get("From", 0)) if has_ports else 0,
            to_port=int(ports.get("To", 65535)) if has_ports else 65535,
        )

    @property
    def direction(self) -> str:
        return "outbound" if self.egress else "inbound"

    @property
    def is_world(self) -> bool:
        return self.cidr in WORLD

    def covers_port(self, protocol: str, port: int) -> bool:
        if self.protocol == ALL_PROTOCOLS:
            return True
        return self.protocol == protocol and self.from_port <= port <= self.to_port

    def covers(self, other: Rule) -> bool:
        """True if every packet ``other`` matches is also matched by this rule."""
        if self.egress != other.egress:
            return False
        if self.protocol != ALL_PROTOCOLS and self.protocol != other.protocol:
            return False
        if self.protocol in PORT_PROTOCOLS and not (
            self.from_port <= other.from_port and other.to_port <= self.to_port
        ):
            return False
        try:
            mine, theirs = ipaddress.ip_network(self.cidr), ipaddress.ip_network(other.cidr)
        except ValueError:
            return False
        return mine.version == theirs.version and theirs.subnet_of(mine)  # type: ignore[arg-type]

    def describe(self) -> str:
        proto = PROTOCOL_NAMES.get(self.protocol, self.protocol)
        span = "" if self.protocol not in PORT_PROTOCOLS else f"/{self.from_port}-{self.to_port}"
        action = "allow" if self.allow else "deny"
        return f"#{self.number} {self.direction} {action} {proto}{span} {self.cidr}"


def rules(acl: dict[str, Any], egress: bool | None = None) -> list[Rule]:
    out = sorted(
        (Rule.from_entry(e) for e in acl.get("Entries", [])), key=lambda r: (r.egress, r.number)
    )
    return [r for r in out if egress is None or r.egress == egress]


def world_decision(acl: dict[str, Any], egress: bool, protocol: str, port: int) -> Rule | None:
    """First world-wide rule (0.0.0.0/0 or ::/0) matching the port, per address family.

    Returns the deciding rule when it allows; narrower rules before it restrict
    only part of the internet, so they do not make the port restricted.
    """
    for family in WORLD:
        for rule in rules(acl, egress):
            if rule.cidr == family and rule.covers_port(protocol, port):
                if rule.allow:
                    return rule
                break
    return None


def allows_all(acl: dict[str, Any], egress: bool) -> list[Rule]:
    """Allow-all rules (all protocols, world) not preceded by a world deny-all."""
    found = []
    for family in WORLD:
        for rule in rules(acl, egress):
            if rule.cidr != family or rule.protocol != ALL_PROTOCOLS:
                continue
            if rule.allow:
                found.append(rule)
            break
    return found


def shadowed_denies(acl: dict[str, Any]) -> list[tuple[Rule, Rule]]:
    """(deny, earlier allow) pairs where the allow already matches all the deny's traffic."""
    out = []
    for direction in (False, True):
        ordered = rules(acl, direction)
        for i, rule in enumerate(ordered):
            if rule.allow or rule.number == DEFAULT_RULE:
                continue
            earlier = next((r for r in ordered[:i] if r.allow and r.covers(rule)), None)
            if earlier:
                out.append((rule, earlier))
    return out


def associated_subnets(acl: dict[str, Any]) -> list[str]:
    return [str(a["SubnetId"]) for a in acl.get("Associations", []) if a.get("SubnetId")]


def acl_name(acl: dict[str, Any]) -> str:
    """Name tag, else '<acl-id> (default, <vpc-id>)' so untagged ACLs stay readable."""
    for tag in acl.get("Tags", []) or []:
        if tag.get("Key") == "Name" and tag.get("Value"):
            return str(tag["Value"])
    kind = "default, " if acl.get("IsDefault") else ""
    return f"{acl['NetworkAclId']} ({kind}{acl.get('VpcId')})"
