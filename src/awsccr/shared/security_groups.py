"""Security-group exposure logic (owner: EC2-08).

Reused by EC2-09, RDS-02, EKS-02, ELB-02 and REDSHIFT-03 (D-008). Pure
functions over ``describe_security_groups`` / ``describe_network_interfaces``
data; no API calls here.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"
# Protocols that can carry the TCP/UDP ports we look for. "-1" is all traffic.
PORT_PROTOCOLS = {"-1", "tcp", "udp", "6", "17"}
PROTOCOL_NAMES = {"-1": "all", "6": "tcp", "17": "udp"}


@dataclass(frozen=True)
class Exposure:
    port: int | None  # None for "all traffic" findings not tied to a port list
    protocol: str
    from_port: int | None
    to_port: int | None
    source: str

    def describe(self) -> str:
        if self.protocol == "all":
            span = "all traffic"
        elif self.from_port == self.to_port:
            span = f"{self.protocol}/{self.from_port}"
        else:
            span = f"{self.protocol}/{self.from_port}-{self.to_port}"
        target = f"port {self.port} via " if self.port is not None else ""
        return f"{target}{span} from {self.source}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "from_port": self.from_port,
            "to_port": self.to_port,
            "source": self.source,
        }


def _open_sources(permission: dict[str, Any]) -> list[str]:
    sources = [r["CidrIp"] for r in permission.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4]
    sources += [
        r["CidrIpv6"] for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_IPV6
    ]
    return sources


def _covers(permission: dict[str, Any], port: int) -> bool:
    proto = str(permission.get("IpProtocol", ""))
    if proto not in PORT_PROTOCOLS:
        return False
    if proto == "-1":
        return True
    low, high = permission.get("FromPort"), permission.get("ToPort")
    if low is None or high is None:
        return True
    if low == -1 and high == -1:
        return True
    return int(low) <= port <= int(high)


def open_ingress(group: dict[str, Any]) -> list[Exposure]:
    """Every ingress rule open to 0.0.0.0/0 or ::/0, regardless of port."""
    out: list[Exposure] = []
    for perm in group.get("IpPermissions", []):
        proto = str(perm.get("IpProtocol", ""))
        for source in _open_sources(perm):
            out.append(
                Exposure(
                    port=None,
                    protocol=PROTOCOL_NAMES.get(proto, proto),
                    from_port=perm.get("FromPort"),
                    to_port=perm.get("ToPort"),
                    source=source,
                )
            )
    return out


def exposed_ports(group: dict[str, Any], ports: Iterable[int]) -> list[Exposure]:
    """Ingress rules open to the internet that cover any of ``ports``.

    TCP, UDP and all-traffic rules count; port ranges are expanded.
    """
    wanted = sorted({int(p) for p in ports})
    out: list[Exposure] = []
    for perm in group.get("IpPermissions", []):
        sources = _open_sources(perm)
        if not sources:
            continue
        proto = str(perm.get("IpProtocol", ""))
        for port in wanted:
            if not _covers(perm, port):
                continue
            for source in sources:
                out.append(
                    Exposure(
                        port=port,
                        protocol=PROTOCOL_NAMES.get(proto, proto),
                        from_port=perm.get("FromPort"),
                        to_port=perm.get("ToPort"),
                        source=source,
                    )
                )
    return out


@dataclass(frozen=True)
class Attachment:
    network_interface_id: str
    interface_type: str
    instance_id: str | None
    description: str
    public_ip: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "network_interface_id": self.network_interface_id,
            "interface_type": self.interface_type,
            "instance_id": self.instance_id,
            "description": self.description,
            "public_ip": self.public_ip,
        }


def attachments_by_group(
    network_interfaces: Iterable[dict[str, Any]],
) -> dict[str, list[Attachment]]:
    """Map security group ID -> network interfaces using it."""
    out: dict[str, list[Attachment]] = defaultdict(list)
    for eni in network_interfaces:
        att = Attachment(
            network_interface_id=eni.get("NetworkInterfaceId", ""),
            interface_type=eni.get("InterfaceType", "interface"),
            instance_id=(eni.get("Attachment") or {}).get("InstanceId"),
            description=eni.get("Description", ""),
            public_ip=(eni.get("Association") or {}).get("PublicIp"),
        )
        for group in eni.get("Groups", []):
            out[group["GroupId"]].append(att)
    return dict(out)


def display_name(group: dict[str, Any]) -> str:
    """Group name, with the VPC for default groups (every VPC has one called 'default')."""
    name = str(group.get("GroupName") or group["GroupId"])
    return f"{name} ({group.get('VpcId')})" if name == "default" else name


def group_details(group: dict[str, Any], attachments: list[Attachment]) -> dict[str, Any]:
    return {
        "group_name": group.get("GroupName"),
        "vpc_id": group.get("VpcId"),
        "description": group.get("Description"),
        "in_use": bool(attachments),
        "attachments": [a.as_dict() for a in attachments],
        "attached_instance_ids": sorted({a.instance_id for a in attachments if a.instance_id}),
        "public_ips_on_attached_interfaces": sorted(
            {a.public_ip for a in attachments if a.public_ip}
        ),
    }


def describe_exposures(exposures: Iterable[Exposure]) -> str:
    return "; ".join(sorted({e.describe() for e in exposures}))
