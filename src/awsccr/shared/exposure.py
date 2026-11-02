"""Internet exposure inventory (D-079): a run-level list of internet-reachable assets.

A post-process step. It reads only data the run's checks already fetched
(``CollectorCache.cached`` + ``Collector.peek``); it never calls AWS and never
creates a collector. Coverage is explicit: every source that was not fetched
for an account and region is listed under ``not_collected`` and every failed
fetch under ``errors``, so a partial scan never reads as "nothing exposed".

Written as ``exposure.json`` / ``exposure.csv`` next to ``summary.json``.
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector
from awsccr.core.postprocess import PostContext, step
from awsccr.services.apigw.collector import ApiGatewayCollector
from awsccr.services.apigw.common import endpoint_types
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.ec2.collector import INACTIVE_STATES, Ec2Collector
from awsccr.services.ecs.collector import EcsCollector
from awsccr.services.eks.collector import EksCollector
from awsccr.services.elb.collector import ElbCollector
from awsccr.services.emr.collector import EmrCollector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.mq.collector import MqCollector
from awsccr.services.rds.collector import RdsCollector
from awsccr.services.rds.common import in_scope as rds_in_scope
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.s3.collector import S3Collector
from awsccr.shared.aws_resources import name_from_tags
from awsccr.shared.s3 import PublicAccess, public_grants
from awsccr.shared.security_groups import open_ingress

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

ARTIFACT = "exposure"
EMR_PUBLIC_DNS = re.compile(r"^ec2-\d")
NOT_USED = "collector not used in this run"
NOT_FETCHED = "data not fetched by the checks that ran"
DETAIL_NOT_FETCHED = "per-resource detail not fetched"
NO_REGIONS = "no regions selected for this account"
S3_BUCKET_KEYS = (
    "get_public_access_block",
    "get_bucket_ownership_controls",
    "get_bucket_acl",
    "get_bucket_policy_status",
)


class Missing(Exception):
    """A source (or one resource's detail) is not available; already recorded."""


@dataclass
class Account:
    name: str
    account_id: str
    regions: list[str]


@dataclass
class Inventory:
    """Accumulates exposed assets and coverage gaps for one run."""

    run: RunResult
    ctx: PostContext
    resources: list[dict[str, Any]] = field(default_factory=list)
    not_collected: Counter[tuple[str, str, str, str]] = field(default_factory=Counter)
    errors: Counter[tuple[str, str, str, str, str]] = field(default_factory=Counter)
    _index: dict[tuple[type[Collector], str, str], Collector] = field(default_factory=dict)
    _groups: dict[tuple[str, str], dict[str, dict[str, Any]] | None] = field(default_factory=dict)

    # ------------------------------------------------------------- access

    def collector(self, cls: type[Collector], acct: Account, region: str) -> Collector | None:
        key = (cls, acct.name, region)
        if key not in self._index:
            for col in self.ctx.collectors.cached(cls):
                self._index.setdefault((cls, col.session.name, col.region), col)
        return self._index.get(key)

    def fetch(
        self,
        source: str,
        cls: type[Collector],
        memo_key: Any,
        acct: Account,
        region: str,
        *,
        detail: bool = False,
    ) -> Any:
        """The cached value, or raise ``Missing`` after recording why it is absent."""
        return self.fetch_from(
            source, self.collector(cls, acct, region), memo_key, acct, region, detail=detail
        )

    def fetch_from(
        self,
        source: str,
        col: Collector | None,
        memo_key: Any,
        acct: Account,
        region: str,
        *,
        detail: bool = False,
    ) -> Any:
        """Like ``fetch`` for an already chosen collector (``None``: not used in this run)."""
        cached = col.peek(memo_key) if col else None
        if cached is None:
            reason = DETAIL_NOT_FETCHED if detail else (NOT_FETCHED if col else NOT_USED)
            self.not_collected[(source, acct.account_id, region, reason)] += 1
            raise Missing(source)
        ok, value = cached
        if not ok:
            exc = value if isinstance(value, AwsCallError) else None
            self.errors[
                (
                    source,
                    acct.account_id,
                    region,
                    exc.error_type if exc else type(value).__name__,
                    f"{exc.service}:{exc.operation}" if exc else "",
                )
            ] += 1
            raise Missing(source)
        return value

    def partition(self, acct: Account, region: str) -> str:
        for cls in (Ec2Collector, S3Collector, CloudFrontCollector):
            col = self.collector(cls, acct, region)
            if col:
                break
        else:
            cols = [c for c in self._index.values() if c.session.name == acct.name]
            col = cols[0] if cols else None
        if col is None:
            return "aws"
        try:
            return str(col.session.boto_session.get_partition_for_region(region))
        except Exception:  # unknown region names: fall back to the commercial partition
            return "aws"

    # --------------------------------------------------------------- output

    def add(
        self,
        acct: Account,
        region: str,
        *,
        resource_type: str,
        name: str,
        rid: str,
        arn: str,
        exposure_type: str,
        endpoint: str,
        related: Iterable[str],
        open_ports: list[str] | None = None,
        auth: str = "",
        notes: str = "",
        **extra: Any,
    ) -> None:
        related_ids = sorted(set(related))
        self.resources.append(
            {
                "resource_type": resource_type,
                "resource_name": name,
                "resource_id": rid,
                "resource_arn": arn,
                "account_id": acct.account_id,
                "region": region,
                "exposure_type": exposure_type,
                "endpoint": endpoint,
                "open_ports": open_ports or [],
                "open_ports_text": "unknown"
                if open_ports is None
                else "; ".join(open_ports) or "none open to the internet",
                "auth": auth,
                "related_check_ids": related_ids,
                "related_checks": ", ".join(related_ids),
                "notes": notes,
                **extra,
            }
        )

    def open_ports(self, acct: Account, region: str, group_ids: Iterable[str]) -> list[str] | None:
        """Ingress open to 0.0.0.0/0 or ::/0 on the groups; ``None`` if unknown."""
        groups = self.security_groups(acct, region)
        ids = sorted({g for g in group_ids if g})
        if groups is None or any(g not in groups for g in ids):
            return None
        found: set[str] = set()
        for gid in ids:
            for exp in open_ingress(groups[gid]):
                if exp.protocol == "all":
                    span = "all traffic"
                elif exp.from_port in (None, -1) or exp.from_port == exp.to_port:
                    span = f"{exp.protocol}/{exp.from_port if exp.from_port is not None else 'all'}"
                else:
                    span = f"{exp.protocol}/{exp.from_port}-{exp.to_port}"
                found.add(f"{span} from {exp.source}")
        return sorted(found)

    def security_groups(self, acct: Account, region: str) -> dict[str, dict[str, Any]] | None:
        key = (acct.name, region)
        if key not in self._groups:
            try:
                groups = self.fetch(
                    "ec2_security_groups", Ec2Collector, "security_groups", acct, region
                )
                self._groups[key] = {g["GroupId"]: g for g in groups}
            except Missing:
                self._groups[key] = None
        return self._groups[key]

    def document(self) -> dict[str, Any]:
        counts = Counter(r["exposure_type"] for r in self.resources)
        return {
            "generated_from": "cached collector data",
            "resources": self.resources,
            "not_collected": [
                {"source": s, "account_id": a, "region": r, "reason": why, "count": n}
                for (s, a, r, why), n in sorted(self.not_collected.items())
            ],
            "errors": [
                {
                    "source": s,
                    "account_id": a,
                    "region": r,
                    "error_type": et,
                    "operation": op,
                    "count": n,
                }
                for (s, a, r, et, op), n in sorted(self.errors.items())
            ],
            "counts": dict(sorted(counts.items())),
        }


# ------------------------------------------------------------------ sources

Source = Callable[[Inventory, Account, str], None]


def _guard(fn: Source) -> Source:
    def run(inv: Inventory, acct: Account, region: str) -> None:
        with contextlib.suppress(Missing):
            fn(inv, acct, region)

    run.__name__ = fn.__name__
    return run


def _sg_ids(groups: Iterable[dict[str, Any]], key: str = "GroupId") -> list[str]:
    return [str(g.get(key)) for g in groups if g.get(key)]


def _note(*parts: str) -> str:
    return " ".join(p for p in parts if p)


def _ports_note(ports: list[str] | None) -> str:
    return "Open ports unknown: security groups not collected." if ports is None else ""


@_guard
def ec2_instances(inv: Inventory, acct: Account, region: str) -> None:
    instances = inv.fetch("ec2_instances", Ec2Collector, "instances", acct, region)
    part = inv.partition(acct, region)
    for inst in instances:
        if (inst.get("State") or {}).get("Name") in INACTIVE_STATES:
            continue
        enis = inst.get("NetworkInterfaces") or []
        ipv6 = sorted(str(a.get("Ipv6Address")) for e in enis for a in e.get("Ipv6Addresses") or [])
        public_ip = inst.get("PublicIpAddress")
        if not public_ip and not ipv6:
            continue
        elastic = any(
            (e.get("Association") or {}).get("IpOwnerId") not in (None, "amazon")
            and (e.get("Association") or {}).get("PublicIp") == public_ip
            for e in enis
        )
        groups = _sg_ids(inst.get("SecurityGroups") or []) + [
            gid for e in enis for gid in _sg_ids(e.get("Groups") or [])
        ]
        ports = inv.open_ports(acct, region, groups)
        iid = str(inst["InstanceId"])
        inv.add(
            acct,
            region,
            resource_type="ec2-instance",
            name=name_from_tags(inst.get("Tags"), iid),
            rid=iid,
            arn=f"arn:{part}:ec2:{region}:{acct.account_id}:instance/{iid}",
            exposure_type="elastic_ip"
            if elastic
            else ("public_ip" if public_ip else "public_ipv6"),
            endpoint=str(public_ip or ipv6[0]),
            related=["EC2-08", "EC2-09"],
            open_ports=ports,
            notes=_note(
                f"Public DNS {inst['PublicDnsName']}." if inst.get("PublicDnsName") else "",
                f"IPv6 addresses: {', '.join(ipv6)}." if ipv6 else "",
                _ports_note(ports),
            ),
            public_ips=[p for p in [public_ip] if p] + ipv6,
        )


def _listed_endpoints(inv: Inventory, acct: Account, region: str) -> set[str]:
    return {
        ip
        for r in inv.resources
        if r["account_id"] == acct.account_id and r["region"] == region
        for ip in r.get("public_ips") or [r["endpoint"]]
    }


@_guard
def ec2_network_interfaces(inv: Inventory, acct: Account, region: str) -> None:
    """Public IPs on interfaces not already listed (NAT gateways, unlisted instances, ...)."""
    enis = inv.fetch("ec2_network_interfaces", Ec2Collector, "network_interfaces", acct, region)
    part = inv.partition(acct, region)
    listed = _listed_endpoints(inv, acct, region)
    for eni in enis:
        assoc = eni.get("Association") or {}
        ip = assoc.get("PublicIp")
        if not ip or ip in listed:
            continue
        eid = str(eni.get("NetworkInterfaceId"))
        ports = inv.open_ports(acct, region, _sg_ids(eni.get("Groups") or []))
        owner = (eni.get("Attachment") or {}).get("InstanceId") or eni.get("InterfaceType", "")
        listed.add(str(ip))
        inv.add(
            acct,
            region,
            resource_type="ec2-network-interface",
            name=eid,
            rid=eid,
            arn=f"arn:{part}:ec2:{region}:{acct.account_id}:network-interface/{eid}",
            exposure_type="public_ip"
            if assoc.get("IpOwnerId") in (None, "amazon")
            else "elastic_ip",
            endpoint=str(ip),
            related=["EC2-08", "EC2-09"],
            open_ports=ports,
            notes=_note(
                f"Attached to {owner}." if owner else "",
                f"Interface: {eni['Description']}." if eni.get("Description") else "",
                _ports_note(ports),
            ),
            public_ips=[str(ip)],
        )


@_guard
def ec2_addresses(inv: Inventory, acct: Account, region: str) -> None:
    """Elastic IPs (only when a check fetched them; none does by default, D-079)."""
    addresses = inv.fetch("ec2_addresses", Ec2Collector, "addresses", acct, region)
    part = inv.partition(acct, region)
    listed = _listed_endpoints(inv, acct, region)
    for addr in addresses:
        ip = str(addr.get("PublicIp") or "")
        if not ip or ip in listed:
            continue
        aid = str(addr.get("AllocationId") or ip)
        attached = addr.get("InstanceId") or addr.get("NetworkInterfaceId")
        inv.add(
            acct,
            region,
            resource_type="ec2-elastic-ip",
            name=name_from_tags(addr.get("Tags"), aid),
            rid=aid,
            arn=f"arn:{part}:ec2:{region}:{acct.account_id}:elastic-ip/{aid}",
            exposure_type="elastic_ip",
            endpoint=ip,
            related=[],
            open_ports=None if attached else [],
            notes=f"Associated with {attached}." if attached else "Unattached Elastic IP.",
            public_ips=[ip],
        )


@_guard
def ec2_snapshots(inv: Inventory, acct: Account, region: str) -> None:
    snapshots = inv.fetch("ec2_snapshots", Ec2Collector, "snapshots", acct, region)
    part = inv.partition(acct, region)
    for snap in snapshots:
        sid = str(snap["SnapshotId"])
        try:
            perms = inv.fetch(
                "ec2_snapshot_permissions",
                Ec2Collector,
                ("snapshot_perms", sid),
                acct,
                region,
                detail=True,
            )
        except Missing:
            continue
        if any(p.get("Group") == "all" for p in perms):
            inv.add(
                acct,
                region,
                resource_type="ebs-snapshot",
                name=name_from_tags(snap.get("Tags"), sid),
                rid=sid,
                arn=f"arn:{part}:ec2:{region}::snapshot/{sid}",
                exposure_type="public_snapshot",
                endpoint="",
                related=["EC2-01"],
                open_ports=[],
                notes=(
                    f"createVolumePermission group 'all'; encrypted={bool(snap.get('Encrypted'))}."
                ),
            )


@_guard
def ec2_images(inv: Inventory, acct: Account, region: str) -> None:
    images = inv.fetch("ec2_images", Ec2Collector, "own_images", acct, region)
    part = inv.partition(acct, region)
    for image in images:
        if not image.get("Public"):
            continue
        iid = str(image["ImageId"])
        inv.add(
            acct,
            region,
            resource_type="ec2-ami",
            name=str(image.get("Name") or iid),
            rid=iid,
            arn=f"arn:{part}:ec2:{region}::image/{iid}",
            exposure_type="public_ami",
            endpoint="",
            related=["EC2-03"],
            open_ports=[],
            notes="Launch permission is public.",
        )


@_guard
def elb_v2(inv: Inventory, acct: Account, region: str) -> None:
    for lb in inv.fetch("elbv2_load_balancers", ElbCollector, "v2", acct, region):
        if lb.get("Scheme") != "internet-facing":
            continue
        kind = str(lb.get("Type", "application"))
        groups = list(lb.get("SecurityGroups") or [])
        ports = inv.open_ports(acct, region, groups) if groups else None
        notes = (
            "No security groups: listener ports are reachable from the internet."
            if not groups
            else _ports_note(ports)
        )
        inv.add(
            acct,
            region,
            resource_type=f"elbv2-{kind}",
            name=str(lb["LoadBalancerName"]),
            rid=str(lb["LoadBalancerArn"]),
            arn=str(lb["LoadBalancerArn"]),
            exposure_type="internet_facing_lb",
            endpoint=str(lb.get("DNSName") or ""),
            related=["ELB-02", "ELB-03"],
            open_ports=ports,
            notes=notes,
        )


@_guard
def elb_classic(inv: Inventory, acct: Account, region: str) -> None:
    part = inv.partition(acct, region)
    for lb in inv.fetch("elb_classic_load_balancers", ElbCollector, "classic", acct, region):
        if lb.get("Scheme") != "internet-facing":
            continue
        name = str(lb["LoadBalancerName"])
        arn = f"arn:{part}:elasticloadbalancing:{region}:{acct.account_id}:loadbalancer/{name}"
        groups = list(lb.get("SecurityGroups") or [])
        ports = inv.open_ports(acct, region, groups)
        listeners = sorted(
            f"{(d.get('Listener') or {}).get('Protocol')}/"
            f"{(d.get('Listener') or {}).get('LoadBalancerPort')}"
            for d in lb.get("ListenerDescriptions") or []
        )
        inv.add(
            acct,
            region,
            resource_type="elb-classic",
            name=name,
            rid=arn,
            arn=arn,
            exposure_type="internet_facing_lb",
            endpoint=str(lb.get("DNSName") or ""),
            related=["ELB-02"],
            open_ports=ports,
            notes=_note(
                f"Listeners: {', '.join(listeners)}." if listeners else "", _ports_note(ports)
            ),
        )


@_guard
def cloudfront(inv: Inventory, acct: Account, region: str) -> None:
    for dist in inv.fetch(
        "cloudfront_distributions", CloudFrontCollector, "distributions", acct, region
    ):
        did = str(dist["Id"])
        aliases = list((dist.get("Aliases") or {}).get("Items") or [])
        inv.add(
            acct,
            "global",
            resource_type="cloudfront-distribution",
            name=did,
            rid=did,
            arn=str(dist.get("ARN") or ""),
            exposure_type="cloudfront",
            endpoint=str(dist.get("DomainName") or ""),
            related=["CF-02", "CF-05"],
            open_ports=["tcp/80", "tcp/443"],
            notes="" if dist.get("Enabled", True) else "Distribution is disabled.",
            aliases=aliases,
        )


@_guard
def apigw_rest(inv: Inventory, acct: Account, region: str) -> None:
    part = inv.partition(acct, region)
    for api in inv.fetch("apigateway_rest_apis", ApiGatewayCollector, "rest_apis", acct, region):
        types = endpoint_types(api)
        if types == ["PRIVATE"]:
            continue
        aid = str(api["id"])
        inv.add(
            acct,
            region,
            resource_type="apigateway-rest-api",
            name=str(api.get("name") or aid),
            rid=aid,
            arn=f"arn:{part}:apigateway:{region}::/restapis/{aid}",
            exposure_type="api_gateway",
            endpoint=f"{aid}.execute-api.{region}.amazonaws.com",
            related=["APIGW-01", "APIGW-04"],
            open_ports=["tcp/443"],
            notes=_note(
                f"Endpoint type {', '.join(types)}.",
                "Default execute-api endpoint disabled."
                if api.get("disableExecuteApiEndpoint")
                else "",
            ),
        )


@_guard
def apigw_v2(inv: Inventory, acct: Account, region: str) -> None:
    part = inv.partition(acct, region)
    for api in inv.fetch("apigateway_v2_apis", ApiGatewayCollector, "v2_apis", acct, region):
        aid = str(api["ApiId"])
        inv.add(
            acct,
            region,
            resource_type="apigateway-v2-api",
            name=str(api.get("Name") or aid),
            rid=aid,
            arn=f"arn:{part}:apigateway:{region}::/apis/{aid}",
            exposure_type="api_gateway",
            endpoint=str(api.get("ApiEndpoint") or ""),
            related=["APIGW-05"],
            open_ports=["tcp/443"],
            notes=_note(
                f"Protocol {api.get('ProtocolType')}.",
                "Default endpoint disabled." if api.get("DisableExecuteApiEndpoint") else "",
            ),
        )


@_guard
def lambda_urls(inv: Inventory, acct: Account, region: str) -> None:
    for fn in inv.fetch("lambda_functions", LambdaCollector, "functions", acct, region):
        name = str(fn["FunctionName"])
        try:
            urls = inv.fetch(
                "lambda_url_configs", LambdaCollector, ("urls", name), acct, region, detail=True
            )
        except Missing:
            continue
        for url in urls:
            auth = str(url.get("AuthType") or "")
            inv.add(
                acct,
                region,
                resource_type="lambda-function",
                name=name,
                rid=str(fn.get("FunctionArn") or name),
                arn=str(fn.get("FunctionArn") or ""),
                exposure_type="lambda_url",
                endpoint=str(url.get("FunctionUrl") or ""),
                related=["LAMBDA-01", "LAMBDA-06"],
                open_ports=["tcp/443"],
                auth=auth,
                notes="Unauthenticated (AuthType NONE)." if auth == "NONE" else "",
            )


@_guard
def s3_buckets(inv: Inventory, acct: Account, region: str) -> None:
    buckets = inv.fetch("s3_buckets", S3Collector, "buckets", acct, region)
    account_block = inv.fetch(
        "s3_account_public_access_block", S3Collector, "account_pab", acct, region
    )
    part = inv.partition(acct, region)
    for bucket in buckets:
        name = str(bucket["Name"])
        try:
            values = {
                key: inv.fetch(
                    "s3_bucket_access", S3Collector, (key, name), acct, region, detail=True
                )
                for key in S3_BUCKET_KEYS
            }
        except Missing:
            continue
        rules = (
            (values["get_bucket_ownership_controls"] or {}).get("OwnershipControls") or {}
        ).get("Rules") or []
        access = PublicAccess(
            bucket=name,
            account_block=account_block,
            bucket_block=None
            if values["get_public_access_block"] is None
            else values["get_public_access_block"].get("PublicAccessBlockConfiguration", {}),
            acls_disabled=any(r.get("ObjectOwnership") == "BucketOwnerEnforced" for r in rules),
            public_grants=public_grants(values["get_bucket_acl"] or {}),
            policy_public=bool(
                (values["get_bucket_policy_status"] or {}).get("PolicyStatus", {}).get("IsPublic")
            ),
        )
        if not access.is_public:
            continue
        col = inv.collector(S3Collector, acct, region)
        cached = col.peek(("region", name)) if col else None
        bucket_region = str(
            bucket.get("BucketRegion") or (cached[1] if cached and cached[0] else "")
        )
        inv.add(
            acct,
            bucket_region or region,
            resource_type="s3-bucket",
            name=name,
            rid=name,
            arn=f"arn:{part}:s3:::{name}",
            exposure_type="public_bucket",
            endpoint=f"{name}.s3.amazonaws.com",
            related=["S3-01", "S3-05"],
            open_ports=["tcp/443"],
            notes="Public via " + "; ".join(access.public_via()) + ".",
        )


@_guard
def rds_instances(inv: Inventory, acct: Account, region: str) -> None:
    for db in inv.fetch("rds_instances", RdsCollector, "instances", acct, region):
        if not db.get("PubliclyAccessible"):
            continue
        ep = db.get("Endpoint") or {}
        ports = inv.open_ports(
            acct, region, _sg_ids(db.get("VpcSecurityGroups") or [], "VpcSecurityGroupId")
        )
        dbid = str(db["DBInstanceIdentifier"])
        inv.add(
            acct,
            region,
            resource_type="rds-instance",
            name=dbid,
            rid=dbid,
            arn=str(db.get("DBInstanceArn") or ""),
            exposure_type="public_db",
            endpoint=f"{ep.get('Address')}:{ep.get('Port')}" if ep.get("Address") else "",
            related=["RDS-01", "RDS-02", "RDS-11"],
            open_ports=ports,
            notes=_note(f"Engine {db.get('Engine')}.", _ports_note(ports)),
        )


@_guard
def rds_snapshots(inv: Inventory, acct: Account, region: str) -> None:
    for kind, list_key, attr_key, id_field, arn_field in (
        ("rds-snapshot", "snapshots", "snapshot_attrs", "DBSnapshotIdentifier", "DBSnapshotArn"),
        (
            "rds-cluster-snapshot",
            "cluster_snapshots",
            "cluster_snapshot_attrs",
            "DBClusterSnapshotIdentifier",
            "DBClusterSnapshotArn",
        ),
    ):
        try:
            snaps = inv.fetch(f"rds_{list_key}", RdsCollector, list_key, acct, region)
        except Missing:
            continue
        for snap in snaps:
            if snap.get("SnapshotType") != "manual" or not rds_in_scope(snap):
                continue
            sid = str(snap[id_field])
            try:
                accounts = inv.fetch(
                    f"rds_{list_key}_attributes",
                    RdsCollector,
                    (attr_key, sid),
                    acct,
                    region,
                    detail=True,
                )
            except Missing:
                continue
            if "all" in accounts:
                inv.add(
                    acct,
                    region,
                    resource_type=kind,
                    name=sid,
                    rid=sid,
                    arn=str(snap.get(arn_field) or ""),
                    exposure_type="public_snapshot",
                    endpoint="",
                    related=["RDS-03"],
                    open_ports=[],
                    notes="Restore attribute includes 'all'.",
                )


@_guard
def redshift_clusters(inv: Inventory, acct: Account, region: str) -> None:
    part = inv.partition(acct, region)
    for cl in inv.fetch("redshift_clusters", RedshiftCollector, "clusters", acct, region):
        if not cl.get("PubliclyAccessible"):
            continue
        cid = str(cl["ClusterIdentifier"])
        ep = cl.get("Endpoint") or {}
        ports = inv.open_ports(
            acct, region, _sg_ids(cl.get("VpcSecurityGroups") or [], "VpcSecurityGroupId")
        )
        inv.add(
            acct,
            region,
            resource_type="redshift-cluster",
            name=cid,
            rid=cid,
            arn=f"arn:{part}:redshift:{region}:{acct.account_id}:cluster:{cid}",
            exposure_type="public_cluster",
            endpoint=f"{ep.get('Address')}:{ep.get('Port')}" if ep.get("Address") else "",
            related=["REDSHIFT-02", "REDSHIFT-03"],
            open_ports=ports,
            notes=_ports_note(ports),
        )


@_guard
def emr_clusters(inv: Inventory, acct: Account, region: str) -> None:
    for cl in inv.fetch("emr_clusters", EmrCollector, "clusters", acct, region):
        dns = str(cl.get("MasterPublicDnsName") or "")
        if not EMR_PUBLIC_DNS.match(dns):
            continue
        attrs = cl.get("Ec2InstanceAttributes") or {}
        groups = [
            attrs.get("EmrManagedMasterSecurityGroup"),
            *(attrs.get("AdditionalMasterSecurityGroups") or []),
        ]
        ports = inv.open_ports(acct, region, [g for g in groups if g])
        cid = str(cl.get("Id"))
        inv.add(
            acct,
            region,
            resource_type="emr-cluster",
            name=str(cl.get("Name") or cid),
            rid=cid,
            arn=str(cl.get("ClusterArn") or ""),
            exposure_type="public_cluster",
            endpoint=dns,
            related=["EMR-01"],
            open_ports=ports,
            notes=_ports_note(ports),
        )


@_guard
def mq_brokers(inv: Inventory, acct: Account, region: str) -> None:
    for broker in inv.fetch("mq_brokers", MqCollector, "brokers", acct, region):
        if not broker.get("PubliclyAccessible"):
            continue
        endpoints = [e for i in broker.get("BrokerInstances") or [] for e in i.get("Endpoints", [])]
        ports = inv.open_ports(acct, region, broker.get("SecurityGroups") or [])
        bid = str(broker.get("BrokerId"))
        inv.add(
            acct,
            region,
            resource_type="mq-broker",
            name=str(broker.get("BrokerName") or bid),
            rid=bid,
            arn=str(broker.get("BrokerArn") or ""),
            exposure_type="public_broker",
            endpoint=endpoints[0] if endpoints else "",
            related=["MQ-04"],
            open_ports=ports,
            notes=_note(
                f"{len(endpoints)} endpoints." if len(endpoints) > 1 else "", _ports_note(ports)
            ),
            endpoints=endpoints,
        )


@_guard
def eks_clusters(inv: Inventory, acct: Account, region: str) -> None:
    for name in inv.fetch("eks_cluster_names", EksCollector, "names", acct, region):
        try:
            cl = inv.fetch(
                "eks_clusters", EksCollector, ("cluster", name), acct, region, detail=True
            )
        except Missing:
            continue
        vpc = cl.get("resourcesVpcConfig") or {}
        if not vpc.get("endpointPublicAccess", True):
            continue
        cidrs = list(vpc.get("publicAccessCidrs") or [])
        inv.add(
            acct,
            region,
            resource_type="eks-cluster",
            name=str(name),
            rid=str(name),
            arn=str(cl.get("arn") or ""),
            exposure_type="eks_public_endpoint",
            endpoint=str(cl.get("endpoint") or ""),
            related=["EKS-01", "EKS-02"],
            open_ports=["tcp/443"],
            auth="IAM + Kubernetes RBAC",
            notes=f"Public endpoint allowed from {', '.join(cidrs) or '0.0.0.0/0'}.",
        )


@_guard
def ecs_services(inv: Inventory, acct: Account, region: str) -> None:
    for arn in inv.fetch("ecs_cluster_arns", EcsCollector, "cluster_arns", acct, region):
        try:
            services = inv.fetch(
                "ecs_services", EcsCollector, ("services", arn), acct, region, detail=True
            )
        except Missing:
            continue
        for svc in services:
            vpc = (svc.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
            if vpc.get("assignPublicIp") != "ENABLED":
                continue
            ports = inv.open_ports(acct, region, vpc.get("securityGroups") or [])
            sarn = str(svc.get("serviceArn") or "")
            inv.add(
                acct,
                region,
                resource_type="ecs-service",
                name=str(svc.get("serviceName") or sarn),
                rid=sarn,
                arn=sarn,
                exposure_type="ecs_public_ip",
                endpoint="",
                related=["ECS-06"],
                open_ports=ports,
                notes=_note(
                    "Tasks get public IP addresses (assignPublicIp ENABLED).", _ports_note(ports)
                ),
            )


# Order matters: instances before interfaces and Elastic IPs (de-duplication by IP).
REGIONAL_SOURCES: tuple[Source, ...] = (
    ec2_instances,
    ec2_network_interfaces,
    ec2_addresses,
    ec2_snapshots,
    ec2_images,
    elb_v2,
    elb_classic,
    apigw_rest,
    apigw_v2,
    lambda_urls,
    rds_instances,
    rds_snapshots,
    redshift_clusters,
    emr_clusters,
    mq_brokers,
    eks_clusters,
    ecs_services,
)
# Read from the collector in ``global_home_region``.
GLOBAL_SOURCES: tuple[Source, ...] = (cloudfront, s3_buckets)


def build(run: RunResult, ctx: PostContext) -> dict[str, Any]:
    inv = Inventory(run, ctx)
    home = run.info.global_home_region
    for raw in run.info.accounts:
        acct = Account(
            str(raw.get("name") or ""),
            str(raw.get("account_id") or ""),
            list(raw.get("regions") or []),
        )
        for region in acct.regions:
            inv.security_groups(acct, region)  # coverage of the SG source is always reported
            for source in REGIONAL_SOURCES:
                source(inv, acct, region)
        if not acct.regions:
            for source in REGIONAL_SOURCES:
                inv.not_collected[(source.__name__, acct.account_id, "", NO_REGIONS)] += 1
        for source in GLOBAL_SOURCES:
            source(inv, acct, home)
    for res in inv.resources:
        res.pop("public_ips", None)
    return inv.document()


@step(80)
def exposure_inventory(run: RunResult, ctx: PostContext) -> None:
    doc = build(run, ctx)
    run.artifacts[ARTIFACT] = doc
    run.summary_extras[ARTIFACT] = {
        "total": len(doc["resources"]),
        "by_type": doc["counts"],
        "not_collected": len(doc["not_collected"]),
        "errors": len(doc["errors"]),
    }
