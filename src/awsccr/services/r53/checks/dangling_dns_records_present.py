"""R53-03: Dangling DNS Records present.

Records that point at AWS endpoints are resolved against this account's
resources; a target that does not exist here is dangling (or belongs to
another account) and is vulnerable:

- CNAME or alias to an S3 bucket/website endpoint: the bucket must be in this
  account (S3 website aliases and bucket-less endpoints use the record name).
- CNAME or alias to ``*.cloudfront.net``: a distribution with that domain.
- CNAME or alias to ``*.elb.amazonaws.com``: a load balancer with that DNS
  name in the region in the host name.
- CNAME or alias to ``*.elasticbeanstalk.com``: a live environment with that
  CNAME in the region in the host name.
- Public-zone NS delegations to Route 53 name servers (``awsdns``): a hosted
  zone for the subdomain in this account using those name servers.

Other AWS-hosted targets (API Gateway, Global Accelerator, App Runner, ...)
and A/AAAA records with public IPs (possibly released Elastic IPs) cannot be
verified from the API: they go to evidence and the result asks for manual
review when nothing is vulnerable.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Status
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.eb.collector import EbCollector
from awsccr.services.elb.collector import ElbCollector
from awsccr.services.r53.collector import R53Collector, zone_id
from awsccr.services.r53.common import domain, is_private, zone_arn, zone_name
from awsccr.services.s3.collector import S3Collector

S3_HOST = re.compile(
    r"^(?:(?P<bucket>.+?)\.)?s3(?:-website)?(?:[.-][a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?$"
)
ELB_HOST = re.compile(
    r"^(?:dualstack\.)?(?P<host>.+?\.(?:(?P<r1>[a-z0-9-]+)\.elb|elb\.(?P<r2>[a-z0-9-]+))"
    r"\.amazonaws\.com(?:\.cn)?)$"
)
EB_HOST = re.compile(r"^.+\.(?P<region>[a-z]{2}(?:-[a-z]+)+-\d)\.elasticbeanstalk\.com$")
AWS_SUFFIXES = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".cloudfront.net",
    ".elasticbeanstalk.com",
    ".awsglobalaccelerator.com",
    ".awsapprunner.com",
    ".amplifyapp.com",
    ".on.aws",
    ".awsapps.com",
)
UNVERIFIABLE_S3 = ("accesspoint", "s3-object-lambda", "s3-control")


def host(value: str) -> str:
    return value.strip().rstrip(".").lower()


def record_label(rec: dict[str, Any]) -> str:
    label = f"{domain(str(rec['Name']))} {rec['Type']}"
    return f"{label} [{rec['SetIdentifier']}]" if rec.get("SetIdentifier") else label


def targets(rec: dict[str, Any]) -> list[tuple[str, bool]]:
    """(target host, is_alias) pairs of a CNAME or alias record."""
    alias = rec.get("AliasTarget")
    if alias:
        return [(host(str(alias.get("DNSName", ""))), True)]
    if rec.get("Type") == "CNAME":
        return [(host(str(v.get("Value", ""))), False) for v in rec.get("ResourceRecords", [])]
    return []


def public_ips(rec: dict[str, Any]) -> list[str]:
    if rec.get("AliasTarget") or rec.get("Type") not in ("A", "AAAA"):
        return []
    out = []
    for v in rec.get("ResourceRecords", []):
        try:
            if ipaddress.ip_address(str(v.get("Value", "")).strip()).is_global:
                out.append(str(v["Value"]).strip())
        except ValueError:
            continue
    return out


class Inventory:
    """This account's endpoint names, looked up lazily through the owning collectors."""

    def __init__(self, ctx: CheckContext) -> None:
        self.ctx = ctx

    def bucket_exists(self, name: str) -> bool:
        return name in {str(b["Name"]) for b in self.ctx.collector(S3Collector).buckets()}

    def distribution_exists(self, name: str) -> bool:
        dists = self.ctx.collector(CloudFrontCollector).distributions()
        return name in {host(str(d.get("DomainName", ""))) for d in dists}

    def load_balancer_exists(self, name: str, region: str) -> bool:
        elb = self.ctx.collector(ElbCollector, region=region)
        lbs = [*elb.v2_load_balancers(), *elb.classic_load_balancers()]
        return name in {host(str(lb.get("DNSName", ""))).removeprefix("dualstack.") for lb in lbs}

    def environment_exists(self, name: str, region: str) -> bool:
        envs = self.ctx.collector(EbCollector, region=region).environments()
        return name in {host(str(e.get("CNAME", ""))) for e in envs}


def classify(target: str, rec_name: str, inv: Inventory) -> tuple[str, bool] | None:
    """(kind, exists) for a verifiable AWS target; None if not verifiable."""
    m = S3_HOST.match(target)
    if m and not any(x in target for x in UNVERIFIABLE_S3):
        bucket = m.group("bucket") or rec_name
        return f"S3 bucket {bucket}", inv.bucket_exists(bucket)
    if target.endswith(".cloudfront.net"):
        return f"CloudFront distribution {target}", inv.distribution_exists(target)
    m = ELB_HOST.match(target)
    if m:
        region = m.group("r1") or m.group("r2")
        name = m.group("host")
        return f"load balancer {name}", inv.load_balancer_exists(name, region)
    m = EB_HOST.match(target)
    if m:
        return f"Beanstalk environment {target}", inv.environment_exists(target, m.group("region"))
    return None


class DanglingDnsRecordsPresent(Check):
    id = "R53-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        r53 = ctx.collector(R53Collector)
        zones = r53.hosted_zones()
        if not zones:
            result.note("No Route 53 hosted zones in the account.")
            return result
        inv = Inventory(ctx)
        public_zone_ns: dict[str, list[dict[str, Any]]] = {}
        for z in zones:
            if not is_private(z):
                public_zone_ns.setdefault(domain(str(z["Name"])), []).append(z)
        unverified: list[dict[str, Any]] = []
        ip_records: list[dict[str, Any]] = []
        for zone in zones:
            zid = zone_id(zone)
            try:
                records = r53.record_sets(zid)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            apex = domain(str(zone["Name"]))
            for rec in records:
                try:
                    self._record(
                        ctx,
                        result,
                        r53,
                        zone,
                        apex,
                        rec,
                        inv,
                        public_zone_ns,
                        unverified,
                        ip_records,
                    )
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
        if unverified:
            result.evidence["unverified_aws_targets"] = unverified
            result.note(
                f"{len(unverified)} record(s) point at AWS endpoints this check cannot verify; "
                "review them manually (see evidence)."
            )
        if ip_records:
            result.evidence["public_ip_records"] = ip_records
            result.note(
                f"{len(ip_records)} public A/AAAA record(s) point at IP addresses; confirm each "
                "IP is still allocated to you (released Elastic IPs can be taken over)."
            )
        if unverified or ip_records:
            result.status = Status.MANUAL_REVIEW
        elif not result.resources:
            result.note("No records point at AWS endpoints or delegate to Route 53.")
        return result

    def _record(
        self,
        ctx: CheckContext,
        result: CheckResult,
        r53: R53Collector,
        zone: dict[str, Any],
        apex: str,
        rec: dict[str, Any],
        inv: Inventory,
        public_zone_ns: dict[str, list[dict[str, Any]]],
        unverified: list[dict[str, Any]],
        ip_records: list[dict[str, Any]],
    ) -> None:
        name = domain(str(rec["Name"]))
        where = {"zone": zone_name(zone), "record": record_label(rec)}
        if not is_private(zone):
            ips = public_ips(rec)
            if ips:
                ip_records.append({**where, "ips": ips})
            if rec.get("Type") == "NS" and name != apex:
                self._delegation(ctx, result, r53, zone, rec, public_zone_ns)
                return
        checked: list[dict[str, Any]] = []
        for target, alias in targets(rec):
            if not target.endswith(AWS_SUFFIXES):
                continue
            found = classify(target, name, inv)
            if found is None:
                unverified.append({**where, "target": target})
                continue
            kind, exists = found
            checked.append({"target": target, "alias": alias, "kind": kind, "exists": exists})
        if not checked:
            return
        missing = [c for c in checked if not c["exists"]]
        reason = (
            "Target not found in this account (dangling or another account's): "
            + "; ".join(str(c["kind"]) for c in missing)
            + "."
            if missing
            else "Target exists in this account: "
            + "; ".join(str(c["kind"]) for c in checked)
            + "."
        )
        self._add(ctx, result, zone, rec, not missing, reason, {"targets": checked})

    def _delegation(
        self,
        ctx: CheckContext,
        result: CheckResult,
        r53: R53Collector,
        zone: dict[str, Any],
        rec: dict[str, Any],
        public_zone_ns: dict[str, list[dict[str, Any]]],
    ) -> None:
        servers = {host(str(v.get("Value", ""))) for v in rec.get("ResourceRecords", [])}
        if not any("awsdns-" in s for s in servers):
            return
        name = domain(str(rec["Name"]))
        candidates = public_zone_ns.get(name, [])
        details: dict[str, Any] = {"name_servers": sorted(servers), "hosted_zones": []}
        compliant = False
        for cand in candidates:
            delegation = r53.hosted_zone(zone_id(cand)).get("DelegationSet") or {}
            own = {host(str(s)) for s in delegation.get("NameServers", [])}
            details["hosted_zones"].append(zone_name(cand))
            if own & servers:
                compliant = True
        if compliant:
            reason = "Delegated to a hosted zone in this account."
        elif candidates:
            reason = "Delegated to Route 53 name servers that serve none of this account's zones."
        else:
            reason = (
                "Delegated to Route 53 name servers but no hosted zone for it exists in this "
                "account (dangling or another account's)."
            )
        self._add(ctx, result, zone, rec, compliant, reason, details)

    @staticmethod
    def _add(
        ctx: CheckContext,
        result: CheckResult,
        zone: dict[str, Any],
        rec: dict[str, Any],
        compliant: bool,
        reason: str,
        details: dict[str, Any],
    ) -> None:
        zid = zone_id(zone)
        label = record_label(rec)
        result.add(
            ctx.resource(
                "route53-record",
                name=label,
                id=f"{zid}/{label}",
                arn=zone_arn(ctx, zid),
                compliant=compliant,
                reason=reason,
                details={
                    "hosted_zone": zone_name(zone),
                    "private_zone": is_private(zone),
                    **details,
                },
            )
        )
