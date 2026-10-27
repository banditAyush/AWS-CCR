"""EMR-01: Cluster Publicly Accessible (owner REDSHIFT-02: shared/public_cluster.py).

Remark: public access and public IP. The master node has a public endpoint
when its DNS name is a public EC2 name; the account's EMR block public access
setting is recorded as evidence.
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.emr.collector import EmrCollector
from awsccr.services.emr.common import Verdict, each_cluster
from awsccr.shared.public_cluster import public_cluster

PUBLIC_DNS = re.compile(r"^ec2-\d")


class ClusterPubliclyAccessible(Check):
    id = "EMR-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        emr = ctx.collector(EmrCollector)
        if emr.clusters():
            ctx.add_evidence(result, "block_public_access", emr.block_public_access)

        def evaluate(_: EmrCollector, cluster: dict[str, Any]) -> Verdict:
            dns = str(cluster.get("MasterPublicDnsName") or "")
            attrs = cluster.get("Ec2InstanceAttributes") or {}
            ids = [
                g
                for g in [
                    attrs.get("EmrManagedMasterSecurityGroup"),
                    *(attrs.get("AdditionalMasterSecurityGroups") or []),
                ]
                if g
            ]
            verdict = public_cluster(
                ctx, public_endpoint=dns if PUBLIC_DNS.match(dns) else None, group_ids=ids
            )
            verdict[2]["subnet_id"] = attrs.get("Ec2SubnetId")
            return verdict

        return each_cluster(ctx, result, evaluate)
