"""EKS-05: Node Group IAM Policies Too Permissive (owner IAM-05: shared/iam_role_check.py)."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.shared.iam_role_check import evaluate_role


class NodeGroupIamPoliciesTooPermissive(Check):
    id = "EKS-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        eks = ctx.collector(EksCollector)
        names = eks.cluster_names()
        for cluster in names:
            try:
                groups = eks.nodegroups(cluster)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            for ng in groups:
                try:
                    compliant, reason, details = evaluate_role(ctx, str(ng.get("nodeRole")))
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
                    continue
                result.add(
                    ctx.resource(
                        "eks-nodegroup",
                        name=f"{cluster}/{ng.get('nodegroupName')}",
                        id=str(ng.get("nodegroupArn") or ng.get("nodegroupName")),
                        arn=str(ng.get("nodegroupArn", "")),
                        compliant=compliant,
                        reason=reason,
                        details={"cluster": cluster, **details},
                    )
                )
        if not result.resources and not result.errors:
            result.note("No EKS managed node groups in this region (Fargate profiles not covered).")
        return result
