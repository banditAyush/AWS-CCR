"""ECS-03: Check for ECS Container Instance Agent Version.

Fails a container instance whose ``versionInfo.agentVersion`` is older than
``ecs_min_agent_version`` (default in config/checks.yaml; update it to the
current agent release before an engagement, D-073). A missing version is
flagged, never assumed current.
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.collector import EcsCollector
from awsccr.services.ecs.common import short_name, version_key

DEFAULT_MIN_AGENT = "1.88.0"


class CheckForEcsContainerInstanceAgentVersion(Check):
    id = "ECS-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        baseline = str(ctx.threshold("ecs_min_agent_version", DEFAULT_MIN_AGENT))
        ecs = ctx.collector(EcsCollector)
        for cluster_arn in ecs.cluster_arns():
            try:
                instances = ecs.container_instances(cluster_arn)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            cluster = short_name(cluster_arn)
            for inst in instances:
                info = inst.get("versionInfo") or {}
                version = str(info.get("agentVersion") or "")
                if not version:
                    compliant, reason = False, "Agent version unknown."
                elif version_key(version) < version_key(baseline):
                    compliant, reason = False, f"Agent {version} is older than {baseline}."
                else:
                    compliant, reason = True, f"Agent {version} meets the {baseline} baseline."
                arn = str(inst.get("containerInstanceArn", ""))
                ec2_id = inst.get("ec2InstanceId")
                result.add(
                    ctx.resource(
                        "ecs-container-instance",
                        name=f"{cluster}/{ec2_id or short_name(arn)}",
                        id=arn,
                        arn=arn,
                        compliant=compliant,
                        reason=reason,
                        details={
                            "cluster": cluster,
                            "ec2_instance_id": ec2_id,
                            "agent_version": version or None,
                            "docker_version": info.get("dockerVersion"),
                            "agent_connected": inst.get("agentConnected"),
                            "agent_update_status": inst.get("agentUpdateStatus"),
                            "baseline": baseline,
                        },
                    )
                )
        if not result.resources and not result.errors:
            result.note("No ECS container instances (EC2 capacity) in this region.")
        return result
