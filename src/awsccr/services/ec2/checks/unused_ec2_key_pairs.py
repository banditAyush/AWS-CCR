"""EC2-06: Unused EC2 Key Pairs."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector

LIMITATION = (
    "A key pair counts as used only if a non-terminated instance references it; launch "
    "templates, launch configurations and Auto Scaling groups are not inspected."
)


class UnusedEc2KeyPairs(Check):
    id = "EC2-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        key_pairs = ec2.key_pairs()
        result.note(LIMITATION)
        if not key_pairs:
            result.note("No key pairs in this region.")
            return result
        users: dict[str, list[str]] = {}
        for inst in ec2.active_instances():
            if inst.get("KeyName"):
                users.setdefault(inst["KeyName"], []).append(inst["InstanceId"])
        for kp in key_pairs:
            name = kp["KeyName"]
            used_by = sorted(users.get(name, []))
            kp_id = kp.get("KeyPairId", name)
            result.add(
                ctx.resource(
                    "ec2-key-pair",
                    name=name,
                    id=kp_id,
                    arn=ctx.arn("ec2", f"key-pair/{kp_id}"),
                    compliant=bool(used_by),
                    reason=(
                        f"Used by {len(used_by)} instance(s)."
                        if used_by
                        else "Not referenced by any non-terminated instance."
                    ),
                    details={
                        "key_type": kp.get("KeyType"),
                        "create_time": kp.get("CreateTime"),
                        "used_by_instance_ids": used_by,
                    },
                )
            )
        return result
