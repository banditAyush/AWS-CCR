"""EC2-05: Sensitive Data in Instance User Data (partial: manual verification)."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.aws_resources import name_from_tags
from awsccr.shared.user_data_secrets import scan_user_data


class SensitiveDataInInstanceUserData(Check):
    id = "EC2-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        instances = ec2.active_instances()
        if not instances:
            result.note("No running or stopped instances in this region.")
        result.note(
            "Pattern scan only; values are never stored. Instances without matches still "
            "need manual review of their user data."
        )
        for inst in instances:
            iid = inst["InstanceId"]
            try:
                attr = ec2.instance_attribute(iid, "userData")
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            scan = scan_user_data((attr.get("UserData") or {}).get("Value"))
            found = bool(scan.findings)
            if found:
                types = sorted({f.finding_type for f in scan.findings})
                reason = f"Possible secrets in user data: {', '.join(types)}."
            elif scan.present:
                reason = "No secret patterns matched; user data present, verify manually."
            else:
                reason = "No user data."
            opts = inst.get("MetadataOptions", {})
            result.add(
                ctx.resource(
                    "ec2-instance",
                    name=name_from_tags(inst.get("Tags"), iid),
                    id=iid,
                    arn=ctx.arn("ec2", f"instance/{iid}"),
                    compliant=not found,
                    reason=reason,
                    details={
                        "user_data_present": scan.present,
                        "user_data_size_bytes": scan.size_bytes,
                        "decode_note": scan.decode_note,
                        "findings": [f.as_dict() for f in scan.findings],
                        "public_ip": inst.get("PublicIpAddress"),
                        "http_tokens": opts.get("HttpTokens"),
                        "http_endpoint": opts.get("HttpEndpoint"),
                    },
                )
            )
        return result
