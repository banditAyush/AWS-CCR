"""ASG-01: Secrets present in Launch template user data (partial; owner EC2-05).

Scans the default and latest version of every launch template and every launch
configuration with EC2-05's scanner (shared/user_data_secrets.py). Values are
never stored; templates without matches still need manual review.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.asg.collector import AsgCollector
from awsccr.shared.user_data_secrets import UserDataScan, scan_user_data


def outcome(scans: dict[str, UserDataScan]) -> tuple[bool, str, dict[str, Any]]:
    findings = {src: [f.as_dict() for f in s.findings] for src, s in scans.items() if s.findings}
    types = sorted({f["finding_type"] for fs in findings.values() for f in fs})
    details = {"findings": findings, "user_data_present": any(s.present for s in scans.values())}
    if findings:
        return False, f"Possible secrets in user data: {', '.join(types)}.", details
    if details["user_data_present"]:
        return True, "No secret patterns matched; user data present, verify manually.", details
    return True, "No user data.", details


class SecretsPresentInLaunchTemplateUserData(Check):
    id = "ASG-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        asg = ctx.collector(AsgCollector)
        templates = asg.launch_templates()
        configs = asg.launch_configurations()
        for tpl in templates:
            tid = str(tpl["LaunchTemplateId"])
            try:
                versions = asg.template_versions(tid)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            scans = {
                f"version {v.get('VersionNumber')}": scan_user_data(
                    (v.get("LaunchTemplateData") or {}).get("UserData"),
                    f"version {v.get('VersionNumber')}",
                )
                for v in versions
            }
            compliant, reason, details = outcome(scans)
            result.add(
                ctx.resource(
                    "ec2-launch-template",
                    name=str(tpl.get("LaunchTemplateName") or tid),
                    id=tid,
                    arn=ctx.arn("ec2", f"launch-template/{tid}"),
                    compliant=compliant,
                    reason=reason,
                    details=details,
                )
            )
        for cfg in configs:
            name = str(cfg["LaunchConfigurationName"])
            compliant, reason, details = outcome(
                {
                    "launch configuration": scan_user_data(
                        cfg.get("UserData"), "launch configuration"
                    )
                }
            )
            result.add(
                ctx.resource(
                    "autoscaling-launch-configuration",
                    name=name,
                    id=name,
                    arn=str(cfg.get("LaunchConfigurationARN", "")),
                    compliant=compliant,
                    reason=reason,
                    details=details,
                )
            )
        if not templates and not configs:
            result.note("No launch templates or launch configurations in this region.")
        result.note("Pattern scan only; values are never stored. Review user data without matches.")
        return result
