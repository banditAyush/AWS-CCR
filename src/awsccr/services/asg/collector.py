"""Auto Scaling launch configurations and EC2 launch templates (regional).

User data is read for the secret scan (ASG-01) and never copied into output.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class AsgCollector(Collector):
    service = "autoscaling"

    def launch_configurations(self) -> list[dict[str, Any]]:
        return self.memo(
            "launch_configurations",
            lambda: self.paginate("describe_launch_configurations", "LaunchConfigurations"),
        )

    def launch_templates(self) -> list[dict[str, Any]]:
        return self.memo(
            "launch_templates",
            lambda: self.paginate("describe_launch_templates", "LaunchTemplates", service="ec2"),
        )

    def template_versions(self, template_id: str) -> list[dict[str, Any]]:
        """The default and latest versions of a launch template."""
        return self.memo(
            ("versions", template_id),
            lambda: self.paginate(
                "describe_launch_template_versions",
                "LaunchTemplateVersions",
                service="ec2",
                LaunchTemplateId=template_id,
                Versions=["$Default", "$Latest"],
            ),
        )
