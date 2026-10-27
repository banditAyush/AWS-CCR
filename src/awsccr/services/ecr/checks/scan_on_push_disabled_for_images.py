"""ECR-02: Scan on push disabled for images (registry and repository level).

A repository is scanned on push when a registry scanning rule with frequency
SCAN_ON_PUSH or CONTINUOUS_SCAN has a filter matching its name, or (basic
scanning only) its own repository-level scanOnPush is true. With enhanced
scanning the repository-level setting is ignored by AWS.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecr.collector import EcrCollector
from awsccr.services.ecr.common import Verdict, each_repository

ON_PUSH = frozenset({"SCAN_ON_PUSH", "CONTINUOUS_SCAN"})


def matching_rule(scanning: dict[str, Any], repo_name: str) -> str | None:
    """The scan frequency of the first registry rule that scans this repo on push."""
    for rule in scanning.get("rules") or []:
        freq = str(rule.get("scanFrequency") or "")
        if freq not in ON_PUSH:
            continue
        for flt in rule.get("repositoryFilters") or []:
            pattern = str(flt.get("filter") or "")
            if flt.get("filterType", "WILDCARD") == "WILDCARD" and fnmatchcase(repo_name, pattern):
                return freq
    return None


class ScanOnPushDisabledForImages(Check):
    id = "ECR-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ecr = ctx.collector(EcrCollector)
        repos = ecr.repositories()
        # The registry setting decides the outcome: a failure propagates (ERROR).
        scanning = ecr.registry_scanning() if repos else {}
        scan_type = str(scanning.get("scanType") or "BASIC")
        if repos:
            result.evidence["registry_scanning"] = scanning

        def evaluate(repo: dict[str, Any]) -> Verdict:
            name = str(repo["repositoryName"])
            rule = matching_rule(scanning, name)
            repo_flag = bool((repo.get("imageScanningConfiguration") or {}).get("scanOnPush"))
            details = {
                "registry_scan_type": scan_type,
                "registry_rule_frequency": rule,
                "repository_scan_on_push": repo_flag,
            }
            if rule:
                return True, f"Registry {scan_type} scanning rule ({rule}) covers it.", details
            if scan_type == "BASIC" and repo_flag:
                return True, "Repository-level scan on push is enabled.", details
            if scan_type != "BASIC" and repo_flag:
                return (
                    False,
                    f"No {scan_type} registry rule scans it on push; the repository-level "
                    "setting is ignored with enhanced scanning.",
                    details,
                )
            return False, "Scan on push is disabled at registry and repository level.", details

        return each_repository(ctx, result, evaluate)
