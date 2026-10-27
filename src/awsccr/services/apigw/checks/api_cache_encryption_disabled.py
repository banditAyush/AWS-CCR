"""APIGW-03: API Cache encryption disabled (stages with a cache cluster)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.common import Verdict, each_stage, method_setting


def verdict(_: dict[str, Any], stage: dict[str, Any]) -> Verdict | None:
    if not stage.get("cacheClusterEnabled"):
        return None
    encrypted = bool(method_setting(stage, "cacheDataEncrypted"))
    details = {"cache_data_encrypted": encrypted, "cache_size": stage.get("cacheClusterSize")}
    return encrypted, f"Cache data is {'encrypted' if encrypted else 'not encrypted'}.", details


class ApiCacheEncryptionDisabled(Check):
    id = "APIGW-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = each_stage(ctx, ctx.result(), verdict)
        if not result.resources and not result.errors:
            result.note("No REST stages with caching enabled.")
        return result
