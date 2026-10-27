"""DDB-03: Table Deletion Protection Disabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ddb.common import Verdict, each_table


class TableDeletionProtectionDisabled(Check):
    id = "DDB-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(table: dict[str, Any]) -> Verdict:
            on = bool(table.get("DeletionProtectionEnabled"))
            details = {"deletion_protection": on}
            return on, f"Deletion protection is {'enabled' if on else 'disabled'}.", details

        return each_table(ctx, ctx.result(), evaluate)
