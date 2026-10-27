"""R53-04: SPF Not in Use.

Public hosted zones: the zone apex must publish exactly one SPF policy (a TXT
record, or legacy SPF record, starting with ``v=spf1``). A policy ending in
``+all``/``all`` (anyone may send) or ``?all`` (neutral) does not protect the
domain and is flagged too; ``~all`` and ``-all`` are accepted.
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.r53.collector import R53Collector, zone_id
from awsccr.services.r53.common import Verdict, domain, each_zone, is_private

QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
WEAK_ALL = {"all": "+all", "+all": "+all", "?all": "?all"}


def txt_value(raw: str) -> str:
    """Join a TXT record's quoted character strings."""
    chunks = QUOTED.findall(raw)
    return ("".join(chunks) if chunks else raw).strip()


def spf_policies(records: list[dict[str, Any]], apex: str) -> list[str]:
    found = []
    for rec in records:
        if domain(str(rec.get("Name"))) != apex or rec.get("Type") not in ("TXT", "SPF"):
            continue
        for value in rec.get("ResourceRecords", []):
            text = txt_value(str(value.get("Value", "")))
            if text.lower() == "v=spf1" or text.lower().startswith("v=spf1 "):
                found.append(text)
    return found


def weakness(policy: str) -> str | None:
    for term in policy.lower().split()[1:]:
        if term in WEAK_ALL:
            return WEAK_ALL[term]
    return None


class SpfNotInUse(Check):
    id = "R53-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(r53: R53Collector, zone: dict[str, Any]) -> Verdict | None:
            if is_private(zone):
                return None
            apex = domain(str(zone["Name"]))
            policies = spf_policies(r53.record_sets(zone_id(zone)), apex)
            details = {"spf_records": policies}
            if not policies:
                return False, "No SPF record at the zone apex.", details
            if len(policies) > 1:
                return False, f"{len(policies)} SPF records at the apex (SPF permerror).", details
            weak = weakness(policies[0])
            if weak:
                return False, f"SPF policy ends with {weak}: does not restrict senders.", details
            return True, "SPF record present at the zone apex.", details

        result = each_zone(
            ctx, ctx.result(), evaluate, "private hosted zone(s) skipped: SPF is public only."
        )
        if not result.resources and not result.errors:
            result.note("No public hosted zones in the account.")
        return result
