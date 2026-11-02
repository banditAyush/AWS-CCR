"""Resource inventory (Inventory tab): dedupe across checks, coverage gaps, filters, CSV."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from fastapi.testclient import TestClient

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult
from awsccr.core.runner import AccountTarget, execute
from awsccr.core.session import AccountSession
from awsccr.reporting.inventory import build_inventory
from awsccr.reporting.output import write_run
from awsccr.reporting.runio import load_run
from tests.core.test_runner_e2e import checks, reg
from tests.web.test_app import new_engagement
from tests.web.test_features import client, eng_of

__all__ = ["client"]  # pytest fixture re-export


class SameInstance(Check):
    """A second EC2 check that sees i-1 again (compliant here)."""

    id = "EC2-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        result.add(ctx.resource("instance", name="web", id="i-1", compliant=True))
        return result


def make_run(session: AccountSession, out: Path) -> Path:
    selected = [c for c in checks() if c.entry.check_id != "EC2-11"] + [
        reg(SameInstance(), module_name="unverified_ami_in_use")
    ]
    run = execute(
        selected, [AccountTarget(session, ["us-east-1"])], client="Acme", config=ChecksConfig()
    )
    return write_run(run, out, timestamp="20261101T000000Z")


def test_build_inventory(session: AccountSession, tmp_path: Path) -> None:
    inv = build_inventory(load_run(make_run(session, tmp_path)))
    instances = [r for r in inv["resources"] if r["resource_type"] == "instance"]
    i1 = next(r for r in instances if r["resource_id"] == "i-1")
    assert sorted(i1["checks"]) == ["EC2-04", "EC2-11"]  # one row, both checks
    assert i1["vulnerable_checks"] == ["EC2-04"]
    assert sum(1 for r in instances if r["resource_id"] == "i-1") == 1
    ec2 = next(s for s in inv["services"] if s["resources"] and "instance" in s["types"])
    # EC2-06 and EC2-10 end in ERROR: the gap is reported, not hidden.
    assert {"EC2-06", "EC2-10"} <= set(ec2["checks_error"])
    assert inv["vulnerable"] >= 1 and inv["total"] == len(inv["resources"])


def test_inventory_tab_and_csv(client: TestClient, tmp_path: Path, session: AccountSession) -> None:
    slug = new_engagement(client)
    eng = eng_of(tmp_path, slug)
    make_run(session, eng.path("runs"))

    page = client.get(f"/e/{slug}/inventory").text
    assert "Partial inventory" in page and "EC2-06" in page
    assert "i-1" in page and 'class="tag bad">EC2-04' in page
    assert "Inventory" in client.get(f"/e/{slug}/results").text

    assert "i-1" not in client.get(f"/e/{slug}/inventory", params={"q": "no-such"}).text
    only_vuln = client.get(f"/e/{slug}/inventory", params={"vulnerable": "1"}).text
    assert "i-2" not in only_vuln and "i-1" in only_vuln

    resp = client.get(f"/e/{slug}/inventory.csv")
    assert resp.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(resp.text)))
    i1 = next(r for r in rows if r["resource_id"] == "i-1")
    assert i1["vulnerable_checks"] == "EC2-04" and "EC2-11" in i1["checks"]
    assert any(r["resource_name"] == "'=cmd()" for r in rows)  # CSV injection guarded
