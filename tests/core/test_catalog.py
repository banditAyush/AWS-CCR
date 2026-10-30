from __future__ import annotations

from pathlib import Path

import pytest

from awsccr.core.catalog import Catalog, default_catalog, load_catalog
from awsccr.core.models import Scope

HEADER = (
    "check_id,service,service_prefix,scope,title,module_name,severity,rating_rows,automation,"
    "report,remarks,cis_reference,owner_check_id,source_row,retired\n"
)


def test_real_catalog_loads() -> None:
    cat = default_catalog()
    assert len(cat.active()) == 189
    e = cat.get("EC2-04")
    assert e.module_name == "imdsv2_not_enabled"
    assert e.scope is Scope.REGIONAL
    assert e.severity == "TBD"
    assert len(e.rating_rows) == 3
    assert e.service_slug == "ec2"
    assert cat.get("CT-05").report is False
    assert cat.get("IAM-11").scope is Scope.REGIONAL


def test_resolve_by_id_or_module() -> None:
    cat = default_catalog()
    assert cat.resolve("ec2-04") is cat.get("EC2-04")
    assert cat.resolve("imdsv2_not_enabled") is cat.get("EC2-04")
    assert cat.resolve("nope") is None


def test_retired_excluded(tmp_path: Path) -> None:
    p = tmp_path / "c.csv"
    p.write_text(
        HEADER
        + 'A-01,A,A,regional,T1,t1,Low,"[]",automated,true,,,,3,false\n'
        + 'A-02,A,A,global,T2,t2,TBD,"[]",partial,false,,,,,true\n',
        encoding="utf-8",
    )
    cat = load_catalog(p)
    assert [e.check_id for e in cat.active()] == ["A-01"]
    assert cat.get("A-02").retired and cat.get("A-02").source_row is None
    assert cat.resolve("t2") is None


def test_duplicate_ids_rejected() -> None:
    e = default_catalog().get("EC2-01")
    with pytest.raises(ValueError):
        Catalog([e, e])


def test_keyword_prefix_gets_importable_slug() -> None:
    from tests.helpers import make_entry

    assert make_entry("LAMBDA-01", prefix="LAMBDA").service_slug == "lambda_"
    assert make_entry().service_slug == "ec2"
