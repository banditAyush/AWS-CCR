from __future__ import annotations

import itertools
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from awsccr.core.catalog import default_catalog
from awsccr.core.registry import RegistryError, discover

_counter = itertools.count()

CHECK = """
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult

class {cls}(Check):
    id = "{cid}"

    def run(self, ctx: CheckContext) -> CheckResult:
        return ctx.result()
"""


@pytest.fixture
def pkg(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    name = f"fakepkg{next(_counter)}"
    root = tmp_path / name / "services"
    root.mkdir(parents=True)
    (tmp_path / name / "__init__.py").write_text("")
    (root / "__init__.py").write_text("")
    sys.path.insert(0, str(tmp_path))
    yield f"{name}.services", root
    sys.path.remove(str(tmp_path))
    for mod in [m for m in sys.modules if m.startswith(name)]:
        del sys.modules[mod]


def add(root: Path, folder: str, module: str, cid: str, cls: str = "C") -> None:
    checks = root / folder / "checks"
    checks.mkdir(parents=True, exist_ok=True)
    (root / folder / "__init__.py").write_text("")
    (checks / "__init__.py").write_text("")
    (checks / f"{module}.py").write_text(CHECK.format(cls=cls, cid=cid))


def test_discovers_valid_checks_in_catalog_order(pkg: tuple[str, Path]) -> None:
    name, root = pkg
    add(root, "ec2", "unused_ec2_key_pairs", "EC2-06")
    add(root, "ec2", "imdsv2_not_enabled", "EC2-04")
    add(root, "iam", "unused_iam_groups", "IAM-14")
    (root / "nochecks").mkdir()
    (root / "nochecks" / "__init__.py").write_text("")
    found = discover(default_catalog(), package=name)
    assert [r.entry.check_id for r in found] == ["EC2-04", "EC2-06", "IAM-14"]


def test_rejects_id_not_in_catalog(pkg: tuple[str, Path]) -> None:
    name, root = pkg
    add(root, "ec2", "x", "EC2-99")
    with pytest.raises(RegistryError, match="not in the catalog"):
        discover(default_catalog(), package=name)


def test_rejects_module_name_mismatch(pkg: tuple[str, Path]) -> None:
    name, root = pkg
    add(root, "ec2", "imds_check", "EC2-04")
    with pytest.raises(RegistryError, match="module name should be 'imdsv2_not_enabled'"):
        discover(default_catalog(), package=name)


def test_rejects_wrong_service_folder(pkg: tuple[str, Path]) -> None:
    name, root = pkg
    add(root, "iam", "imdsv2_not_enabled", "EC2-04")
    with pytest.raises(RegistryError, match="service folder should be 'ec2'"):
        discover(default_catalog(), package=name)


def test_rejects_duplicate_ids(pkg: tuple[str, Path]) -> None:
    name, root = pkg
    add(root, "ec2", "imdsv2_not_enabled", "EC2-04")
    add(root, "ec2", "unused_ec2_key_pairs", "EC2-04")
    with pytest.raises(RegistryError, match="duplicate id EC2-04"):
        discover(default_catalog(), package=name)


def test_real_registry_is_consistent() -> None:
    discover(default_catalog())
