from __future__ import annotations

from pathlib import Path

import new_check
import pytest

from awsccr.core.catalog import default_catalog


def test_scaffold_creates_files_once(tmp_path: Path) -> None:
    entry = default_catalog().get("EKS-03")
    created = new_check.scaffold(entry, "eks", root=tmp_path)
    rel = {p.relative_to(tmp_path).as_posix() for p in created}
    assert "src/awsccr/services/eks/checks/outdated_kubernetes_version_in_use.py" in rel
    assert "src/awsccr/services/eks/collector.py" in rel
    assert "tests/services/eks/test_outdated_kubernetes_version_in_use.py" in rel
    text = (
        tmp_path / "src/awsccr/services/eks/checks/outdated_kubernetes_version_in_use.py"
    ).read_text()
    assert 'id = "EKS-03"' in text and "class OutdatedKubernetesVersionInUse(Check)" in text
    with pytest.raises(FileExistsError):
        new_check.scaffold(entry, "eks", root=tmp_path)


def test_unknown_id_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    assert new_check.main(["NOPE-01"]) == 2
