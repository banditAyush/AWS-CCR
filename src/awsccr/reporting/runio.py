"""Typed read-back of a finished run directory (raw or masked)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _read(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


@dataclass
class LoadedCheck:
    """One summary row plus lazy access to the check's ``all_resources.json``."""

    run_dir: Path
    row: dict[str, Any]
    _document: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def check_id(self) -> str:
        return str(self.row["check_id"])

    @property
    def status(self) -> str:
        return str(self.row["status"])

    @property
    def path(self) -> Path:
        return self.run_dir / str(self.row["output_path"])

    def document(self) -> dict[str, Any]:
        """The check's ``all_resources.json``; empty if the file is missing."""
        if self._document is None:
            path = self.path / "all_resources.json"
            self._document = _read(path) if path.is_file() else {}
        return self._document

    def resources(self) -> list[dict[str, Any]]:
        return list(self.document().get("resources", []))

    def vulnerable(self) -> list[dict[str, Any]]:
        return [r for r in self.resources() if not r.get("compliant", True)]


@dataclass
class LoadedRun:
    run_dir: Path
    summary: dict[str, Any]
    checks: dict[str, LoadedCheck]

    @property
    def info(self) -> dict[str, Any]:
        return dict(self.summary.get("run", {}))

    @property
    def name(self) -> str:
        return self.run_dir.name

    def artifact(self, name: str) -> dict[str, Any] | None:
        path = self.run_dir / f"{name}.json"
        return _read(path) if path.is_file() else None


def load_run(run_dir: Path) -> LoadedRun:
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"not a run directory (no summary.json): {run_dir}")
    summary = _read(summary_path)
    checks = {str(row["check_id"]): LoadedCheck(run_dir, row) for row in summary.get("checks", [])}
    return LoadedRun(run_dir=run_dir, summary=summary, checks=checks)
