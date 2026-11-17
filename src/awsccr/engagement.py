"""One folder per client engagement: everything about that client lives here, nothing elsewhere.

Layout (D-054)::

    <root>/
      engagement.yaml        client name, created_at, tool provenance, masking flag
      checks.yaml            this engagement's copy of config/checks.yaml (editable)
      runs/                  raw scan output (real identifiers; never given to AI agents)
      masked/                pseudonymised copies of runs (what agents read)
      vault/                 token map for re-identification (0700; never given to agents)
      work/                  agent outputs (triage, QA)
      report/                draft findings (masked)
      exports/               final, re-identified deliverables
      backends.yaml          model backends for structured mode (no keys; D-062)
      secrets/               manual secrets sweeps: RAW values (0700, created on first
                             sweep; never zipped, masked, served or read by agents; D-105)

Closing an engagement means exporting what is needed and deleting the folder.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from awsccr.core.catalog import REPO_ROOT
from awsccr.core.clock import now
from awsccr.core.config import DEFAULT_CHECKS_CONFIG, ChecksConfig, load_checks_config
from awsccr.core.postprocess import PostOptions
from awsccr.core.provenance import git_commit, tool_version

META_FILE = "engagement.yaml"
BACKENDS_TEMPLATE = REPO_ROOT / "agents" / "backends.yaml"
SUBDIRS = ("runs", "masked", "vault", "work", "report", "exports")
PRIVATE_DIRS = ("runs", "vault")  # owner-only permissions


class EngagementError(Exception):
    pass


@dataclass
class Engagement:
    root: Path
    meta: dict[str, Any]

    @property
    def client(self) -> str:
        return str(self.meta["client"])

    @property
    def checks_path(self) -> Path:
        return self.root / "checks.yaml"

    def post_options(self) -> PostOptions:
        """Optional context.yaml and mutelist.yaml at the root (D-074); absent = off."""
        context = self.root / "context.yaml"
        mutelist = self.root / "mutelist.yaml"
        return PostOptions(
            context_path=context if context.is_file() else None,
            mutelist_path=mutelist if mutelist.is_file() else None,
        )

    def path(self, name: str) -> Path:
        if name not in SUBDIRS:
            raise EngagementError(f"unknown engagement folder {name!r}")
        return self.root / name

    def checks_config(self) -> ChecksConfig:
        return load_checks_config(self.checks_path)

    def runs(self) -> list[Path]:
        """Run directories (those with a summary.json), oldest first.

        Ordered by the run's UTC timestamp folder name, not the full path: the client
        folder above it changes when the client name is edited, and sorting by path
        would then pick an older run as "latest".
        """
        found = (p.parent for p in self.path("runs").glob("*/*/summary.json"))
        return sorted(found, key=lambda r: (r.name, str(r)))

    def latest_run(self) -> Path | None:
        runs = self.runs()
        return runs[-1] if runs else None

    def masked_runs(self) -> list[Path]:
        """Pseudonymised run copies (what AI agents read), oldest first."""
        return sorted(p.parent for p in self.path("masked").glob("*/summary.json"))

    def latest_masked(self) -> Path | None:
        runs = self.masked_runs()
        return runs[-1] if runs else None

    def save_meta(self, **updates: Any) -> None:
        """Update engagement.yaml (never used for credentials)."""
        self.meta.update(updates)
        (self.root / META_FILE).write_text(
            yaml.safe_dump(self.meta, sort_keys=False), encoding="utf-8"
        )


def create(root: Path, client: str, notes: str = "", masking: bool = True) -> Engagement:
    """Create a new, empty engagement folder. Refuses to reuse a non-empty folder."""
    root = root.expanduser().resolve()
    if root.exists() and any(root.iterdir()):
        raise EngagementError(f"{root} already exists and is not empty")
    if not client.strip():
        raise EngagementError("client name is required")
    root.mkdir(parents=True, exist_ok=True)
    for name in SUBDIRS:
        (root / name).mkdir()
    for name in PRIVATE_DIRS:
        os.chmod(root / name, 0o700)
    shutil.copyfile(DEFAULT_CHECKS_CONFIG, root / "checks.yaml")
    shutil.copyfile(BACKENDS_TEMPLATE, root / "backends.yaml")
    meta = {
        "client": client.strip(),
        "created_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notes": notes,
        "masking": masking,
        "tool_version": tool_version(),
        "git_commit": git_commit(),
    }
    (root / META_FILE).write_text(yaml.safe_dump(meta, sort_keys=False), encoding="utf-8")
    return Engagement(root=root, meta=meta)


def load(root: Path) -> Engagement:
    root = root.expanduser().resolve()
    meta_path = root / META_FILE
    if not meta_path.is_file():
        raise EngagementError(f"{root} is not an engagement folder (no {META_FILE})")
    meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
    if not isinstance(meta, dict) or not meta.get("client"):
        raise EngagementError(f"{meta_path}: missing client name")
    missing = [n for n in SUBDIRS if not (root / n).is_dir()]
    if missing:
        raise EngagementError(f"{root}: missing folders {', '.join(missing)}")
    return Engagement(root=root, meta=meta)
