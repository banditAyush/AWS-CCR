"""What produced a run: tool version, git commit, catalog and check-config hashes.

Recorded in every run so a report can be traced to the exact tool and settings
(engagement reproducibility, D-054).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess  # nosec B404: fixed git invocation, no user input
from dataclasses import asdict
from importlib import metadata
from pathlib import Path
from typing import Any

from awsccr.core.catalog import CATALOG_ENV, DEFAULT_CATALOG_PATH, REPO_ROOT
from awsccr.core.config import ChecksConfig

COMMIT_ENV = "AWSCCR_GIT_COMMIT"  # set by the container build


def tool_version() -> str:
    try:
        return metadata.version("awsccr")
    except metadata.PackageNotFoundError:
        return "unknown"


def git_commit() -> str:
    if os.environ.get(COMMIT_ENV):
        return os.environ[COMMIT_ENV]
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short=12", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return out.stdout.strip() or "unknown"


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def config_sha256(config: ChecksConfig) -> str:
    """Hash of the effective check configuration (order-independent)."""
    data = asdict(config)
    data["disabled"] = sorted(data["disabled"])
    text = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def provenance(config: ChecksConfig) -> dict[str, Any]:
    catalog = Path(os.environ.get(CATALOG_ENV, DEFAULT_CATALOG_PATH))
    return {
        "tool_version": tool_version(),
        "git_commit": git_commit(),
        "catalog_sha256": file_sha256(catalog),
        "checks_config_sha256": config_sha256(config),
    }
