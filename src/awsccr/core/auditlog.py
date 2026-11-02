"""Command log: one JSON line per ``awsccr`` command or web UI action (D-084).

Records what was run, by whom, when, for how long and how it ended. Values of
sensitive arguments are replaced with ``***``. Writing the log never fails the
command it describes: a write error only logs a warning.
"""

from __future__ import annotations

import getpass
import json
import logging
import os
import re
import socket
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from awsccr.core.provenance import git_commit, tool_version

log = logging.getLogger(__name__)

LOG_NAME = "command_log.jsonl"
REDACTED = "***"
# Flags whose value is never written. Matched on the flag name without dashes.
SENSITIVE_FLAG = re.compile(
    r"(secret|token|password|passwd|external[-_]?id|mfa|key|credential)", re.IGNORECASE
)


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Copy of ``argv`` with the values of sensitive flags replaced."""
    out: list[str] = []
    hide_next = False
    for arg in argv:
        if hide_next:
            out.append(REDACTED)
            hide_next = False
            continue
        if arg.startswith("-"):
            name, eq, _ = arg.partition("=")
            if SENSITIVE_FLAG.search(name.lstrip("-")):
                if eq:
                    out.append(f"{name}={REDACTED}")
                else:
                    out.append(arg)
                    hide_next = True
                continue
        out.append(arg)
    return out


_VERSION = tool_version()
_COMMIT: list[str] = []


def _commit() -> str:
    if not _COMMIT:  # one git call per process
        _COMMIT.append(git_commit())
    return _COMMIT[0]


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return ""


def default_log_path() -> Path:
    """Log for commands that are not tied to an engagement (``output/`` is gitignored)."""
    return Path(os.environ.get("AWSCCR_COMMAND_LOG", "output")) / LOG_NAME


def engagement_log_path(engagement_root: Path) -> Path:
    return engagement_root / "work" / LOG_NAME


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def record(
    path: Path,
    *,
    source: str,
    command: Sequence[str],
    started: float,
    exit_code: int | None,
    error: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    """Append one entry to ``path``. Never raises."""
    ended = time.time()
    entry: dict[str, Any] = {
        "ts_start": _iso(started),
        "ts_end": _iso(ended),
        "duration_s": round(ended - started, 3),
        "source": source,  # "cli" | "web"
        "command": redact_argv(command),
        "cwd": os.getcwd(),
        "user": _user(),
        "host": socket.gethostname(),
        "awsccr_version": _VERSION,
        "git_commit": _commit(),
        "exit_code": exit_code,
        **({"error": error[:300]} if error else {}),
        **(extra or {}),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError as exc:
        log.warning("could not write command log %s: %s", path, exc)
