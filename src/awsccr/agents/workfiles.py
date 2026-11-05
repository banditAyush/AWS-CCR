"""Keep agent outputs consistent when one is redone, edited or removed (D-096).

A new triage voids the approval given to the old one, and a changed finding voids its QA
verdict. Replaced files move to ``work/history/``: nothing the agents or the user produced
is ever deleted.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.core.clock import now


def archive(eng: eng_mod.Engagement, path: Path, kind: str) -> Path | None:
    """Move a file to ``work/history/<kind>-<name>-<UTC>[-n].json``; None if it is absent."""
    if not path.is_file():
        return None
    folder = eng.path("work") / "history"
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    target = folder / f"{kind}-{path.stem}-{stamp}{path.suffix}"
    n = 1
    while target.exists():
        n += 1
        target = folder / f"{kind}-{path.stem}-{stamp}-{n}{path.suffix}"
    shutil.move(path, target)
    return target


def clear_approval(eng: eng_mod.Engagement, check_id: str) -> None:
    """Forget the approval of a check whose triage changed; it must be given again."""
    path = eng.path("work") / "approvals.json"
    if not path.is_file():
        return
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if data.pop(check_id, None) is not None:
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def clear_qa(eng: eng_mod.Engagement, check_id: str) -> None:
    """Forget the QA verdict of a finding that changed. An unreadable file is left for
    validation to report."""
    path = eng.path("work") / "qa.json"
    if not path.is_file():
        return
    try:
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        items = [i for i in data["items"] if i.get("check_id") != check_id]
    except (ValueError, KeyError, TypeError, AttributeError):
        return
    if len(items) != len(data["items"]):
        data["items"] = items
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
