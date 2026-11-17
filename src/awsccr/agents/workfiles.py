"""Keep agent outputs consistent when one is redone, edited or removed (D-096).

A new triage voids the approval given to the old one, and a changed finding voids its QA
verdict. Replaced files move to ``work/history/``: nothing the agents or the user produced
is ever deleted. The whole working set belongs to one scan (D-100): a new scan moves it to
``runs/reviews/``, out of reach of the agents and of validation.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.core.clock import now

STAMP = "%Y%m%dT%H%M%SZ"
REVIEW_FILE = "review.json"  # in runs/: which scan the working set belongs to
REVIEWS_DIR = "reviews"  # runs/reviews/<scan>/: reviews of earlier scans
SESSION_FILE = "agent_session.json"
REPLY_FILE = "agent_reply.md"
APPROVALS = "approvals.json"
QA = "qa.json"
OUTSIDE_REVIEW = {"diffs"}  # work/ folders that are not part of a review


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


# --------------------------------------------------------------------- one review per scan


def triage_sha(eng: eng_mod.Engagement, check_id: str) -> str | None:
    """Fingerprint of a triage file, so an approval only counts for the text it approved."""
    path = eng.path("work") / "triage" / f"{check_id}.json"
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def decided_ids(eng: eng_mod.Engagement) -> set[str]:
    """Every check named in approvals.json, including decisions no longer valid."""
    path = eng.path("work") / "approvals.json"
    if not path.is_file():
        return set()
    try:
        return set(json.loads(path.read_text(encoding="utf-8")))
    except (ValueError, TypeError):
        return set()


def load_review(eng: eng_mod.Engagement) -> dict[str, Any] | None:
    path = eng.path("runs") / REVIEW_FILE
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("scan") else None


def review_started(eng: eng_mod.Engagement) -> str:
    """UTC stamp the current review began; "" when no review has started."""
    review = load_review(eng)
    return str(review.get("started_at") or "") if review else ""


def _save_review(eng: eng_mod.Engagement, scan: str, started_at: str) -> dict[str, Any]:
    review = {"scan": scan, "started_at": started_at}
    (eng.path("runs") / REVIEW_FILE).write_text(json.dumps(review) + "\n", encoding="utf-8")
    return review


def _rerun_of(eng: eng_mod.Engagement, scan: str) -> dict[str, Any] | None:
    path = eng.path("masked") / scan / "summary.json"
    if not path.is_file():
        return None
    try:
        rerun = json.loads(path.read_text(encoding="utf-8")).get("run", {}).get("rerun")
    except (ValueError, AttributeError):
        return None
    return rerun if isinstance(rerun, dict) and rerun.get("of") else None


def _rerun_checks_since(eng: eng_mod.Engagement, scan: str, base: str) -> list[str] | None:
    """Checks re-run between ``base`` and ``scan``; None if ``scan`` is not a re-run of it."""
    checks: list[str] = []
    while scan != base:
        rerun = _rerun_of(eng, scan)
        if rerun is None:
            return None
        checks += [str(c) for c in rerun.get("checks") or []]
        scan = str(rerun["of"])
    return checks


def _full_scan(eng: eng_mod.Engagement, scan: str) -> str:
    """The full scan a chain of re-runs started from."""
    while (rerun := _rerun_of(eng, scan)) is not None:
        scan = str(rerun["of"])
    return scan


def forget_check(eng: eng_mod.Engagement, check_id: str) -> None:
    """A check's result changed: its triage, approval, finding and QA verdict no longer apply."""
    archive(eng, eng.path("work") / "triage" / f"{check_id}.json", "triage")
    archive(eng, eng.path("report") / "findings" / f"{check_id}.json", "finding")
    clear_approval(eng, check_id)
    clear_qa(eng, check_id)


def _free_folder(root: Path, name: str) -> Path:
    target = root / name
    n = 1
    while target.exists():
        n += 1
        target = root / f"{name}-{n}"
    return target


def _archive_files(
    eng: eng_mod.Engagement, scan: str, keep: Callable[[Path], bool] | None = None
) -> Path | None:
    """Move review files to ``runs/reviews/<scan>/``, where agents cannot read them.

    Only moved, never deleted. ``keep`` leaves a file in place; without it everything moves.
    """
    moves: list[tuple[Path, Path]] = []
    for name in ("work", "report"):
        root = eng.path(name)
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root)
            if not path.is_file() or rel.parts[0] in OUTSIDE_REVIEW:
                continue
            if keep is None or not keep(path):
                moves.append((path, Path(name) / rel))
    session = eng.path("runs") / SESSION_FILE
    if session.is_file():
        moves.append((session, Path("runs") / SESSION_FILE))
    if not moves or all(rel.parts[0] == "runs" for _, rel in moves):
        session.unlink(missing_ok=True)  # only a session ID: nothing worth keeping
        return None
    folder = _free_folder(eng.path("runs") / REVIEWS_DIR, scan)
    for path, rel in moves:
        target = folder / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(path, target)
    names = [rel.parts for _, rel in moves]
    meta = {
        "scan": scan,
        "archived_at": now().strftime(STAMP),
        "triage": sum(p[:2] == ("work", "triage") for p in names),
        "findings": sum(p[:2] == ("report", "findings") for p in names),
    }
    (folder / REVIEW_FILE).write_text(json.dumps(meta) + "\n", encoding="utf-8")
    return folder


def _adopt_existing_work(eng: eng_mod.Engagement, scan: str) -> str:
    """First review on an engagement from before reviews were tied to a scan.

    What was written after the scan, for checks in it, stays. An approval stays only if it
    was given after the triage it applies to, so nothing is approved by accident. Everything
    else moves out, along with the agent's session and last reply, which describe the mix.
    """
    base = _full_scan(eng, scan)
    try:
        cutoff = calendar.timegm(time.strptime(base, STAMP))
        started = base
    except ValueError:
        cutoff, started = 0, ""
    summary_path = eng.path("masked") / scan / "summary.json"
    rows = json.loads(summary_path.read_text(encoding="utf-8")).get("checks", [])
    in_scan = {str(r.get("check_id")) for r in rows}
    work = eng.path("work")
    triage_dir, findings_dir = work / "triage", eng.path("report") / "findings"

    def keep(path: Path) -> bool:
        if path.name in (APPROVALS, QA, REPLY_FILE, "findings.md"):
            return False
        if path.parent in (triage_dir, findings_dir) and path.stem not in in_scan:
            return False
        return path.stat().st_mtime >= cutoff

    approvals_path, qa_path = work / APPROVALS, work / QA
    approvals = _read_json(approvals_path)
    given_at = approvals_path.stat().st_mtime if approvals_path.is_file() else 0.0
    qa = _read_json(qa_path)
    qa_fresh = qa_path.is_file() and qa_path.stat().st_mtime >= cutoff
    kept_approvals = {
        cid: value
        for cid, value in approvals.items()
        if (triage_dir / f"{cid}.json").is_file()
        and keep(triage_dir / f"{cid}.json")
        and given_at >= (triage_dir / f"{cid}.json").stat().st_mtime
        and isinstance(value, dict)
    }
    _archive_files(eng, f"before-{base}", keep)
    stamped = {
        cid: {**value, "triage_sha": triage_sha(eng, cid)} for cid, value in kept_approvals.items()
    }
    if stamped:
        approvals_path.write_text(json.dumps(stamped, indent=2) + "\n", encoding="utf-8")
    items = qa.get("items") if qa_fresh else None
    if isinstance(items, list):
        current = [
            i
            for i in items
            if isinstance(i, dict) and (findings_dir / f"{i.get('check_id')}.json").is_file()
        ]
        if current:
            qa_path.write_text(json.dumps({"items": current}, indent=2) + "\n", encoding="utf-8")
    return started


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def sync_review(eng: eng_mod.Engagement) -> dict[str, Any] | None:
    """Tie the working files to the newest masked scan.

    A new full scan starts a new review and the old one moves to ``runs/reviews/``. A re-run
    of the same scan keeps the review, but forgets what it said about the re-run checks.
    """
    masked = eng.latest_masked()
    review = load_review(eng)
    if masked is None or (review and review["scan"] == masked.name):
        return review
    if review is None:
        return _save_review(eng, masked.name, _adopt_existing_work(eng, masked.name))
    rerun = _rerun_checks_since(eng, masked.name, str(review["scan"]))
    if rerun is not None:
        for check_id in sorted(set(rerun)):
            forget_check(eng, check_id)
        return _save_review(eng, masked.name, str(review.get("started_at") or ""))
    _archive_files(eng, str(review["scan"]))
    return _save_review(eng, masked.name, now().strftime(STAMP))


def earlier_reviews(eng: eng_mod.Engagement) -> list[dict[str, Any]]:
    """Archived reviews, newest first."""
    root = eng.path("runs") / REVIEWS_DIR
    rows = []
    for path in root.glob(f"*/{REVIEW_FILE}") if root.is_dir() else []:
        meta = _read_json(path)
        report = path.parent / "report" / "findings.md"
        rows.append({
            **meta,
            "folder": path.parent.relative_to(eng.root).as_posix(),
            "findings_md": report.relative_to(eng.root).as_posix() if report.is_file() else None,
        })  # fmt: skip
    return sorted(rows, key=lambda r: str(r.get("archived_at", "")), reverse=True)
