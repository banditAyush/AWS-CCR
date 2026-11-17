"""Run the Claude Code agent team headless, for the web UI (D-096).

Same agents, files and validation as a terminal session on the Pro login, with stricter
limits, because ``claude -p`` skips the workspace trust dialog and handles settings that
fail validation silently. So nothing is assumed to have loaded. The run is stopped unless
it reports the expected tools and permission mode with no MCP servers, and unless the
guard hook is seen firing. The environment is an allowlist, so credentials and API keys
never reach the process.

The transcript goes to ``work/``, which the leak check scans. Claude's own session IDs,
tool IDs and cost figures look like client identifiers to that check (UUIDs, 12 digits), so
they are left out; the session ID needed to resume is kept in ``runs/``, which agents
cannot read.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from awsccr import engagement as eng_mod
from awsccr.agents.backends import BackendConfig, BackendError, load_backends
from awsccr.agents.render import AGENTS_DIR, CLAUDE_ENV, settings, spec_sha256
from awsccr.agents.runner import (
    TRIAGE_STATUSES,
    RunnerError,
    backends_path,
    check_policy,
)
from awsccr.agents.schemas import Triage
from awsccr.agents.validate import MaskedRun, load_approvals
from awsccr.agents.workfiles import REPLY_FILE, SESSION_FILE
from awsccr.core.clock import now
from awsccr.core.provenance import git_commit, tool_version
from awsccr.privacy.mask import text_problems, verify
from awsccr.privacy.tokens import TokenMap

ALLOWED_TOOLS = ("Agent", "Bash", "Read", "Grep", "Glob", "Write", "Edit")
REPORTED_TOOLS = frozenset({*ALLOWED_TOOLS, "Task"})  # the init report calls Agent "Task"
GUARDED_TOOLS = frozenset(ALLOWED_TOOLS) - {"Agent"}  # the hook's matcher in render.settings
ENV_KEEP = frozenset(
    {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TERM", "TMPDIR", "CLAUDE_CONFIG_DIR"}
)
ENV_KEEP_PREFIXES = ("LC_", "XDG_")
ENV_SET = {
    **CLAUDE_ENV,
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
}
STOP_GRACE_SECONDS = 5.0
AUTH_CACHE_SECONDS = 60.0
# Identifiers and figures of Claude's own, not client data (see the module docstring).
TRANSCRIPT_DROP = frozenset(
    {
        "session_id", "uuid", "parent_uuid", "parent_tool_use_id", "tool_use_id", "id",
        "request_id", "cwd", "signature", "total_cost_usd", "costUSD",
    }
)  # fmt: skip
LIMIT_RE = re.compile(
    r"usage limit|rate limit|limit reached|hit your .*limit|resets? (at|in)", re.I
)
MISSING_SESSION_RE = re.compile(r"no conversation found|session .*not found", re.I)


class SessionError(Exception):
    """The session could not start. The message is safe to show and names no client data."""


# --------------------------------------------------------------------- command line


def build_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Only what Claude Code needs to run and find its login."""
    source = os.environ if environ is None else environ
    kept = {k: v for k, v in source.items() if k in ENV_KEEP or k.startswith(ENV_KEEP_PREFIXES)}
    return {**kept, **ENV_SET}


def build_args(claude: str, model: str = "", resume: str | None = None) -> list[str]:
    args = [
        claude,
        "-p",
        "--output-format", "stream-json",
        "--verbose",
        "--include-hook-events",
        "--setting-sources", "project",
        "--strict-mcp-config",
        "--mcp-config", '{"mcpServers":{}}',
        "--permission-mode", "dontAsk",
        "--permission-prompts", "none",
        "--tools", ",".join(ALLOWED_TOOLS),
    ]  # fmt: skip
    # An untrusted folder's allow rules are ignored under -p, so nothing the team needs would
    # run. Both lists go on the command line, from the same source as the rendered settings.
    rules = settings()["permissions"]
    args += ["--allowedTools", "Agent", *rules["allow"]]
    args += ["--disallowedTools", "Bash(./ccr rerun *)", *rules["deny"]]
    if model:
        args += ["--model", model]
    if resume:
        args += ["--resume", resume]
    return args


def init_problems(event: dict[str, Any], root: Path) -> list[str]:
    """What is wrong with the session Claude Code says it started; empty means go on."""
    problems = []
    extra = sorted(set(event.get("tools") or []) - REPORTED_TOOLS)
    if extra:
        problems.append(f"unexpected tools available: {', '.join(extra)}")
    if not event.get("tools"):
        problems.append("the session did not report its tools")
    if event.get("mcp_servers"):
        problems.append("MCP servers are connected")
    if event.get("permissionMode") != "dontAsk":
        problems.append(f"permission mode is {event.get('permissionMode')!r}, not dontAsk")
    if os.path.realpath(str(event.get("cwd") or "")) != os.path.realpath(root):
        problems.append("the session is not in the engagement folder")
    return problems


# --------------------------------------------------------------------- policy and state


def claude_backend(eng: eng_mod.Engagement) -> BackendConfig:
    conf = load_backends(backends_path(eng))
    for cfg in conf.backends.values():
        if cfg.type == "claude_code":
            return cfg
    raise SessionError("backends.yaml has no backend of type claude_code")


_auth_cache: tuple[float, dict[str, Any]] | None = None


def auth_status(fresh: bool = False) -> dict[str, Any]:
    """Login state with the stripped environment the run will use. Never holds the email."""
    global _auth_cache
    if not fresh and _auth_cache and time.monotonic() - _auth_cache[0] < AUTH_CACHE_SECONDS:
        return _auth_cache[1]
    status: dict[str, Any] = {"installed": False, "logged_in": False, "plan": "", "method": ""}
    claude = shutil.which("claude")
    if claude:
        status["installed"] = True
        try:
            done = subprocess.run(  # noqa: S603 (fixed arguments, no shell)
                [claude, "auth", "status", "--json"],
                env=build_env(),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            data = json.loads(done.stdout)
            status["logged_in"] = data.get("loggedIn") is True
            status["plan"] = str(data.get("subscriptionType") or "")
            status["method"] = str(data.get("authMethod") or "")
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
            pass
    _auth_cache = (time.monotonic(), status)
    return status


def preflight(eng: eng_mod.Engagement) -> list[str]:
    """Why a session must not start; empty means it may."""
    problems = []
    status = auth_status(fresh=True)
    if not status["installed"]:
        problems.append("Claude Code is not installed: `claude` is not on the PATH")
    elif not status["logged_in"]:
        problems.append("Claude Code is not logged in: run `claude auth login` in a terminal")
    try:
        check_policy(eng, claude_backend(eng))
    except (RunnerError, BackendError, SessionError) as exc:
        problems.append(str(exc))
    masked = eng.latest_masked()
    if masked is None:
        problems.append("no masked run yet: a scan must finish first")
    elif verify(masked, TokenMap.load(eng.path("vault") / "token_map.json")):
        problems.append("the masked copy failed verification: do not use agents")
    return problems


def pending_approvals(eng: eng_mod.Engagement) -> list[str]:
    """Triaged checks with no approve-or-reject decision yet."""
    approvals = load_approvals(eng)
    return sorted(
        p.stem for p in (eng.path("work") / "triage").glob("*.json") if p.stem not in approvals
    )


def phase_problem(eng: eng_mod.Engagement, phase: str) -> str | None:
    """The approval gate: findings are drafted only after the user decided every item."""
    if phase != "draft":
        return None
    try:
        pending = pending_approvals(eng)
        decided = load_approvals(eng)
    except ValueError:
        return "work/approvals.json is not valid: fix it before drafting"
    if pending:
        return f"{len(pending)} triage decision(s) still need your approval"
    if not any(a.status == "approved" for a in decided.values()):
        return "no triage decision is approved yet"
    return None


def expected_outputs(eng: eng_mod.Engagement, phase: str) -> list[str]:
    """The files the phase should leave behind, relative to the folder ([] if unknown).

    Drafting expects a finding only for an approved "confirm": approving a false positive
    or a needs-info decision means agreeing that no finding is written.
    """
    masked = eng.latest_masked()
    if masked is None:
        return []
    if phase == "analyse":
        rows = MaskedRun.load(masked).checks
        return [
            f"work/triage/{cid}.json"
            for cid, row in sorted(rows.items())
            if row.get("status") in TRIAGE_STATUSES and not row.get("fully_muted")
        ]
    if phase == "draft":
        return [
            f"report/findings/{cid}.json"
            for cid, a in sorted(load_approvals(eng).items())
            if a.status == "approved" and _is_confirm(eng, cid)
        ]
    return []


def _is_confirm(eng: eng_mod.Engagement, check_id: str) -> bool:
    path = eng.path("work") / "triage" / f"{check_id}.json"
    try:
        return Triage.model_validate_json(path.read_text(encoding="utf-8")).decision == "confirm"
    except (OSError, ValidationError):
        return False


def load_phases() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(
        (AGENTS_DIR / "gui_phases.yaml").read_text(encoding="utf-8")
    )
    return data


def phase_prompt(phase: str) -> str:
    conf = load_phases()
    if phase not in conf["phases"]:
        raise SessionError(f"unknown phase {phase!r}")
    return f"{conf['preamble']}\n\n{conf['phases'][phase]['prompt']}"


def message_prompt(eng: eng_mod.Engagement, message: str) -> str:
    """The user's reply to the agent. Refused if it holds what looks like a real identifier."""
    if not message.strip():
        raise SessionError("write a message first")
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    if text_problems(message, tokens):
        raise SessionError(
            "not sent: the message contains what looks like a real identifier. "
            "Use the masked tokens, such as S3-BUCKET-1"
        )
    conf = load_phases()
    return f"{conf['preamble']}\n\n{conf['message']}\n\n{message.strip()}"


def _session_path(eng: eng_mod.Engagement) -> Path:
    return eng.path("runs") / SESSION_FILE


def saved_session(eng: eng_mod.Engagement) -> str | None:
    try:
        data = json.loads(_session_path(eng).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    session = data.get("session_id") if isinstance(data, dict) else None
    return str(session) if session else None


def _save_session(eng: eng_mod.Engagement, session_id: str, phase: str) -> None:
    path = _session_path(eng)
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    path.write_text(
        json.dumps({"session_id": session_id, "phase": phase, "updated_at": stamp}) + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


def last_reply(eng: eng_mod.Engagement) -> str:
    path = eng.path("work") / REPLY_FILE
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def folder_names_client(eng: eng_mod.Engagement) -> bool:
    """Claude Code sends its working folder's path to Anthropic: does it name the client?"""
    folder = re.sub(r"[^a-z0-9]", "", eng.root.name.lower())
    words = re.findall(r"[a-z0-9]{3,}", eng.client.lower())
    return any(w in folder for w in words)


# --------------------------------------------------------------------- the stream


def _clean_text(text: str, root: Path) -> str:
    """Local paths out of anything stored or shown: they can name the client and the user."""
    text = text.replace(str(root), "<engagement>")
    real = os.path.realpath(root)
    if real != str(root):
        text = text.replace(real, "<engagement>")
    return text.replace(str(Path.home()), "<home>")


def _clean(value: Any, root: Path) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v, root) for k, v in value.items() if k not in TRANSCRIPT_DROP}
    if isinstance(value, list):
        return [_clean(v, root) for v in value]
    if isinstance(value, str):
        return _clean_text(value, root)
    if isinstance(value, float):
        return round(value, 3)
    return value


def transcript_record(event: dict[str, Any], root: Path) -> dict[str, Any]:
    """What is kept of one event. System events keep only what the audit needs."""
    if event.get("type") == "system":
        keep = ("type", "subtype", "model", "tools", "permissionMode", "mcp_servers",
                "hook_name", "hook_event", "exit_code", "outcome")  # fmt: skip
        event = {k: event[k] for k in keep if k in event}
    cleaned: dict[str, Any] = _clean(event, root)
    return cleaned


def _short_path(path: str, root: Path) -> str:
    return _clean_text(path, root).removeprefix("<engagement>/")


def describe_tool(block: dict[str, Any], root: Path) -> str:
    name = str(block.get("name", "?"))
    data = block.get("input") or {}
    if name == "Bash":
        detail = str(data.get("command", ""))
    elif name in ("Agent", "Task"):
        detail = " ".join(str(data[k]) for k in ("subagent_type", "description") if data.get(k))
    else:
        detail = _short_path(str(data.get("file_path") or data.get("path") or ""), root)
        if data.get("pattern"):
            detail = f"{data['pattern']} {detail}".strip()
    return " ".join(_clean_text(f"{name} {detail}", root).split())[:300]


def _blocks(event: dict[str, Any]) -> list[dict[str, Any]]:
    message = event.get("message")  # some system events carry a plain string here
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _result_text(block: dict[str, Any]) -> str:
    content = block.get("content")
    if isinstance(content, list):
        content = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
    return " ".join(str(content or "").split())


@dataclass
class SessionResult:
    status: str  # done | failed | stopped | limit
    message: str = ""
    reply: str = ""
    session_id: str | None = None
    model: str = ""
    turns: int | None = None
    written: set[str] = field(default_factory=set)
    resume_failed: bool = False


class ClaudeSession:
    """One ``claude -p`` process. ``run`` blocks; ``stop`` may be called from another thread."""

    def __init__(
        self,
        eng: eng_mod.Engagement,
        prompt: str,
        phase: str,
        resume: str | None = None,
        on_line: Callable[[str], None] | None = None,
        on_written: Callable[[int], None] | None = None,
    ) -> None:
        self.eng = eng
        self.prompt = prompt
        self.phase = phase
        self.resume = resume
        self.on_line = on_line or (lambda _line: None)
        self.on_written = on_written or (lambda _count: None)
        self.proc: subprocess.Popen[str] | None = None
        self.stopped = False
        self.abort_reason: str | None = None
        self.init_seen = False
        self.hook_seen = False
        self.guarded_calls: set[str] = set()
        self.other_output: list[str] = []
        self.result = SessionResult(status="failed")
        self._lock = threading.Lock()

    # -- process control

    def _signal(self, sig: signal.Signals) -> None:
        with self._lock:
            if self.proc is not None and self.proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, sig)

    def _terminate(self) -> None:
        """SIGTERM to the whole process group (subagents too), SIGKILL if it stays."""
        self._signal(signal.SIGTERM)
        killer = threading.Timer(STOP_GRACE_SECONDS, self._signal, args=(signal.SIGKILL,))
        killer.daemon = True
        killer.start()

    def stop(self) -> None:
        self.stopped = True
        self._terminate()

    def _abort(self, reason: str) -> None:
        if self.abort_reason is None:
            self.abort_reason = reason
            self.on_line(f"STOPPED FOR SAFETY: {reason}")
            self._terminate()

    # -- events

    def _on_system(self, event: dict[str, Any]) -> None:
        if event.get("subtype") == "init":
            self.init_seen = True
            self.result.model = str(event.get("model") or "")
            problems = init_problems(event, self.eng.root)
            if problems:
                self._abort("; ".join(problems))
                return
            session = event.get("session_id")
            if session:
                self.result.session_id = str(session)
                _save_session(self.eng, str(session), self.phase)
        elif str(event.get("subtype", "")).startswith("hook") and "PreToolUse" in str(
            event.get("hook_name") or event.get("hook_event") or ""
        ):
            self.hook_seen = True

    def _on_assistant(self, event: dict[str, Any]) -> None:
        main_thread = not event.get("parent_tool_use_id")
        for block in _blocks(event):
            if block.get("type") == "text" and main_thread:
                text = _clean_text(str(block.get("text", "")), self.eng.root).strip()
                if text:
                    self.on_line(text)
            elif block.get("type") == "tool_use":
                self.on_line(
                    ("  " if not main_thread else "") + describe_tool(block, self.eng.root)
                )
                if main_thread and block.get("name") in GUARDED_TOOLS:
                    self.guarded_calls.add(str(block.get("id")))
                self._note_output(block)

    def _note_output(self, block: dict[str, Any]) -> None:
        if block.get("name") not in ("Write", "Edit"):
            return
        path = _short_path(str((block.get("input") or {}).get("file_path") or ""), self.eng.root)
        if path.startswith(("work/triage/", "report/findings/")):
            self.result.written.add(path)
            self.on_written(len(self.result.written))

    def _on_user(self, event: dict[str, Any]) -> None:
        for block in _blocks(event):
            if block.get("type") != "tool_result":
                continue
            if block.get("is_error"):
                text = _clean_text(_result_text(block), self.eng.root)[:300]
                self.on_line(f"  refused or failed: {text}")
            elif str(block.get("tool_use_id")) in self.guarded_calls and not self.hook_seen:
                # Hook events cover the lead's own calls. One tool ran without the guard.
                self._abort("a tool ran and the guard hook did not fire")

    def _on_result(self, event: dict[str, Any]) -> None:
        text = _clean_text(str(event.get("result") or ""), self.eng.root).strip()
        self.result.turns = event.get("num_turns")
        if event.get("session_id"):
            self.result.session_id = str(event["session_id"])
        if not event.get("is_error") and event.get("subtype") == "success":
            self.result.status = "done"
            self.result.reply = text
        elif event.get("api_error_status") == 429 or LIMIT_RE.search(text):
            self.result.status = "limit"
            self.result.message = (
                "Claude usage limit reached. Nothing is lost: use Continue once it resets."
            )
        else:
            self.result.status = "failed"
            self.result.message = text[:300] or f"the run ended with {event.get('subtype')}"
            self.result.resume_failed = bool(self.resume and MISSING_SESSION_RE.search(text))

    def _on_event(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if not self.init_seen and kind in ("assistant", "user"):
            self._abort("the session started no init report, so its limits are unknown")
        if kind == "system":
            self._on_system(event)
        elif kind == "assistant":
            self._on_assistant(event)
        elif kind == "user":
            self._on_user(event)
        elif kind == "result":
            self._on_result(event)

    # -- running

    def _finish(self, code: int) -> SessionResult:
        result = self.result
        if self.abort_reason:
            result.status, result.message = "failed", f"Stopped for safety: {self.abort_reason}"
            result.resume_failed = False
        elif self.stopped:
            result.status, result.message = "stopped", "Stopped by you."
            result.resume_failed = False
        elif code != 0 and result.status == "done":
            result.status, result.message = "failed", f"Claude Code exited with code {code}"
        elif not self.init_seen and result.status == "failed":
            detail = " ".join(self.other_output[-3:])[:300]
            result.message = result.message or detail or f"Claude Code exited with code {code}"
            result.resume_failed = result.resume_failed or bool(self.resume)
        elif not result.message and result.status == "failed":
            result.message = f"Claude Code exited with code {code} and no result"
        if result.reply:
            path = self.eng.path("work") / REPLY_FILE
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(result.reply + "\n", encoding="utf-8")
        return result

    def _audit(self, started: str, result: SessionResult, cfg: BackendConfig) -> None:
        record = {
            "started_at": started,
            "finished_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stage": self.phase,
            "backend": cfg.name,
            "type": cfg.type,
            "model": result.model,
            "data_location": cfg.data_location,
            "status": result.status,
            "items": len(result.written),
            "succeeded": len(result.written),
            "failed": [],
            "turns": result.turns,
            "resumed": bool(self.resume),
            "tool_version": tool_version(),
            "git_commit": git_commit(),
            "spec_sha256": spec_sha256(),
        }
        with (self.eng.path("work") / "ai_runs.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")

    def run(self) -> SessionResult:
        claude = shutil.which("claude")
        if not claude:
            raise SessionError("Claude Code is not installed: `claude` is not on the PATH")
        cfg = claude_backend(self.eng)
        started = now().strftime("%Y-%m-%dT%H:%M:%SZ")
        stamp = now().strftime("%Y%m%dT%H%M%SZ")
        folder = self.eng.path("work") / "transcripts"
        folder.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self.proc = subprocess.Popen(  # noqa: S603 (fixed arguments, no shell)
                build_args(claude, cfg.model, self.resume),
                cwd=self.eng.root,
                env=build_env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,  # its own process group, for stop
            )
        proc = self.proc
        if proc.stdin is None or proc.stdout is None:
            raise SessionError("could not connect to the Claude Code process")
        try:
            proc.stdin.write(self.prompt)
            proc.stdin.close()
        except OSError:
            pass  # it exited early: the output below says why
        with (folder / f"agent-{self.phase}-{stamp}.jsonl").open("a", encoding="utf-8") as log:
            for line in proc.stdout:
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError
                except ValueError:
                    if line.strip():
                        self.other_output.append(_clean_text(line.strip(), self.eng.root))
                    continue
                log.write(json.dumps(transcript_record(event, self.eng.root)) + "\n")
                log.flush()
                self._on_event(event)
        result = self._finish(proc.wait())
        self._audit(started, result, cfg)
        return result
