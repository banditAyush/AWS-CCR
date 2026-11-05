"""Headless Claude Code for the web UI, against a fake `claude` executable (D-096)."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from awsccr import engagement
from awsccr.agents import claude_session as cs
from awsccr.privacy.mask import verify
from awsccr.privacy.tokens import TokenMap
from tests.agents.test_runner import eng as eng  # fixture re-export

SESSION = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def init(eng: engagement.Engagement, **over: Any) -> dict[str, Any]:
    return {
        "type": "system", "subtype": "init", "session_id": SESSION, "cwd": str(eng.root),
        "model": "fake-model", "permissionMode": "dontAsk", "mcp_servers": [],
        "tools": list(cs.ALLOWED_TOOLS),
    } | over  # fmt: skip


HOOK = {"type": "system", "subtype": "hook_started", "hook_name": "PreToolUse:Bash"}


def tool_use(
    name: str, input_: dict[str, Any], id_: str = "toolu_1", **over: Any
) -> dict[str, Any]:
    content = [{"type": "tool_use", "id": id_, "name": name, "input": input_}]
    return {"type": "assistant", "message": {"content": content}} | over


def tool_result(id_: str = "toolu_1", is_error: bool = False, text: str = "ok") -> dict[str, Any]:
    content = [{"type": "tool_result", "tool_use_id": id_, "is_error": is_error, "content": text}]
    return {"type": "user", "message": {"content": content}}


def success(text: str = "All done.") -> dict[str, Any]:
    return {"type": "result", "subtype": "success", "is_error": False, "result": text,
            "session_id": SESSION, "num_turns": 3, "total_cost_usd": 0.123456789012}  # fmt: skip


@pytest.fixture(autouse=True)
def vault(eng: engagement.Engagement) -> None:
    tokens = TokenMap()
    tokens.token("acme-prod-logs", "s3-bucket")
    tokens.save(eng.path("vault") / "token_map.json")


class Fake:
    """Puts a scripted `claude` on the PATH that records its args, env and stdin."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.dir = tmp_path / "bin"
        self.dir.mkdir()
        self.record = tmp_path / "record.json"
        monkeypatch.setenv("PATH", f"{self.dir}{os.pathsep}{os.environ['PATH']}")
        cs._auth_cache = None

    def script(
        self, *events: Any, code: int = 0, hang: bool = False, auth: dict[str, Any] | None = None
    ) -> None:
        lines = [e if isinstance(e, str) else json.dumps(e) for e in events]
        source = f"""#!{sys.executable}
import json, os, sys, time
args = sys.argv[1:]
if args[:2] == ["auth", "status"]:
    print(json.dumps({auth if auth is not None else {"loggedIn": True}!r}))
    sys.exit(0)
stdin = sys.stdin.read()
with open({str(self.record)!r}, "w") as fh:
    json.dump({{"args": args, "env": dict(os.environ), "stdin": stdin, "cwd": os.getcwd(),
                "pgid": os.getpgid(0), "pid": os.getpid()}}, fh)
for line in {lines!r}:
    print(line, flush=True)
if {hang!r}:
    time.sleep(60)
sys.exit({code})
"""
        path = self.dir / "claude"
        path.write_text(source)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    @property
    def seen(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.record.read_text())
        return data


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fake:
    return Fake(tmp_path, monkeypatch)


def run(
    eng: engagement.Engagement, resume: str | None = None
) -> tuple[cs.SessionResult, list[str]]:
    lines: list[str] = []
    session = cs.ClaudeSession(eng, "the prompt", "analyse", resume, on_line=lines.append)
    return session.run(), lines


def test_arguments_and_environment_are_locked_down(
    eng: engagement.Engagement, fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "AWS_PROFILE"):
        monkeypatch.setenv(name, "must-not-pass")
    monkeypatch.setenv("LC_ALL", "C.UTF-8")
    fake.script(init(eng), success())
    result, _ = run(eng)
    assert result.status == "done"
    seen = fake.seen
    args = seen["args"]
    assert args[0] == "-p" and seen["stdin"] == "the prompt"
    assert seen["cwd"] == os.path.realpath(eng.root)
    pairs = dict(pairwise(args))
    assert pairs["--setting-sources"] == "project"
    assert pairs["--permission-mode"] == "dontAsk" and pairs["--permission-prompts"] == "none"
    assert pairs["--mcp-config"] == '{"mcpServers":{}}' and "--strict-mcp-config" in args
    assert pairs["--tools"] == "Agent,Bash,Read,Grep,Glob,Write,Edit"
    # The rendered allow and deny rules are repeated: -p ignores an untrusted folder's allows.
    allow = args[args.index("--allowedTools") + 1 : args.index("--disallowedTools")]
    deny = args[args.index("--disallowedTools") + 1 :]
    assert {"Agent", "Bash(./ccr *)", "Edit(/work/**)", "Read(/masked/**)"} <= set(allow)
    assert {"Bash(./ccr rerun *)", "WebFetch", "Bash(curl *)", "Read(/vault/**)"} <= set(deny)
    assert "--resume" not in args and "--dangerously-skip-permissions" not in args
    env = seen["env"]
    assert not {
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "AWS_PROFILE",
    } & set(env)
    assert env["LC_ALL"] == "C.UTF-8" and env["DISABLE_TELEMETRY"] == "1"
    assert env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"


def test_init_accepts_the_name_claude_code_reports_for_agent(
    eng: engagement.Engagement,
) -> None:
    tools = ["Task", "Bash", "Edit", "Glob", "Grep", "Read", "Write"]
    assert cs.init_problems(init(eng, tools=tools), eng.root) == []


def test_system_event_with_a_string_message_is_harmless(
    eng: engagement.Engagement, fake: Fake
) -> None:
    denied = {"type": "system", "subtype": "permission_denied", "message": "no"}
    fake.script(init(eng), denied, {"type": "user", "message": "text"}, success())
    assert run(eng)[0].status == "done"


def test_runs_in_its_own_process_group(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), success())
    run(eng)
    assert fake.seen["pgid"] == fake.seen["pid"]


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({"tools": [*cs.ALLOWED_TOOLS, "WebFetch"]}, "unexpected tools available: WebFetch"),
        ({"tools": []}, "did not report its tools"),
        ({"mcp_servers": [{"name": "gmail", "status": "connected"}]}, "MCP servers"),
        ({"permissionMode": "bypassPermissions"}, "bypassPermissions"),
        ({"cwd": "/tmp"}, "not in the engagement folder"),
    ],
)
def test_bad_session_is_stopped_before_any_work(
    eng: engagement.Engagement, fake: Fake, over: dict[str, Any], expected: str
) -> None:
    fake.script(init(eng, **over), hang=True)
    started = time.monotonic()
    result, lines = run(eng)
    assert result.status == "failed" and expected in result.message
    assert any("STOPPED FOR SAFETY" in x for x in lines)
    assert time.monotonic() - started < 20  # killed, not waited for
    assert cs.saved_session(eng) is None  # a refused session is never resumed


def test_stops_when_the_guard_hook_did_not_fire(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), tool_use("Bash", {"command": "./ccr status"}), tool_result(), hang=True)
    result, _ = run(eng)
    assert result.status == "failed" and "guard hook did not fire" in result.message


def test_hook_event_lets_the_run_continue(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(
        init(eng), tool_use("Bash", {"command": "./ccr status"}), HOOK, tool_result(), success()
    )
    result, lines = run(eng)
    assert result.status == "done" and "Bash ./ccr status" in lines


def test_refused_call_or_subagent_call_is_not_treated_as_a_missing_hook(
    eng: engagement.Engagement, fake: Fake
) -> None:
    fake.script(
        init(eng),
        tool_use("Read", {"file_path": str(eng.root / "vault/token_map.json")}),
        tool_result(is_error=True, text="Permission denied"),
        tool_use("Agent", {"subagent_type": "ccr-analyst", "description": "S3"}, id_="a"),
        tool_use("Bash", {"command": "./ccr show S3-03"}, id_="b", parent_tool_use_id="a"),
        tool_result("b"),
        success(),
    )
    result, lines = run(eng)
    assert result.status == "done"
    assert "Read <engagement>/vault/token_map.json" not in lines  # shown relative
    assert "Read vault/token_map.json" in lines
    assert any("refused or failed: Permission denied" in x for x in lines)


def test_no_init_report_is_refused(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(tool_use("Bash", {"command": "./ccr status"}), hang=True)
    result, _ = run(eng)
    assert result.status == "failed" and "no init report" in result.message


def test_stop_kills_the_process_group(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), hang=True)
    session = cs.ClaudeSession(eng, "p", "analyse")
    import threading

    results: list[cs.SessionResult] = []
    thread = threading.Thread(target=lambda: results.append(session.run()))
    thread.start()
    for _ in range(200):
        if session.init_seen:
            break
        time.sleep(0.05)
    assert session.init_seen
    session.stop()
    thread.join(15)
    assert not thread.is_alive()
    assert results[0].status == "stopped"
    assert session.proc is not None and session.proc.poll() is not None


def test_session_is_saved_privately_and_resumed(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), success())
    run(eng)
    assert cs.saved_session(eng) == SESSION
    path = eng.path("runs") / cs.SESSION_FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    run(eng, resume=SESSION)
    args = fake.seen["args"]
    assert args[args.index("--resume") + 1] == SESSION


def test_missing_session_asks_for_a_fresh_start(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script("No conversation found with session ID", code=1)
    result, _ = run(eng, resume=SESSION)
    assert result.status == "failed" and result.resume_failed
    fake.script(init(eng), {"type": "result", "subtype": "error_during_execution", "is_error": True,
                            "result": "No conversation found"})  # fmt: skip
    result, _ = run(eng, resume=SESSION)
    assert result.resume_failed


def test_usage_limit_gets_a_plain_message(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), {"type": "result", "subtype": "success", "is_error": True,
                            "result": "Claude usage limit reached, resets at 5pm"})  # fmt: skip
    result, _ = run(eng)
    assert result.status == "limit" and "Nothing is lost" in result.message


def test_crash_without_a_result_is_a_failure(eng: engagement.Engagement, fake: Fake) -> None:
    fake.script(init(eng), code=3)
    result, _ = run(eng)
    assert result.status == "failed" and "code 3" in result.message


def test_transcript_and_reply_pass_the_leak_check(eng: engagement.Engagement, fake: Fake) -> None:
    """Claude's own IDs and cost figures must not block export; real values must still."""
    fake.script(
        init(eng),
        {"type": "system", "subtype": "hook_started", "hook_name": "PreToolUse:Write",
         "session_id": SESSION, "uuid": SESSION},
        tool_use("Write", {"file_path": str(eng.root / "work/triage/S3-03.json"), "content": "{}"}),
        tool_result(text=f"wrote {eng.root}/work/triage/S3-03.json"),
        success(f"Summary. Files are in {eng.root}/work."),
    )  # fmt: skip
    result, _ = run(eng)
    assert result.status == "done" and result.written == {"work/triage/S3-03.json"}
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    assert verify(eng.path("work"), tokens) == []
    text = next((eng.path("work") / "transcripts").glob("agent-analyse-*.jsonl")).read_text()
    assert SESSION not in text and str(eng.root) not in text and "<engagement>" in text
    assert str(eng.root) not in cs.last_reply(eng) and "Summary." in cs.last_reply(eng)
    record = json.loads((eng.path("work") / "ai_runs.jsonl").read_text().splitlines()[-1])
    assert record["type"] == "claude_code" and record["model"] == "fake-model"
    assert record["status"] == "done" and record["items"] == 1 and record["spec_sha256"]
    # A real value in the transcript is still caught.
    (eng.path("work") / "transcripts" / "x.jsonl").write_text('{"a": "acme-prod-logs"}')
    assert verify(eng.path("work"), tokens)


def test_preflight(eng: engagement.Engagement, fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.script(auth={"loggedIn": False})
    problems = " ".join(cs.preflight(eng))
    assert "not logged in" in problems and "not allowed" in problems
    fake.script(auth={"loggedIn": True, "subscriptionType": "pro", "email": "a@example.com"})
    eng.save_meta(allowed_cloud_backends=["claude-code"])
    assert cs.preflight(eng) == []
    assert "email" not in str(cs.auth_status()) and cs.auth_status()["plan"] == "pro"
    monkeypatch.setenv("PATH", str(fake.dir.parent / "nowhere"))
    assert "not installed" in " ".join(cs.preflight(eng))


def test_preflight_refuses_a_masked_copy_that_fails_verification(
    eng: engagement.Engagement, fake: Fake
) -> None:
    fake.script(auth={"loggedIn": True})
    eng.save_meta(allowed_cloud_backends=["claude-code"])
    (eng.latest_masked() / "leak.csv").write_text("acme-prod-logs\n")  # type: ignore[operator]
    assert "failed verification" in " ".join(cs.preflight(eng))


def test_gate_refuses_drafting_until_every_item_is_decided(eng: engagement.Engagement) -> None:
    assert "no triage decision" in str(cs.phase_problem(eng, "draft"))
    folder = eng.path("work") / "triage"
    folder.mkdir(exist_ok=True)
    (folder / "S3-03.json").write_text("{}")
    (folder / "IAM-07.json").write_text("{}")
    approvals = eng.path("work") / "approvals.json"
    approvals.write_text(json.dumps({"S3-03": {"status": "approved"}}))
    assert "1 triage decision" in str(cs.phase_problem(eng, "draft"))
    approvals.write_text(
        json.dumps({"S3-03": {"status": "rejected"}, "IAM-07": {"status": "rejected"}})
    )
    assert "no triage decision" in str(cs.phase_problem(eng, "draft"))
    approvals.write_text(
        json.dumps({"S3-03": {"status": "approved"}, "IAM-07": {"status": "rejected"}})
    )
    assert cs.phase_problem(eng, "draft") is None
    assert cs.phase_problem(eng, "analyse") is None
    approvals.write_text("not json")
    assert "not valid" in str(cs.phase_problem(eng, "draft"))


@pytest.mark.parametrize("text", ["check acme-prod-logs", "account 123456789012", "a@example.com"])
def test_replies_with_real_values_are_refused(eng: engagement.Engagement, text: str) -> None:
    with pytest.raises(cs.SessionError, match="real identifier"):
        cs.message_prompt(eng, text)


def test_replies_and_phases_build_prompts(eng: engagement.Engagement) -> None:
    assert "S3-BUCKET-1 is a false positive" in cs.message_prompt(
        eng, "S3-BUCKET-1 is a false positive"
    )
    with pytest.raises(cs.SessionError):
        cs.message_prompt(eng, "   ")
    for phase in ("analyse", "draft", "continue"):
        assert "without a terminal" in cs.phase_prompt(phase)
    with pytest.raises(cs.SessionError):
        cs.phase_prompt("other")


def test_folder_name_warning(tmp_path: Path) -> None:
    named = engagement.create(tmp_path / "acme-2026", "Acme Corp")
    neutral = engagement.create(tmp_path / "eng-7", "Acme Corp")
    assert cs.folder_names_client(named) and not cs.folder_names_client(neutral)
