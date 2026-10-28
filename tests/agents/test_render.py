"""Agent team rendering and the PreToolUse guard (D-061)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from awsccr import cli, engagement
from awsccr.agents.render import render, roles


def files(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and (p.name in ("CLAUDE.md", "ccr") or ".claude" in p.parts)
    }


@pytest.fixture
def eng(tmp_path: Path) -> engagement.Engagement:
    e = engagement.create(tmp_path / "acme", "Acme Corp")
    render(e)
    return e


def test_rendering_is_identical_across_engagements_and_idempotent(
    eng: engagement.Engagement, tmp_path: Path
) -> None:
    other = engagement.create(tmp_path / "globex", "Globex Inc")
    render(other)
    first = files(eng.root)
    assert first == files(other.root)  # nothing client-specific is rendered
    render(eng)
    assert files(eng.root) == first
    assert "Acme" not in "".join(v.decode() for v in first.values())


def test_subagents_and_schemas(eng: engagement.Engagement) -> None:
    for role in roles():
        text = (eng.root / ".claude" / "agents" / f"ccr-{role.name}.md").read_text()
        front = yaml.safe_load(text.split("---")[1])
        assert front["name"] == f"ccr-{role.name}" and front["description"]
        assert "Bash" in front["tools"] and front["model"]
        assert "## Do not" in text and "./ccr" in text
    for name in ("triage", "finding", "qa"):
        schema = json.loads((eng.root / ".claude" / "schemas" / f"{name}.schema.json").read_text())
        assert schema["type"] == "object"
    claude_md = (eng.root / "CLAUDE.md").read_text()
    assert "Gate: approval" in claude_md and "ccr-analyst" in claude_md


def test_settings_guardrails(eng: engagement.Engagement) -> None:
    settings = json.loads((eng.root / ".claude" / "settings.json").read_text())
    perms = settings["permissions"]
    assert "Bash(./ccr *)" in perms["allow"]
    for rule in ("Read(/runs/**)", "Read(/vault/**)", "Bash(aws *)", "WebFetch", "Read(~/.aws/**)"):
        assert rule in perms["deny"]
    assert settings["env"]["DISABLE_TELEMETRY"] == "1"
    assert settings["hooks"]["PreToolUse"][0]["hooks"][0]["args"][0].endswith("guard.py")


def guard(eng: engagement.Engagement, tool: str, **tool_input: Any) -> int:
    event = json.dumps({"tool_name": tool, "tool_input": tool_input})
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(eng.root / ".claude" / "hooks" / "guard.py")],
        input=event, text=True, capture_output=True,
        env={**os.environ, "CLAUDE_PROJECT_DIR": str(eng.root)}, check=False,
    )  # fmt: skip
    return proc.returncode


@pytest.mark.parametrize(
    ("tool", "tool_input", "allowed"),
    [
        ("Bash", {"command": "./ccr status"}, True),
        ("Bash", {"command": "./ccr show S3-01 --all"}, True),
        ("Bash", {"command": "aws s3 ls"}, False),
        ("Bash", {"command": "./ccr status; rm -rf ~"}, False),
        ("Bash", {"command": "./ccr status && cat vault/token_map.json"}, False),
        ("Bash", {"command": "./ccr $(cat vault/token_map.json)"}, False),
        ("Bash", {"command": "cat runs/x"}, False),
        ("Write", {"file_path": "work/triage/S3-01.json"}, True),
        ("Write", {"file_path": "report/findings/S3-01.json"}, True),
        ("Write", {"file_path": "runs/x.json"}, False),
        ("Edit", {"file_path": "work/../vault/token_map.json"}, False),
        ("Write", {"file_path": "/tmp/elsewhere.txt"}, False),
        ("Read", {"file_path": "masked/20260101T000000Z/summary.json"}, True),
        ("Read", {"file_path": "runs/Acme/x/summary.json"}, False),
        ("Read", {"file_path": "vault/token_map.json"}, False),
        ("Read", {"file_path": "engagement.yaml"}, False),
        ("Read", {"file_path": "~/.aws/credentials"}, False),
        ("Grep", {"pattern": "x", "path": "."}, False),
        ("Grep", {"pattern": "x", "path": "masked"}, True),
        ("Glob", {"pattern": "**/*.json"}, False),
    ],
)
def test_guard(
    eng: engagement.Engagement, tool: str, tool_input: dict[str, Any], allowed: bool
) -> None:
    assert (guard(eng, tool, **tool_input) == 0) is allowed


def test_guard_blocks_symlink_escape(eng: engagement.Engagement) -> None:
    (eng.path("work") / "link").symlink_to(eng.path("vault"))
    assert guard(eng, "Write", file_path="work/link/token_map.json") == 2
    assert guard(eng, "Read", file_path="work/link/token_map.json") == 2


def test_cli_init(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    e = engagement.create(tmp_path / "e", "Acme")
    assert cli.main(["agent", "--engagement", str(e.root), "init"]) == 0
    assert (e.root / ".claude" / "manifest.json").is_file()
    assert "claude" in capsys.readouterr().out
