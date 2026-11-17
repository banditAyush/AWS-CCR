"""Render the agent team into an engagement folder (D-061).

`awsccr agent init` writes the same files, byte for byte, into every engagement: Claude Code
subagents from ``agents/roles/*.yaml``, ``CLAUDE.md`` from ``agents/RUNBOOK.md``, guardrail
settings with a PreToolUse hook, the output JSON schemas, a local ``./ccr`` and a manifest
of hashes. Nothing engagement-specific is written, so rendering is reproducible.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from awsccr import engagement as eng_mod
from awsccr.agents.schemas import SCHEMAS
from awsccr.core.catalog import REPO_ROOT
from awsccr.core.provenance import git_commit, tool_version

AGENTS_DIR = REPO_ROOT / "agents"
ROLES_DIR = AGENTS_DIR / "roles"
CLAUDE_ENV = {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_FEEDBACK_COMMAND": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
}
PRIVATE = ["/runs/**", "/vault/**", "/exports/**", "/secrets/**", "/engagement.yaml"]


@dataclass(frozen=True)
class Role:
    name: str
    title: str
    description: str
    model: str
    tools: list[str]
    purpose: str
    inputs: list[str]
    outputs: list[str]
    dos: list[str]
    donts: list[str]
    gate: str

    @classmethod
    def load(cls, path: Path) -> Role:
        data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
        return cls(**{k: data[k] for k in cls.__dataclass_fields__})

    def instructions(self) -> str:
        """The role prompt shared by Claude Code subagents and other model backends."""
        lines = [f"# {self.title}", "", self.purpose.strip(), "", "## Inputs"]
        lines += [f"- {i}" for i in self.inputs]
        lines += ["", "## Outputs"] + [f"- {o}" for o in self.outputs]
        lines += ["", "## Do"] + [f"- {d}" for d in self.dos]
        lines += ["", "## Do not"] + [f"- {d}" for d in self.donts]
        lines += ["", "## Approval gate", self.gate.strip(), ""]
        return "\n".join(lines)


def roles() -> list[Role]:
    return [Role.load(p) for p in sorted(ROLES_DIR.glob("*.yaml"))]


# --------------------------------------------------------------------- file builders


def subagent_file(role: Role) -> str:
    front = {
        "name": f"ccr-{role.name}",
        "description": " ".join(role.description.split()),
        "tools": ", ".join(role.tools),
        "model": role.model,
    }
    return (
        "---\n"
        + yaml.safe_dump(front, sort_keys=False, width=1000)
        + "---\n\n"
        + (
            role.instructions()
            + "\nFollow the shared rules in CLAUDE.md. Use only ./ccr for commands.\n"
        )
    )


def claude_md() -> str:
    runbook = (AGENTS_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    team = "\n".join(f"- `ccr-{r.name}`: {' '.join(r.description.split())}" for r in roles())
    return f"{runbook.rstrip()}\n\n## Subagents\n{team}\n"


def settings() -> dict[str, Any]:
    guard = ["${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.py"]
    hook = {"type": "command", "command": sys.executable, "args": guard, "timeout": 10}
    return {
        "permissions": {
            "allow": [
                "Bash(./ccr *)",
                "Read(/masked/**)",
                "Read(/work/**)",
                "Read(/report/**)",
                "Read(/.claude/**)",
                "Read(/CLAUDE.md)",
                "Edit(/work/**)",
                "Edit(/report/**)",
            ],
            "deny": [
                "WebFetch",
                "WebSearch",
                "Bash(aws *)",
                "Bash(curl *)",
                "Bash(wget *)",
                "Bash(pip *)",
                "Bash(python *)",
                "Bash(python3 *)",
                *[f"Read({p})" for p in PRIVATE],
                *[
                    f"Edit({p})"
                    for p in [
                        *PRIVATE,
                        "/masked/**",
                        "/.claude/**",
                        "/checks.yaml",
                        "/backends.yaml",
                    ]
                ],
                "Read(~/.aws/**)",
            ],
            "disableBypassPermissionsMode": "disable",
        },
        "env": CLAUDE_ENV,
        "cleanupPeriodDays": 7,
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash|Read|Grep|Glob|Write|Edit|NotebookEdit", "hooks": [hook]}
            ]
        },
    }


GUARD = '''#!/usr/bin/env python3
"""PreToolUse guard for an aws-ccr engagement (rendered by `awsccr agent init`, D-061).

Blocks (exit 2) any shell command other than a single ./ccr command, any file write
outside work/ and report/, and any read or search outside masked/, work/, report/ and
.claude/ (so raw data, the token vault and credentials are never reachable).
"""
import json
import os
import re
import sys

ROOT = os.path.realpath(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
WRITABLE = ("work", "report")
PRIVATE = ("runs", "vault", "exports", "secrets", "engagement.yaml")
READABLE = ("masked", "work", "report", ".claude", "CLAUDE.md")
CCR = re.compile(r"^\\./ccr(?: [A-Za-z0-9 ._,:=/@+-]*)?$")


def block(reason):
    print("aws-ccr guard: " + reason, file=sys.stderr)
    sys.exit(2)


def inside(path, names):
    real = os.path.realpath(os.path.join(ROOT, os.path.expanduser(path)))
    return any(real == os.path.join(ROOT, n) or real.startswith(os.path.join(ROOT, n) + os.sep)
               for n in names)


def main():
    event = json.load(sys.stdin)
    tool = event.get("tool_name", "")
    data = event.get("tool_input") or {}
    if tool == "Bash":
        command = " ".join(str(data.get("command", "")).split())
        if not CCR.match(command):
            block("only single ./ccr commands are allowed here")
    elif tool in ("Write", "Edit", "NotebookEdit"):
        path = data.get("file_path") or data.get("notebook_path") or ""
        if not inside(path, WRITABLE):
            block("agents may write only under work/ and report/")
    elif tool in ("Read", "Grep", "Glob"):
        path = data.get("file_path") or data.get("path") or "."
        if inside(path, PRIVATE) or not inside(path, READABLE):
            block("read or search only inside masked/, work/, report/ and .claude/")
    sys.exit(0)


main()
'''


def ccr_script() -> str:
    awsccr = Path(sys.executable).with_name("awsccr")
    return (
        "#!/usr/bin/env sh\n"
        "# Agent commands for this engagement (masked data only); see `awsccr agent init`.\n"
        f'exec "{awsccr}" agent --engagement "$(cd "$(dirname "$0")" && pwd)" "$@"\n'
    )


def rendered_files() -> dict[str, str]:
    files = {
        "CLAUDE.md": claude_md(),
        "ccr": ccr_script(),
        ".claude/settings.json": json.dumps(settings(), indent=2) + "\n",
        ".claude/hooks/guard.py": GUARD,
    }
    for role in roles():
        files[f".claude/agents/ccr-{role.name}.md"] = subagent_file(role)
    for name, model in SCHEMAS.items():
        schema = model.model_json_schema()
        files[f".claude/schemas/{name}.schema.json"] = json.dumps(schema, indent=2) + "\n"
    return files


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def spec_sha256() -> str:
    """Hash of the versioned agent specs (roles, runbook, backend template)."""
    return _sha(
        "".join(p.read_text(encoding="utf-8") for p in sorted(AGENTS_DIR.rglob("*")) if p.is_file())
    )


def render(eng: eng_mod.Engagement) -> list[str]:
    """Write the agent files into an engagement; returns their relative paths."""
    files = rendered_files()
    manifest = {
        "tool_version": tool_version(),
        "git_commit": git_commit(),
        "spec_sha256": spec_sha256(),
        "files": {path: _sha(text) for path, text in sorted(files.items())},
    }
    files[".claude/manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    for rel, text in files.items():
        target = eng.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    for executable in ("ccr", ".claude/hooks/guard.py"):
        os.chmod(eng.root / executable, 0o700)  # owner-only executables
    return sorted(files)
