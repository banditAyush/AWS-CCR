"""Proof-of-concept evidence: run each finding's read-only commands and keep the output (D-065).

Run by the user (UI "Capture evidence" or ``awsccr evidence``), never by agents. For every
step command of every finding in ``report/findings/``:

- tokens are replaced with real identifiers and ``--profile`` is dropped;
- the command must pass the read-only rule and the deny-list (no secret or data reads),
  and is run as the AWS CLI without a shell;
- credentials are passed only as environment variables from the confirmed session, with
  the CLI's config and credential files pointed at an empty file, so no other profile
  can be picked up;
- output is redacted (sensitive keys, Lambda environment values, user data, known secret
  patterns) and trimmed for the report; the full redacted output is kept next to it.

Evidence holds real identifiers, so it lives in ``runs/evidence/<UTC>/`` (owner-only, never
masked, unreachable for agents) and appears only in the real-identifier view and exports.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shlex
import subprocess
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from awsccr import engagement as eng_mod
from awsccr.agents import workfiles
from awsccr.agents.report import StepOutput
from awsccr.agents.repro import normalize_cli
from awsccr.agents.schemas import Finding
from awsccr.agents.validate import command_problem
from awsccr.core.clock import now
from awsccr.core.redact import MASK, SENSITIVE_KEY, scrub_text
from awsccr.privacy.tokens import TokenMap

EVIDENCE_DIR = "evidence"  # under runs/
REPORT_LINES = 40
TIMEOUT_S = 60
PROFILE_RE = re.compile(r"\s--profile\s+\S+")
UNFILLED_RE = re.compile(r"\{[a-z0-9_]+\??\}")
# Read-only commands that would still put secret values or data content in the evidence.
DENY_RE = re.compile(
    r"^aws\s+(?:secretsmanager\s+get-secret-value|ssm\s+get-parameter|s3api\s+get-object"
    r"|lambda\s+get-function(?:\s|$)|ec2\s+get-password-data|ecr\s+get-(?:login|authorization)"
    r"|sts\s+get-(?:session|federation)-token|ecr-public\s+get-(?:login|authorization))"
    r"|--with-decryption"
)
# Key names that match SENSITIVE_KEY but describe settings, not secret values.
SETTING_KEY = re.compile(
    r"(LastUsed|Date|Time|Enabled|Required|Status|Type|Strategy|Id|Ids|Arn|Policy|Age|Length"
    r"|Reuse|Present|Count|Mode|State|Configuration|Config|Name)$"
)
SECRET_CONTAINERS = {"Variables", "UserData", "userData"}


class EvidenceError(Exception):
    pass


@dataclass
class StepEvidence:
    check_id: str
    step: int
    command: str  # real command as run (no profile)
    status: str  # ok | error | manual | refused
    note: str = ""
    ran_at: str = ""
    account: str = ""
    exit_code: int | None = None
    output: str = ""  # redacted, trimmed for the report
    full_file: str = ""  # redacted full output, relative to the evidence folder


@dataclass
class Capture:
    folder: Path
    account: str
    steps: list[StepEvidence] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for s in self.steps:
            out[s.status] = out.get(s.status, 0) + 1
        return out


Runner = Callable[[list[str], dict[str, str]], "subprocess.CompletedProcess[str]"]


def run_aws(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 (argv is validated, no shell)
        argv, env=env, capture_output=True, text=True, timeout=TIMEOUT_S, check=False
    )


# --------------------------------------------------------------------- redaction


def redact_json(obj: Any, key: str = "") -> Any:
    """Mask secret values in parsed CLI output; settings and identifiers stay readable."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in SECRET_CONTAINERS:
                out[k] = _mask_all(v)
            elif isinstance(v, str) and SENSITIVE_KEY.search(k) and not SETTING_KEY.search(k):
                out[k] = MASK
            else:
                out[k] = redact_json(v, k)
        return out
    if isinstance(obj, list):
        return [redact_json(v, key) for v in obj]
    if isinstance(obj, str):
        return scrub_text(obj)
    return obj


def _mask_all(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _mask_all(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_all(v) for v in value]
    return MASK if value not in (None, "") else value


def render_output(stdout: str, stderr: str) -> str:
    """Redacted, readable output: JSON pretty-printed, the credential report decoded."""
    parts: list[str] = []
    text = stdout.strip()
    if text:
        try:
            data = json.loads(text)
        except ValueError:
            parts.append(scrub_text(text))
        else:
            report = _credential_report(data)
            parts.append(report if report is not None else json.dumps(redact_json(data), indent=2))
    if stderr.strip():
        parts.append(scrub_text(stderr.strip()))
    return "\n".join(parts) or "(no output)"


def _credential_report(data: Any) -> str | None:
    if not (isinstance(data, dict) and data.get("ReportFormat") == "text/csv"):
        return None
    try:
        csv = base64.b64decode(str(data.get("Content", ""))).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return scrub_text(csv.strip())


def trim(text: str, limit: int = REPORT_LINES) -> str:
    lines = text.splitlines()
    if len(lines) <= limit:
        return text
    more = len(lines) - limit
    return "\n".join([*lines[:limit], f"... {more} more lines (full output in evidence file)"])


# --------------------------------------------------------------------- planning and running


def prepare(masked_command: str, tokens: TokenMap) -> tuple[list[str] | None, str, str]:
    """(argv or None, real command for display, reason when not runnable)."""
    masked_command = normalize_cli(masked_command)
    real = PROFILE_RE.sub("", tokens.unmask(masked_command)).strip()
    if UNFILLED_RE.search(real):
        return None, real, "manual: needs a value from an earlier step's output; run by hand"
    for cmd in (masked_command, real):
        if why := command_problem(cmd):
            return None, real, f"refused: command {why}"
    if DENY_RE.search(real):
        return None, real, "refused: this command can return secret values or data content"
    try:
        argv = shlex.split(real)
    except ValueError:
        return None, real, "refused: the command could not be parsed"
    if not argv or argv[0] != "aws":
        return None, real, "refused: only the AWS CLI may run"
    if "--output" not in argv:
        argv += ["--output", "json"]
    return [*argv, "--no-cli-pager"], real, ""


def cli_env(
    access_key: str | None, secret_key: str | None, token: str | None, region: str
) -> dict[str, str]:
    """Environment for the AWS CLI: these credentials only, no profiles or config files."""
    if not access_key or not secret_key:
        raise EvidenceError("the session has no usable credentials")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108 (CLI cache location only)
        "LANG": "C.UTF-8",
        "AWS_ACCESS_KEY_ID": access_key,
        "AWS_SECRET_ACCESS_KEY": secret_key,
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_DEFAULT_REGION": region,
        "AWS_PAGER": "",
        "AWS_EC2_METADATA_DISABLED": "true",
    }
    if token:
        env["AWS_SESSION_TOKEN"] = token
    return env


def _findings(eng: eng_mod.Engagement) -> list[Finding]:
    out = []
    for path in sorted((eng.path("report") / "findings").glob("*.json")):
        try:
            out.append(Finding.model_validate_json(path.read_text(encoding="utf-8")))
        except (ValidationError, ValueError):
            continue  # validate-work reports broken files
    return out


def capture(
    eng: eng_mod.Engagement,
    env: dict[str, str],
    account: str,
    runner: Runner | None = None,
    on_step: Callable[[StepEvidence, int, int], None] | None = None,
) -> Capture:
    """Run every finding step; ``account`` is the live account the credentials belong to."""
    run = runner or run_aws
    expected = str((eng.meta.get("scope") or {}).get("account_id") or "")
    if expected and expected != account:
        raise EvidenceError("these credentials belong to a different account than the scan")
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    folder = eng.path("runs") / EVIDENCE_DIR / stamp
    folder.mkdir(parents=True, exist_ok=False)
    os.chmod(folder, 0o700)
    result = Capture(folder=folder, account=account)
    work = [(f, i, s) for f in _findings(eng) for i, s in enumerate(f.steps_to_reproduce, 1)]
    work = [(f, i, s) for f, i, s in work if s.command]
    for n, (finding, i, step) in enumerate(work, 1):
        argv, real, reason = prepare(str(step.command), tokens)
        item = StepEvidence(check_id=finding.check_id, step=i, command=real, status="manual")
        if argv is None:
            item.status, item.note = reason.split(":", 1)[0], reason.split(": ", 1)[1]
        else:
            item.ran_at = now().strftime("%Y-%m-%d %H:%M:%S UTC")
            item.account = account
            try:
                proc = run(argv, env)
                text = render_output(proc.stdout or "", proc.stderr or "")
                item.exit_code = proc.returncode
                item.status = "ok" if proc.returncode == 0 else "error"
            except (OSError, subprocess.TimeoutExpired) as exc:
                text = f"could not run the AWS CLI ({type(exc).__name__})"
                item.status = "error"
            item.full_file = f"{finding.check_id}-{i}.txt"
            full = folder / item.full_file
            full.write_text(f"$ {real}\n{text}\n", encoding="utf-8")
            os.chmod(full, 0o600)
            item.output = trim(text)
        result.steps.append(item)
        if on_step:
            on_step(item, n, len(work))
    data = {"captured_at": stamp, "account": account, "steps": [asdict(s) for s in result.steps]}
    (folder / "evidence.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chmod(folder / "evidence.json", 0o600)
    return result


def latest(eng: eng_mod.Engagement) -> tuple[Path | None, dict[tuple[str, int], StepEvidence]]:
    """This review's most recent capture, keyed by (check ID, step number).

    A capture from before the review began shows an earlier scan's state, so it is not used.
    """
    root = eng.path("runs") / EVIDENCE_DIR
    files = sorted(root.glob("*/evidence.json")) if root.is_dir() else []
    if not files or files[-1].parent.name < workfiles.review_started(eng):
        return None, {}
    data = json.loads(files[-1].read_text(encoding="utf-8"))
    steps = {}
    for raw in data.get("steps", []):
        s = StepEvidence(**raw)
        steps[(s.check_id, s.step)] = s
    return files[-1].parent, steps


def step_output(item: StepEvidence) -> StepOutput:
    """The evidence for one step as shown under it in the report."""
    if item.status in ("manual", "refused"):
        return StepOutput(note=f"{item.status}: {item.note}")
    header = f"# captured {item.ran_at} · exit code {item.exit_code}"
    return StepOutput(code="\n".join([f"$ {item.command}", header, item.output]))
