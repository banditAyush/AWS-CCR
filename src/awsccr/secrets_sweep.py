"""Secrets sweep: a manual, raw extract of places where secrets are often hardcoded (D-105).

This is not a check. It runs only when the operator starts it (web UI or
``awsccr secrets-sweep``) and writes **raw values** so the operator can run their own
regex over them. That is a deliberate, scoped exception to the "never write secret
values" rule, so the output is quarantined:

- it lives only in ``<engagement>/secrets/<UTC stamp>/`` (folder 0700, files 0600);
- it is never zipped, masked, served over HTTP, shown in the UI or read by AI agents;
- ``manifest.json`` holds counts and errors only, never values (the UI reads only it).

Sources are a registry: adding one (CodeBuild, Elastic Beanstalk, ...) means writing one
extract function and appending it to ``SOURCES``. All calls are read-only and go through
the service collectors, so they are cached, guarded and recorded in the call log
(parameters only; response bodies are never logged).
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import yaml

from awsccr import engagement as eng_mod
from awsccr.core.aws_helpers import CALL_LOG, AwsCallError, call_account
from awsccr.core.session import AccountSession
from awsccr.services.cfn.collector import CloudFormationCollector
from awsccr.services.lambda_.collector import LambdaCollector

SWEEP_DIR = "secrets"
MANIFEST = "manifest.json"
EXTRACT_JSONL = "extract.jsonl"
EXTRACT_TSV = "extract.tsv"
TSV_HEADER = ("service", "region", "resource_arn", "location", "value")


class SweepError(Exception):
    pass


@dataclass(frozen=True)
class Record:
    """One raw value and where it came from."""

    account_id: str
    region: str
    service: str
    resource_type: str
    resource_name: str
    resource_arn: str
    location: str  # e.g. Environment.Variables.DB_PASSWORD
    value: str


@dataclass
class SourceError:
    source: str
    region: str
    error_type: str
    message: str
    resource: str = ""  # set when one resource failed but the source carried on


@dataclass
class SourceResult:
    source: str
    region: str
    status: str = "OK"  # OK | ERROR | PARTIAL
    resources: int = 0
    values: int = 0
    files: int = 0


# ----------------------------------------------------------------------------- writer


def _private_open(path: Path, mode: str = "w") -> IO[str]:
    """Open a text file created owner-only (0600), whatever the umask."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode == "a" else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    os.chmod(path, 0o600)
    return os.fdopen(fd, mode, encoding="utf-8", newline="")


def _private_mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


_TSV_ESCAPES = {"\\": "\\\\", "\t": "\\t", "\n": "\\n", "\r": "\\r"}


def tsv_escape(value: str) -> str:
    """One line per value: backslash, tab, CR and LF are escaped (``\\t``, ``\\n``, ...)."""
    return "".join(_TSV_ESCAPES.get(ch, ch) for ch in value)


_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(name: str) -> str:
    return _UNSAFE.sub("_", name).strip("._") or "unnamed"


class SweepWriter:
    """Writes records and raw files into one sweep folder, owner-only."""

    def __init__(self, folder: Path) -> None:
        self.folder = _private_mkdir(folder)
        self._jsonl = _private_open(folder / EXTRACT_JSONL)
        self._tsv = _private_open(folder / EXTRACT_TSV)
        self._tsv.write("\t".join(TSV_HEADER) + "\n")

    def add(self, record: Record) -> None:
        self._jsonl.write(json.dumps(asdict(record), ensure_ascii=False) + "\n")
        row = (record.service, record.region, record.resource_arn, record.location, record.value)
        self._tsv.write("\t".join(tsv_escape(v) for v in row) + "\n")

    def raw_file(self, relative: Sequence[str], text: str) -> Path:
        """Write a raw document (for example a CloudFormation template) under the folder."""
        parts = [safe_name(p) for p in relative]
        target = self.folder.joinpath(*parts)
        for parent in reversed(target.relative_to(self.folder).parents):
            if parent != Path("."):
                _private_mkdir(self.folder / parent)
        with _private_open(target) as fh:
            fh.write(text)
        return target

    def close(self) -> None:
        self._jsonl.close()
        self._tsv.close()


# ----------------------------------------------------------------------------- sources

Extract = Callable[[AccountSession, str, SweepWriter, list[SourceError]], SourceResult]


@dataclass(frozen=True)
class Source:
    name: str
    service: str
    title: str
    extract: Extract


def _lambda_env(
    session: AccountSession, region: str, out: SweepWriter, errors: list[SourceError]
) -> SourceResult:
    """Lambda environment variables ($LATEST), from ListFunctions."""
    result = SourceResult("lambda_env", region)
    account = session.account_id
    for fn in LambdaCollector(session, region).functions():
        result.resources += 1
        name = str(fn.get("FunctionName", ""))
        arn = str(fn.get("FunctionArn", ""))
        env = fn.get("Environment") or {}
        variables = env.get("Variables") or {}
        for key, value in variables.items():
            out.add(
                Record(account, region, "lambda", "AWS::Lambda::Function", name, arn,
                       f"Environment.Variables.{key}", str(value))
            )  # fmt: skip
            result.values += 1
        err = env.get("Error") or {}
        if err:
            # Variables that could not be decrypted for the caller: not a clean result.
            result.status = "PARTIAL"
            errors.append(
                SourceError("lambda_env", region, str(err.get("ErrorCode") or "EnvironmentError"),
                            str(err.get("Message") or ""), resource=arn)
            )  # fmt: skip
    return result


class _CfnLoader(yaml.SafeLoader):
    """YAML loader that accepts CloudFormation short-form tags (!Ref, !Sub, ...)."""


def _any_tag(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return None  # pragma: no cover - every YAML node is one of the three above


_CfnLoader.add_multi_constructor("!", _any_tag)


def parse_template(body: Any) -> tuple[str, str, dict[str, Any] | None]:
    """Return (text, extension, parsed) for a GetTemplate ``TemplateBody``.

    boto3 hands JSON templates back already parsed (a dict) and YAML templates as a
    string. ``parsed`` is None when the text cannot be read as JSON or YAML.
    """
    if isinstance(body, dict):
        return json.dumps(body, indent=2, ensure_ascii=False) + "\n", "json", body
    text = str(body)
    try:
        doc = json.loads(text)
        return text, "json", doc if isinstance(doc, dict) else None
    except ValueError:
        pass
    try:
        doc = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError:
        return text, "yaml", None
    return text, "yaml", doc if isinstance(doc, dict) else None


def _cfn_stack_params(
    session: AccountSession, region: str, out: SweepWriter, errors: list[SourceError]
) -> SourceResult:
    """Stack parameter values and outputs, from DescribeStacks (NoEcho shows as ****)."""
    result = SourceResult("cfn_stack_params", region)
    account = session.account_id
    for stack in CloudFormationCollector(session, region).stacks():
        result.resources += 1
        name, arn = str(stack.get("StackName", "")), str(stack.get("StackId", ""))
        rows = [
            (f"Parameters.{p.get('ParameterKey', '')}",
             str(p.get("ResolvedValue") or p.get("ParameterValue") or ""))
            for p in stack.get("Parameters") or []
        ] + [
            (f"Outputs.{o.get('OutputKey', '')}", str(o.get("OutputValue") or ""))
            for o in stack.get("Outputs") or []
        ]  # fmt: skip
        for location, value in rows:
            out.add(
                Record(account, region, "cloudformation", "AWS::CloudFormation::Stack", name,
                       arn, location, value)
            )  # fmt: skip
            result.values += 1
    return result


def _cfn_template(
    session: AccountSession, region: str, out: SweepWriter, errors: list[SourceError]
) -> SourceResult:
    """Each stack's original template (raw file) plus its parameter Default values."""
    result = SourceResult("cfn_template", region)
    account = session.account_id
    collector = CloudFormationCollector(session, region)
    for stack in collector.stacks():
        result.resources += 1
        name, arn = str(stack.get("StackName", "")), str(stack.get("StackId", ""))
        try:
            body = collector.template(arn or name)
        except AwsCallError as exc:
            # One stack failing must not hide the others; it is still reported.
            result.status = "PARTIAL"
            errors.append(SourceError("cfn_template", region, type(exc).__name__, str(exc), arn))
            continue
        if body is None:
            continue
        text, ext, doc = parse_template(body)
        out.raw_file(["templates", account, region, f"{name}.{ext}"], text)
        result.files += 1
        out.add(
            Record(account, region, "cloudformation", "AWS::CloudFormation::Stack", name, arn,
                   "Template", f"templates/{account}/{region}/{safe_name(name)}.{ext}")
        )  # fmt: skip
        params = (doc or {}).get("Parameters") or {}
        if not isinstance(params, dict):
            continue
        for key, spec in params.items():
            if isinstance(spec, dict) and "Default" in spec:
                default = spec["Default"]
                value = default if isinstance(default, str) else json.dumps(default)
                out.add(
                    Record(account, region, "cloudformation", "AWS::CloudFormation::Stack",
                           name, arn, f"Template.Parameters.{key}.Default", value)
                )  # fmt: skip
                result.values += 1
    return result


SOURCES: tuple[Source, ...] = (
    Source("lambda_env", "lambda", "Lambda environment variables", _lambda_env),
    Source(
        "cfn_stack_params", "cloudformation", "CloudFormation stack parameters and outputs",
        _cfn_stack_params,
    ),
    Source(
        "cfn_template", "cloudformation", "CloudFormation templates and parameter defaults",
        _cfn_template,
    ),
)  # fmt: skip
SOURCE_NAMES = tuple(s.name for s in SOURCES)


def select_sources(names: Sequence[str] | None) -> list[Source]:
    if not names:
        return list(SOURCES)
    unknown = [n for n in names if n not in SOURCE_NAMES]
    if unknown:
        raise SweepError(f"unknown source(s): {', '.join(unknown)}; choose from "
                         f"{', '.join(SOURCE_NAMES)}")  # fmt: skip
    return [s for s in SOURCES if s.name in names]


# ----------------------------------------------------------------------------- run


def sweeps_root(eng: eng_mod.Engagement) -> Path:
    """``<engagement>/secrets`` (owner-only), created on first use."""
    return _private_mkdir(eng.root / SWEEP_DIR)


def list_sweeps(eng: eng_mod.Engagement) -> list[dict[str, Any]]:
    """Manifests of past sweeps, newest first. Reads only manifest.json (no values)."""
    root = eng.root / SWEEP_DIR
    out: list[dict[str, Any]] = []
    for manifest in sorted(root.glob(f"*/{MANIFEST}"), reverse=True):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            data["folder"] = str(manifest.parent)
            data["name"] = manifest.parent.name
            out.append(data)
    return out


@dataclass
class SweepResult:
    folder: Path
    manifest: dict[str, Any] = field(default_factory=dict)

    @property
    def total_values(self) -> int:
        return int(self.manifest.get("total_values", 0))

    @property
    def errors(self) -> list[dict[str, Any]]:
        return list(self.manifest.get("errors", []))


Progress = Callable[[SourceResult, int, int], None]


@contextmanager
def _sweep_log(folder: Path) -> Iterator[Callable[[str], None]]:
    with _private_open(folder / "sweep.log") as fh:

        def write(line: str) -> None:
            fh.write(f"{datetime.now(UTC).strftime('%H:%M:%SZ')} {line}\n")
            fh.flush()

        yield write


def _stamp(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y%m%dT%H%M%SZ")


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_sweep(
    eng: eng_mod.Engagement,
    session: AccountSession,
    regions: list[str] | str,
    sources: Sequence[str] | None = None,
    on_progress: Progress | None = None,
) -> SweepResult:
    """Extract every selected source in every region of one account. Read-only.

    ``regions`` is a list or ``"all"`` (every enabled region). A source that fails in a
    region is recorded as ``ERROR`` in the manifest, never as an empty clean result.
    """
    chosen = select_sources(sources)
    started = time.time()
    CALL_LOG.take()  # calls made before the sweep (region lookups elsewhere) are not ours
    account = session.account_id
    with call_account(account, session.principal_arn):
        run_regions, skipped = session.resolve_regions(regions)
    if not run_regions:
        raise SweepError("no enabled region selected")
    folder = sweeps_root(eng) / _stamp(started)
    if folder.exists():
        raise SweepError(f"{folder} already exists; wait a second and run again")
    writer = SweepWriter(folder)
    results: list[SourceResult] = []
    errors: list[SourceError] = []
    total = len(chosen) * len(run_regions)
    try:
        with _sweep_log(folder) as log, call_account(account, session.principal_arn):
            log(f"account {account}; regions {', '.join(run_regions)}; "
                f"sources {', '.join(s.name for s in chosen)}")  # fmt: skip
            if skipped:
                log(f"skipped (not enabled): {', '.join(skipped)}")
            for region in run_regions:
                for src in chosen:
                    try:
                        res = src.extract(session, region, writer, errors)
                    except AwsCallError as exc:
                        res = SourceResult(src.name, region, status="ERROR")
                        errors.append(SourceError(src.name, region, type(exc).__name__, str(exc)))
                    results.append(res)
                    log(f"{src.name} {region}: {res.status}, {res.resources} resource(s), "
                        f"{res.values} value(s), {res.files} file(s)")  # fmt: skip
                    if on_progress is not None:
                        on_progress(res, len(results), total)
    except Exception as exc:
        # Raw values may already be on disk: describe the folder before failing.
        failure = f"{type(exc).__name__}: {exc}"
        raise
    else:
        failure = ""
    finally:
        writer.close()
        calls, dropped = CALL_LOG.take()
        with _private_open(folder / "api_calls.json") as fh:
            json.dump({"dropped": dropped, "calls": calls}, fh, indent=2, default=str)
        manifest = _manifest(session, started, run_regions, skipped, chosen, results, errors)
        if failure or len(results) < total:
            manifest["status"] = "FAILED"
            manifest["failure"] = failure or "the sweep stopped before finishing"
        with _private_open(folder / MANIFEST) as fh:
            json.dump(manifest, fh, indent=2)
    return SweepResult(folder=folder, manifest=manifest)


def _manifest(
    session: AccountSession,
    started: float,
    run_regions: list[str],
    skipped: list[str],
    chosen: Sequence[Source],
    results: list[SourceResult],
    errors: list[SourceError],
) -> dict[str, Any]:
    return {
        "kind": "secrets-sweep",
        "account_id": session.account_id,
        "principal_arn": session.principal_arn,
        "started_at": _iso(started),
        "ended_at": _iso(time.time()),
        "regions": run_regions,
        "skipped_regions": skipped,
        "sources": [s.name for s in chosen],
        "results": [asdict(r) for r in results],
        "errors": [asdict(e) for e in errors],
        "total_values": sum(r.values for r in results),
        "total_files": sum(r.files for r in results),
        "status": (
            "ERROR"
            if any(r.status == "ERROR" for r in results)
            else "PARTIAL"
            if any(r.status == "PARTIAL" for r in results)
            else "OK"
        ),
        "files": {"values": EXTRACT_TSV, "records": EXTRACT_JSONL, "templates": "templates/"},
    }
