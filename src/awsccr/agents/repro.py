"""Read-only AWS CLI commands for a finding's "Steps to reproduce" (D-060).

Generated from the code, never invented: for each check, follow the modules it imports to
the collector methods it calls, take the AWS operations those methods make (the static
scan behind `gen-policy`), and render each operation as an AWS CLI command with its
required parameters as placeholders. Hand-written overrides in
``data/repro_commands.yaml`` replace the generated commands for a check.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import botocore.session
import yaml
from botocore import xform_name

from awsccr.core.catalog import REPO_ROOT, default_catalog
from awsccr.policy.generator import SRC_ROOT, Operation, scan_sources

REPRO_PATH = REPO_ROOT / "data" / "repro_commands.yaml"
# botocore service names that the AWS CLI exposes under another command name.
CLI_SERVICE = {"s3": "s3api", "config": "configservice", "codedeploy": "deploy"}
GLOBAL_CLI = {"iam", "cloudfront", "route53", "organizations", "sts", "waf"}  # no --region
PLACEHOLDER_RE = re.compile(r"\{([a-z0-9_]+)\}")
# Optional parameters that narrow a command to one resource (D-066). They are rendered as
# ``--flag {placeholder?}`` and filled only for a resource of a matching type; otherwise
# the flag is dropped, so the command still runs account-wide.
OPTIONAL_PARAMS: dict[str, tuple[str, frozenset[str]]] = {
    "UserName": ("user_name", frozenset({"iam-user", "iam-access-key", "iam-ssh-public-key"})),
    "RoleName": ("role_name", frozenset({"iam-role"})),
    "InstanceIds": ("instance_ids", frozenset({"ec2-instance"})),
    "GroupIds": ("group_ids", frozenset({"security-group"})),
    "VpcIds": ("vpc_ids", frozenset({"vpc"})),
    "NetworkAclIds": ("network_acl_ids", frozenset({"network-acl"})),
    "DBInstanceIdentifier": ("db_instance_identifier", frozenset({"rds-instance"})),
    "DBClusterIdentifier": ("db_cluster_identifier", frozenset({"rds-cluster"})),
    "repositoryNames": ("repository_names", frozenset({"ecr-repository"})),
}
OPTIONAL_TYPES = {placeholder: types for placeholder, types in OPTIONAL_PARAMS.values()}
OPTIONAL_RE = re.compile(r" --[a-z0-9-]+ \{([a-z0-9_]+)\?\}")
IAM_TYPES = frozenset({"iam-user", "iam-access-key", "iam-ssh-public-key", "iam-role"})


@dataclass(frozen=True)
class Method:
    module: str  # awsccr.services.ec2.collector
    cls: str
    name: str


# --------------------------------------------------------------------- code index


def _module_name(path: Path) -> str:
    return ".".join(path.relative_to(SRC_ROOT.parent).with_suffix("").parts)


@cache
def _parsed(module: str) -> ast.Module | None:
    spec = importlib.util.find_spec(module)
    if spec is None or not spec.origin or not spec.origin.endswith(".py"):
        return None
    return ast.parse(Path(spec.origin).read_text(encoding="utf-8"))


@cache
def collector_index() -> tuple[
    dict[str, dict[str, set[Operation]]], dict[str, dict[str, set[str]]]
]:
    """Per collector class: method -> operations, and method -> self.<method> calls."""
    ops_by_location: dict[tuple[str, int], set[Operation]] = defaultdict(set)
    for op, locations in scan_sources()[0].items():
        for loc in locations:
            rel, line_no = loc.rsplit(":", 1)
            ops_by_location[(rel, int(line_no))].add(op)
    ops: dict[str, dict[str, set[Operation]]] = {}
    calls: dict[str, dict[str, set[str]]] = {}
    for path in sorted(SRC_ROOT.rglob("collector.py")):
        rel = path.relative_to(SRC_ROOT.parent).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
            for fn in (n for n in cls.body if isinstance(n, ast.FunctionDef)):
                found: set[Operation] = set()
                for line in range(fn.lineno, (fn.end_lineno or fn.lineno) + 1):
                    found |= ops_by_location.get((rel, line), set())
                ops.setdefault(cls.name, {})[fn.name] = found
                # self.<method> calls and references (e.g. passed to self.memo).
                calls.setdefault(cls.name, {})[fn.name] = {
                    n.attr
                    for n in ast.walk(fn)
                    if isinstance(n, ast.Attribute)
                    and isinstance(n.value, ast.Name)
                    and n.value.id == "self"
                }
    return ops, calls


Node = ast.FunctionDef | ast.ClassDef | ast.Module
SKIP_PREFIXES = ("awsccr.core", "awsccr.privacy", "awsccr.reporting", "awsccr.agents")


def _definitions(module: str) -> tuple[dict[str, Node], dict[str, tuple[str, str]]]:
    """Top-level definitions of a module, and its ``from X import a as b`` map."""
    tree = _parsed(module)
    defs: dict[str, Node] = {}
    imports: dict[str, tuple[str, str]] = {}
    if tree is None:
        return defs, imports
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            defs[node.name] = node
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imports[alias.asname or alias.name] = (node.module, alias.name)
    return defs, imports


def operations_for_check(module: str) -> set[Operation]:
    """Operations reachable from a check module, following only the functions it uses."""
    ops_index, calls_index = collector_index()
    collectors: set[str] = set()
    called: set[str] = set()
    tree = _parsed(module)
    todo: list[tuple[str, Node]] = [(module, tree)] if tree is not None else []
    seen: set[tuple[str, str]] = set()
    while todo:
        mod, node = todo.pop()
        defs, imports = _definitions(mod)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                called.add(sub.func.attr)
            if not isinstance(sub, ast.Name):
                continue
            if sub.id in ops_index:
                collectors.add(sub.id)
            target: tuple[str, str] | None = None
            if sub.id in defs and node is not defs[sub.id]:
                target = (mod, sub.id)
            elif sub.id in imports and imports[sub.id][0].startswith("awsccr."):
                target = imports[sub.id]
            if target is None or target[0].startswith(SKIP_PREFIXES) or target in seen:
                continue
            seen.add(target)
            target_defs, _ = _definitions(target[0])
            if target[1] in target_defs:
                todo.append((target[0], target_defs[target[1]]))
    found: set[Operation] = set()
    for cls in collectors:
        pending = [m for m in ops_index[cls] if m in called]
        done: set[str] = set()
        while pending:
            method = pending.pop()
            if method in done:
                continue
            done.add(method)
            found |= ops_index[cls].get(method, set())
            pending += [m for m in calls_index[cls].get(method, set()) if m in ops_index[cls]]
    return found


# --------------------------------------------------------------------- commands


def _placeholder(member: str) -> str:
    return "{" + xform_name(member) + "}"


def cli_command(op: Operation) -> str:
    model = botocore.session.get_session().get_service_model(op.service)
    api = {xform_name(o): o for o in model.operation_names}[op.method]
    shape = model.operation_model(api).input_shape
    required = list(shape.required_members) if shape is not None else []
    service = CLI_SERVICE.get(op.service, op.service)
    parts = ["aws", service, xform_name(api, "-")]
    parts += [f"--{xform_name(m, '-')} {_placeholder(m)}" for m in required]
    if shape is not None:
        parts += [
            f"--{xform_name(m, '-')} {{{OPTIONAL_PARAMS[m][0]}?}}"
            for m in shape.members
            if m in OPTIONAL_PARAMS and m not in required
        ]
    if op.service not in GLOBAL_CLI:
        parts.append("--region {region}")
    parts.append("--profile {profile}")
    return " ".join(parts)


API_NAME_RE = re.compile(r"^(\s*aws\s+)(config|codedeploy)(?=\s)")


def cli_name_problem(command: str) -> str | None:
    """A command that uses an API service name the AWS CLI does not accept."""
    m = API_NAME_RE.match(command)
    if m is None:
        return None
    return (
        f"uses the API name '{m.group(2)}'; the AWS CLI command is 'aws {CLI_SERVICE[m.group(2)]}'"
    )


def normalize_cli(command: str) -> str:
    """Rewrite API service names to AWS CLI command names (e.g. config -> configservice)."""
    return API_NAME_RE.sub(lambda m: m.group(1) + CLI_SERVICE[m.group(2)], command)


def _rank(method: str) -> int:
    for i, prefix in enumerate(("list_", "describe_", "get_")):
        if method.startswith(prefix):
            return i
    return 3


def build_catalog() -> dict[str, list[str]]:
    """Generated commands for every active check (no overrides)."""
    out: dict[str, list[str]] = {}
    for entry in default_catalog().active():
        module = f"awsccr.services.{entry.service_slug}.checks.{entry.module_name}"
        ops = operations_for_check(module)
        # Listing calls first (they need no identifier), then describe, then get and the rest;
        # service breaks ties so output is stable.
        ordered = sorted(ops, key=lambda o: (_rank(o.method), o.method, o.service))
        out[entry.check_id] = [cli_command(op) for op in ordered]
    return out


def load(path: Path = REPRO_PATH) -> dict[str, list[str]]:
    """Commands per check: generated, replaced by overrides where present."""
    data: dict[str, Any] = (
        yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}
    )
    commands = {k: list(v) for k, v in (data.get("generated") or {}).items()}
    commands.update({k: list(v) for k, v in (data.get("overrides") or {}).items()})
    return commands


def _resource_value(resource: dict[str, Any]) -> str:
    """The identifier an optional parameter takes: IAM names come from the ARN path."""
    arn = str(resource.get("resource_arn") or "")
    if resource.get("resource_type") in IAM_TYPES and "/" in arn:
        return arn.rsplit("/", 1)[1]
    return str(resource.get("resource_id") or resource.get("resource_name") or "")


def fill(command: str, resource: dict[str, Any] | None, region: str | None) -> str:
    """Fill region and resource placeholders from a (masked) resource; keep the rest.

    Optional resource flags are kept only for a resource of a matching type.
    """

    def optional(m: re.Match[str]) -> str:
        if resource and resource.get("resource_type") in OPTIONAL_TYPES.get(m.group(1), ()):
            value = _resource_value(resource)
            if value:
                return m.group(0).replace("{" + m.group(1) + "?}", value)
        return ""

    command = OPTIONAL_RE.sub(optional, command)
    values: dict[str, str] = {}
    if region:
        values["region"] = region
    if resource:
        name = str(resource.get("resource_name") or "")
        rid = str(resource.get("resource_id") or name)
        arn = str(resource.get("resource_arn") or "")
        for key in PLACEHOLDER_RE.findall(command):
            if key in ("region", "profile"):
                continue
            if key.endswith("arn") and arn:
                values[key] = arn
            elif key in ("bucket", "bucket_name", "name", "user_name", "role_name", "group_name"):
                values[key] = name
            else:
                values[key] = rid
    return PLACEHOLDER_RE.sub(lambda m: values.get(m.group(1), m.group(0)), command)
