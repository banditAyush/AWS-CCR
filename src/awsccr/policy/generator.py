"""Read-only IAM audit policy generated from the AWS calls the code makes.

Operations come from a static scan of ``src/awsccr`` (every literal operation
passed to the call/paginate wrappers), optionally merged with operations
recorded during real runs (``operations.json`` in a run directory). Each
operation maps to ``<iam prefix>:<OperationName>`` unless
``iam-policy/action_overrides.yaml`` says otherwise. Generation fails if any
resulting action is not read-only (D-038).
"""

from __future__ import annotations

import ast
import json
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import botocore.session
import yaml
from botocore import xform_name

from awsccr.core.aws_helpers import DATA_ACCESS_DENYLIST, READ_ONLY_PREFIXES
from awsccr.core.catalog import REPO_ROOT

SRC_ROOT = REPO_ROOT / "src" / "awsccr"
POLICY_DIR = REPO_ROOT / "iam-policy"
POLICY_PATH = POLICY_DIR / "readonly-audit-policy.json"
OVERRIDES_PATH = POLICY_DIR / "action_overrides.yaml"
WRAPPERS = frozenset({"call", "paginate", "pages", "iter_pages"})
MANAGED_POLICY_LIMIT = 6144  # characters, whitespace excluded
SID = "AwsccrReadOnlyAudit"


@dataclass(frozen=True, order=True)
class Operation:
    service: str  # boto3 client name
    method: str  # boto3 method name

    @property
    def key(self) -> str:
        return f"{self.service}:{api_name(self.service, self.method)}"


@dataclass
class Overrides:
    service_prefixes: dict[str, str] = field(default_factory=dict)
    actions: dict[str, list[str]] = field(default_factory=dict)
    exclude: dict[str, str] = field(default_factory=dict)
    readonly_exceptions: dict[str, str] = field(default_factory=dict)


@dataclass
class PolicyBuild:
    actions: list[str]
    sources: dict[str, list[str]]  # action -> operation keys that need it
    excluded: list[str]
    unresolved: list[str]  # call sites whose operation could not be determined
    violations: list[str]  # non read-only actions (generation fails)
    warnings: list[str]

    def document(self) -> dict[str, Any]:
        return {
            "Version": "2012-10-17",
            "Statement": [{"Sid": SID, "Effect": "Allow", "Action": self.actions, "Resource": "*"}],
        }

    def compact_size(self) -> int:
        return len(json.dumps(self.document(), separators=(",", ":")))


# ------------------------------------------------------------------ botocore


@cache
def _service_model(service: str) -> Any:
    return botocore.session.get_session().get_service_model(service)


@cache
def method_map(service: str) -> dict[str, str]:
    """boto3 method name -> API operation name, from the installed botocore model."""
    try:
        model = _service_model(service)
    except Exception:
        return {}
    return {xform_name(op): op for op in model.operation_names}


def api_name(service: str, method: str) -> str:
    return method_map(service).get(method, method)


def signing_name(service: str) -> str:
    model = _service_model(service)
    return str(model.signing_name or model.endpoint_prefix)


# ------------------------------------------------------------------ static scan


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kwarg(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _client_service(node: ast.AST, assigns: dict[str, ast.AST], default: str | None) -> str | None:
    """Service of a client expression: ``x.client("svc")``, ``self.client(region=...)``."""
    if isinstance(node, ast.Name) and node.id in assigns:
        node = assigns[node.id]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "client"
    ):
        first = node.args[0] if node.args else _kwarg(node, "service")
        return _literal(first) or (default if first is None else None)
    return None


class _Scanner(ast.NodeVisitor):
    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.ops: list[tuple[Operation, str]] = []
        self.unresolved: list[str] = []
        self.class_service: str | None = None
        self.class_wrappers: dict[str, int] = {}  # method name -> index of its 'method' arg
        self.params: set[str] = set()
        self.assigns: dict[str, ast.AST] = {}

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        saved = (self.class_service, self.class_wrappers)
        self.class_service = None
        self.class_wrappers = {}
        for stmt in node.body:
            if isinstance(stmt, ast.Assign | ast.AnnAssign):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                if any(isinstance(t, ast.Name) and t.id == "service" for t in targets):
                    self.class_service = _literal(stmt.value)
            if isinstance(stmt, ast.FunctionDef) and stmt.name not in WRAPPERS:
                names = [a.arg for a in stmt.args.args]
                if "method" in names:
                    self.class_wrappers[stmt.name] = names.index("method") - 1  # minus self
        self.generic_visit(node)
        self.class_service, self.class_wrappers = saved

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        saved = (self.params, self.assigns)
        # Nested functions (closures) can forward an enclosing function's parameters.
        self.params = saved[0] | {a.arg for a in [*node.args.args, *node.args.kwonlyargs]}
        self.assigns = {
            t.id: n.value
            for n in ast.walk(node)
            if isinstance(n, ast.Assign)
            for t in n.targets
            if isinstance(t, ast.Name)
        }
        self.generic_visit(node)
        self.params, self.assigns = saved

    def _add(self, service: str | None, method_node: ast.AST | None, line: int) -> None:
        where = f"{self.rel}:{line}"
        if isinstance(method_node, ast.Name) and method_node.id in self.params:
            return  # a forwarding wrapper; its callers are scanned instead
        method = _literal(method_node)
        if service is None or method is None:
            self.unresolved.append(where)
            return
        self.ops.append((Operation(service, method), where))

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute):
            owner = func.value
            name = func.attr
            if isinstance(owner, ast.Name) and owner.id == "aws_helpers" and name in WRAPPERS:
                # aws_helpers.call(client, "method", ...)
                if len(node.args) >= 2:
                    service = _client_service(node.args[0], self.assigns, self.class_service)
                    self._add(service, node.args[1], node.lineno)
            elif isinstance(owner, ast.Name) and owner.id == "self":
                if name in WRAPPERS and node.args and self.class_service is not None:
                    svc = _kwarg(node, "service")
                    service = _literal(svc) if svc is not None else self.class_service
                    self._add(service, node.args[0], node.lineno)
                elif name in self.class_wrappers:
                    idx = self.class_wrappers[name]
                    if idx < len(node.args):
                        self._add(self.class_service, node.args[idx], node.lineno)
        self.generic_visit(node)


def scan_sources(root: Path = SRC_ROOT) -> tuple[dict[Operation, list[str]], list[str]]:
    """Every literal AWS operation the code can call, with its call sites."""
    found: dict[Operation, list[str]] = defaultdict(list)
    unresolved: list[str] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root.parent).as_posix()
        scanner = _Scanner(rel)
        scanner.visit(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)))
        for op, where in scanner.ops:
            found[op].append(where)
        unresolved.extend(scanner.unresolved)
    return dict(found), unresolved


def recorded_operations(run_dir: Path) -> set[Operation]:
    """Operations a real run recorded (``operations.json``)."""
    data = json.loads((run_dir / "operations.json").read_text(encoding="utf-8"))
    return {Operation(o["service"], o["method"]) for o in data.get("operations", [])}


# ------------------------------------------------------------------ mapping


def load_overrides(path: Path | None = None) -> Overrides:
    path = path or OVERRIDES_PATH
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}
    raw = raw or {}
    return Overrides(
        service_prefixes=dict(raw.get("service_prefixes") or {}),
        actions={k: list(v) for k, v in (raw.get("actions") or {}).items()},
        exclude=dict(raw.get("exclude") or {}),
        readonly_exceptions=dict(raw.get("readonly_exceptions") or {}),
    )


def default_action(op: Operation, overrides: Overrides) -> str:
    sign = signing_name(op.service)
    prefix = overrides.service_prefixes.get(sign, sign)
    return f"{prefix}:{api_name(op.service, op.method)}"


def is_read_only_action(action: str, overrides: Overrides) -> bool:
    if action in overrides.readonly_exceptions:
        return True
    verb = action.split(":", 1)[-1]
    if verb in DATA_ACCESS_DENYLIST:
        return False
    return verb.startswith(READ_ONLY_PREFIXES)


def build_policy(
    operations: dict[Operation, list[str]],
    overrides: Overrides,
    unresolved: list[str] | None = None,
) -> PolicyBuild:
    sources: dict[str, set[str]] = defaultdict(set)
    excluded: list[str] = []
    warnings: list[str] = []
    for op in sorted(operations):
        if op.method not in method_map(op.service):
            warnings.append(
                f"{op.service}.{op.method} is not in the installed botocore model "
                f"({', '.join(operations[op])})"
            )
            continue
        if op.key in overrides.exclude:
            excluded.append(op.key)
            continue
        for action in overrides.actions.get(op.key, [default_action(op, overrides)]):
            sources[action].add(op.key)
    actions = sorted(sources)
    violations = [a for a in actions if not is_read_only_action(a, overrides)]
    stale = sorted(
        k for k in [*overrides.actions, *overrides.exclude] if k not in {o.key for o in operations}
    )
    if stale:
        warnings.append(f"overrides for operations the code does not call: {', '.join(stale)}")
    build = PolicyBuild(
        actions=actions,
        sources={a: sorted(s) for a, s in sorted(sources.items())},
        excluded=sorted(set(excluded)),
        unresolved=sorted(unresolved or []),
        violations=violations,
        warnings=warnings,
    )
    if build.compact_size() > MANAGED_POLICY_LIMIT:
        build.warnings.append(
            f"policy is {build.compact_size()} characters; managed policies allow "
            f"{MANAGED_POLICY_LIMIT}"
        )
    return build


def generate(run_dirs: list[Path] | None = None, overrides_path: Path | None = None) -> PolicyBuild:
    operations, unresolved = scan_sources()
    missing: list[str] = []
    for run_dir in run_dirs or []:
        for op in recorded_operations(run_dir):
            if op not in operations:
                missing.append(f"{op.service}.{op.method}")
                operations[op] = [f"recorded in {run_dir}"]
    build = build_policy(operations, load_overrides(overrides_path), unresolved)
    if missing:
        build.warnings.append(
            "recorded in a run but not found by the static scan: " + ", ".join(sorted(missing))
        )
    return build


def render(build: PolicyBuild) -> str:
    return json.dumps(build.document(), indent=2) + "\n"
