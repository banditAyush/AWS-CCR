"""Page helpers for the feature-batch screens (D-080): scope meta, the optional
context.yaml / mutelist.yaml editors, per-account results, exposure and compare.

Nothing here talks to AWS. Optional config files are never deleted: saving empty
content archives an existing file under a dated name (feature off) instead.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from awsccr import engagement as eng_mod
from awsccr.core.catalog import REPO_ROOT, default_catalog
from awsccr.core.clock import now
from awsccr.core.mutelist import MutelistError, parse_entry
from awsccr.rating.context import ContextError, parse_context
from awsccr.reporting.summary import STATUSES
from awsccr.web.state import Access

EXAMPLES = {
    "context": REPO_ROOT / "config" / "context.example.yaml",
    "mutelist": REPO_ROOT / "config" / "mutelist.example.yaml",
}
OFF_NOTE = (
    "# Everything below is commented out, so saving this as it is keeps the feature off.\n"
    "# Remove the leading '# ' from the lines you want, then save.\n#\n"
)


# ------------------------------------------------------------------ scope meta


def scope_meta(access: Access, regions: list[str] | str, services: list[str]) -> dict[str, Any]:
    """Non-secret scope saved in engagement.yaml. Credentials are never saved."""
    target = access.target
    base = {
        "method": access.method,
        "home_region": access.session.home_region,
        "regions": regions,
        "services": services,
        "account_id": str(access.identity.get("Account", "")),
    }
    org = target.organization
    if org is None:
        # Re-runs by the operator agent reuse this.
        return {
            **base,
            "profile": target.profile,
            "role_arn": target.role_arn,
            "external_id": target.external_id,
            "mfa_serial": target.mfa_serial,
        }
    # Organization: the reader identity plus the confirmed account list. External IDs
    # are left out (conservative); `awsccr agent rerun` refuses organization scopes.
    return {
        **base,
        "profile": org.profile or org.source_profile,
        "role_arn": org.role_arn,
        "mfa_serial": org.mfa_serial,
        "organization_id": access.org.organization_id if access.org else "",
        "member_role_name": org.member_role_name,
        "include_management": org.include_management,
        "accounts": list(access.org_accounts),
    }


# ------------------------------------------------------------------ config editors


@dataclass
class ConfigFile:
    name: str  # "context" or "mutelist"
    path: Path
    content: str
    active: bool
    summary: str
    error: str = ""
    archived: list[str] | None = None


def _commented(text: str) -> str:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        lines.append(line if not stripped or stripped.startswith("#") else f"# {line}")
    return OFF_NOTE + "\n".join(lines) + "\n"


def example(name: str) -> str:
    return _commented(EXAMPLES[name].read_text(encoding="utf-8"))


def validate(name: str, content: str) -> Any:
    """Parse and validate; returns the YAML data (``None`` = empty). Raises ValueError."""
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ValueError(f"not valid YAML: {exc}") from exc
    if data is None:
        return None
    if name == "context":
        parse_context(data, "context.yaml")
        return data
    if not isinstance(data, list):
        raise MutelistError("mutelist.yaml must be a YAML list of entries")
    catalog = default_catalog()
    for i, item in enumerate(data, 1):
        parse_entry(item, i, catalog)
    return data


def _summary(name: str, data: Any) -> str:
    if name == "context":
        ctx = parse_context(data, "context.yaml")
        env = ctx.environment or "not set"
        crit = "auto" if ctx.critical_data is None else str(ctx.critical_data).lower()
        return f"environment {env}, critical data {crit}, {len(ctx.resources)} override(s)"
    return f"{len(data or [])} entr{'y' if len(data or []) == 1 else 'ies'}"


def config_file(eng: eng_mod.Engagement, name: str, content: str | None = None) -> ConfigFile:
    path = eng.root / f"{name}.yaml"
    archived = sorted(p.name for p in eng.root.glob(f"{name}.yaml.off-*"))
    if not path.is_file():
        return ConfigFile(name, path, content or example(name), False, "off", archived=archived)
    text = path.read_text(encoding="utf-8")
    try:
        summary = _summary(name, validate(name, text))
        error = ""
    except (ValueError, ContextError, MutelistError) as exc:
        summary, error = "invalid", str(exc)
    return ConfigFile(
        name, path, text if content is None else content, True, summary, error, archived
    )


def save_config(eng: eng_mod.Engagement, name: str, content: str) -> str:
    """Validate and save; returns a short message. Raises ValueError on invalid content.

    Empty or comment-only content turns the feature off: an existing file is renamed
    to ``<name>.yaml.off-<UTC stamp>`` (kept, never deleted); no file is created.
    """
    data = validate(name, content)
    path = eng.root / f"{name}.yaml"
    if data is None:
        if not path.is_file():
            return f"{name}.yaml stays off (nothing to save)."
        archive = path.with_name(f"{name}.yaml.off-{now().strftime('%Y%m%dT%H%M%SZ')}")
        path.rename(archive)
        return f"{name}.yaml turned off; the previous file is kept as {archive.name}."
    path.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    return f"{name}.yaml saved ({_summary(name, data)}); it applies to the next scan."


# ------------------------------------------------------------------ results


def accounts(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Accounts of a run: ``accounts_status`` when present, else ``run.accounts``."""
    status = data.get("accounts_status") or {}
    if status.get("accounts"):
        return list(status["accounts"])
    out = []
    for a in data.get("run", {}).get("accounts", []) or []:
        out.append({**a, "status": a.get("status") or "SCANNED"})
    return out


def account_rows(run: Path, checks: list[dict[str, Any]], account: str) -> list[dict[str, Any]]:
    """Check rows limited to one account, from each check's per-task counts."""
    rows = []
    order = {s: i for i, s in enumerate(STATUSES)}
    for c in checks:
        doc_path = run / str(c.get("output_path", "")) / "all_resources.json"
        if not doc_path.is_file():
            continue
        doc = json.loads(doc_path.read_text(encoding="utf-8"))
        tasks = [t for t in doc.get("tasks", []) if str(t.get("account_id")) == account]
        if not tasks:
            continue
        status = min((str(t.get("status")) for t in tasks), key=lambda s: order.get(s, 9))
        muted = sum(
            1
            for r in doc.get("resources", [])
            if r.get("mute") and str(r.get("account_id")) == account
        )
        rows.append(
            {
                **c,
                "status": status,
                "resources_evaluated": sum(int(t.get("resources_evaluated") or 0) for t in tasks),
                "resources_vulnerable": sum(int(t.get("resources_vulnerable") or 0) for t in tasks),
                "errors": sum(int(t.get("errors") or 0) for t in tasks),
                "resources_muted": muted,
                "fully_muted": False,
            }
        )
    return rows


def exposure(run: Path) -> dict[str, Any] | None:
    path = run / "exposure.json"
    if not path.is_file():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


# ------------------------------------------------------------------ API calls (D-084)

SLOWEST_SHOWN = 10
REQUESTS_SHOWN = 500
REQUEST_SEARCH_KEYS = ("resource", "host", "path", "request_id", "operation", "cli", "params")


def find_requests(
    calls: list[dict[str, Any]], q: str = "", service: str = "", errors_only: bool = False
) -> tuple[list[dict[str, Any]], int]:
    """Requests matching a service and free text (resource, host, request ID, params)."""
    needle = q.strip().lower()
    hits = [
        c
        for c in calls
        if (not service or c.get("service") == service)
        and (not errors_only or c.get("outcome") not in ("ok", "retried"))
        and (
            not needle
            or any(
                needle in json.dumps(c.get(k, ""), default=str).lower() for k in REQUEST_SEARCH_KEYS
            )
        )
    ]
    return hits[:REQUESTS_SHOWN], len(hits)


def api_calls(
    run: Path, errors_only: bool = False, q: str = "", service: str = ""
) -> dict[str, Any] | None:
    """The run's AWS call log, rolled up per operation for the API calls tab."""
    path = run / "api_calls.json"
    if not path.is_file():
        return None
    calls: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8")).get("calls") or []
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for c in calls:
        key = (c.get("account_id", ""), c.get("region", ""), c["service"], c["operation"])
        g = groups.setdefault(
            key,
            {"account_id": key[0], "region": key[1], "service": key[2], "operation": key[3],
             "calls": 0, "pages": 0, "errors": 0, "ms": 0, "slowest_ms": 0, "outcomes": set()},
        )  # fmt: skip
        g["calls"] += 1
        g["pages"] += int(c.get("pages") or 0)
        g["errors"] += c.get("outcome") not in ("ok", "retried")
        g["ms"] += int(c.get("duration_ms") or 0)
        g["slowest_ms"] = max(g["slowest_ms"], int(c.get("duration_ms") or 0))
        g["outcomes"].add(str(c.get("outcome")))
    rows = [
        {**g, "outcomes": sorted(g["outcomes"], key=lambda o: (o == "ok", o)),
         "seconds": round(g["ms"] / 1000, 1)}
        for g in groups.values()
        if not errors_only or g["errors"]
    ]  # fmt: skip
    rows.sort(key=lambda g: (-g["errors"], -g["ms"], g["service"], g["operation"]))
    from awsccr.core.runner import api_call_stats

    requests, matched = find_requests(calls, q, service, errors_only)
    return {
        "stats": api_call_stats(calls),
        "groups": rows,
        "requests": requests,
        "requests_matched": matched,
        "services": sorted({str(c.get("service", "")) for c in calls}),
        "detailed": any("params" in c for c in calls),
        "slowest": sorted(
            (c for c in calls if not errors_only or c.get("outcome") != "ok"),
            key=lambda c: -int(c.get("duration_ms") or 0),
        )[:SLOWEST_SHOWN],
        "total_seconds": round(sum(int(c.get("duration_ms") or 0) for c in calls) / 1000, 1),
    }


# ------------------------------------------------------------------ attack paths (D-082)

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
NODE_W, NODE_H, NODE_GAP = 172, 62, 36


def attack_signals(run: Path) -> dict[str, Any] | None:
    """The run's attack signals (D-090); ``None`` for scans written before it."""
    path = run / "attack_signals.json"
    if not path.is_file():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def attack_paths(run: Path) -> dict[str, Any] | None:
    path = run / "attack_paths.json"
    if not path.is_file():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


ROLE_CHAINS_SHOWN = 200


def role_chains(run: Path) -> list[dict[str, Any]] | None:
    """Role chains from the run's IAM analysis (D-091); ``None`` when not produced."""
    path = run / "iam_analysis.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    chains = data.get("role_chains") if isinstance(data, dict) else None
    if not isinstance(chains, list):
        return None
    return [c for c in chains if isinstance(c, dict)]


def _clip(text: Any, limit: int) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[: limit - 1] + "\u2026"


def path_graph(path: dict[str, Any]) -> dict[str, Any]:
    """Layout for the small inline SVG of one path: a left-to-right chain of steps."""
    steps = list(path.get("steps") or [])
    nodes: list[dict[str, Any]] = [
        {
            "x": i * (NODE_W + NODE_GAP),
            "stage": str(s.get("stage") or ""),
            "label": _clip(s.get("resource_name") or s.get("resource_id"), 19),
            "kind": _clip(s.get("resource_type"), 26),
            "title": f"{s.get('stage')}: {s.get('resource_type')} "
            f"{s.get('resource_name') or s.get('resource_id')} - {s.get('evidence')}",
            "muted": bool(s.get("muted")),
        }
        for i, s in enumerate(steps)
    ]
    edges = [{"x1": n["x"] + NODE_W, "x2": nxt["x"] - 3} for n, nxt in itertools.pairwise(nodes)]
    width = max(len(nodes) * (NODE_W + NODE_GAP) - NODE_GAP, NODE_W)
    return {"nodes": nodes, "edges": edges, "width": width, "w": NODE_W, "h": NODE_H}


def path_counts(doc: dict[str, Any]) -> dict[str, int]:
    found = {s: 0 for s in SEVERITY_ORDER}
    for p in doc.get("resources") or []:
        sev = str(p.get("severity") or "")
        found[sev] = found.get(sev, 0) + 1
    return {k: v for k, v in found.items() if v}


# ------------------------------------------------------------------ compare


def diff_dir(eng: eng_mod.Engagement, base: str, head: str) -> Path:
    return eng.path("work") / "diffs" / f"{base}__{head}"
