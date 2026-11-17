"""Pseudonymise a run before AI agents read it; verify; re-identify locally (D-055).

Two passes over a run's JSON output:

1. **Collect** identifiers that only structure reveals: resource names and IDs,
   name-like detail fields (users, groups, buckets, descriptions, ...), the resource
   part of customer ARNs, and the client name.
2. **Replace** them everywhere (JSON keys and values, CSV text), then replace
   pattern-shaped identifiers: account IDs, AWS resource IDs, IAM unique IDs, UUIDs,
   IP addresses, emails and customer hostnames.

AWS-owned values (regions, service principals, AWS managed policies, enum values) are
kept so the masked output stays meaningful. ``verify`` re-scans the masked copy for
any real value from the token map and any identifier pattern; agents start only after
a clean verify.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsccr.privacy.tokens import TOKEN_RE, TokenMap

# --------------------------------------------------------------------- patterns

ARN_RE = re.compile(r"arn:aws[a-z-]*:([a-z0-9-]+):([a-z0-9-]*):([0-9]{12}|aws)?:([^\s\"',;]+)")
ACCOUNT_RE = re.compile(r"(?<![0-9A-Za-z-])[0-9]{12}(?![0-9])")
IAM_ID_RE = re.compile(r"\b(?:AIDA|AROA|ANPA|AGPA|AIPA|ANVA|ASCA|AKIA|ASIA|APKA)[A-Z0-9]{12,20}\b")
RESOURCE_ID_RE = re.compile(
    r"\b(i|vol|snap|sg|subnet|vpc|eni|igw|rtb|acl|ami|pcx|vpce|nat|tgw|tgw-attach|eipalloc|"
    r"eipassoc|lt|fs|fsap|dopt|eigw|cgw|vgw|vpn|key|aclassoc|rtbassoc|subnetassoc|ip|pl|"
    r"fw|db|cluster|elb|lb|r|e|d)-[0-9a-f]{8,17}\b"
)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(
    r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])"
)
HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|in|co|cloud|dev|app|biz|info|us|uk|de|ai|internal|local|tech|aws)\b",
    re.IGNORECASE,
)
KEEP_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1", "169.254.169.254"}  # noqa: S104 (kept unmasked, not a bind address)
KEEP_HOSTS = {
    "amazonaws.com",
    "acs.amazonaws.com",
    "s3.amazonaws.com",
    "aws.amazon.com",
    "docs.aws.amazon.com",
    "console.aws.amazon.com",
    "amazon.com",
    "github.com",
    "rhinosecuritylabs.com",  # iam_analysis rule references (D-081)
}
SERVICE_PRINCIPAL_RE = re.compile(r"^[a-z0-9-]+\.amazonaws\.com$")  # lambda.amazonaws.com

# Detail keys whose values are customer names (in addition to *_name / *_names).
NAME_KEYS = {
    "user", "users", "name", "names", "group", "groups", "via_group", "members", "member",
    "role", "roles", "bucket", "buckets", "s3_bucket", "target_bucket", "legacy_bucket",
    "description", "Description", "alias", "aliases", "domain", "domains", "email", "emails",
    "owner", "username", "trail", "trails", "covering_trails", "effective_trails",
    "logging_trails_with_global_events", "admin_groups", "cluster", "topic", "queue",
    "function", "repository", "subnet_group", "parameter_group", "security_configuration",
    "log_group", "hostname", "host", "endpoint", "endpoints",
}  # fmt: skip
GENERIC = {
    "default", "root", "n/a", "none", "null", "true", "false", "*", "all", "any", "global",
    "unknown", "user", "role", "group", "policy", "catalog", "database",
}  # fmt: skip
# AWS's own path words, as in ``/aws/lambda/x`` and ``role/aws-service-role/x``. Taken as client
# values they turned ``arn:aws:`` and ``aws lambda ...`` into tokens and failed every leak check
# (D-101). Only the exact word is exempt: ``aws-prod-logs`` is still a client name.
AWS_WORDS = {
    "aws", "aws-service-role", "aws-reserved", "service-role", "lambda", "rds", "vpc", "ecs",
    "eks", "events", "apigateway", "api-gateway", "codebuild", "cloudtrail", "kinesisfirehose",
    "vendedlogs", "states", "batch", "elasticbeanstalk", "sagemaker", "glue", "transfer",
}  # fmt: skip
ENUM_RE = re.compile(r"^[A-Z0-9_]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
CIDR_ANY = {"0.0.0.0/0", "::/0"}
REGION_RE = re.compile(r"\b(?:us|eu|ap|sa|ca|me|af|il|mx|cn|us-gov)-[a-z]+-\d\b")
RESOURCE_KEYS = {"resource_name", "resource_id", "resource_type", "resource_arn"}
METADATA_KEYS = {"check", "tasks", "provenance"}  # tool metadata: not collected from
UNMASKED_KEYS = {"check", "provenance"}  # catalog metadata and hashes: copied unchanged

# Accepted-risk mutes (D-077): ``reason`` and ``approved_by`` are free text (approved_by
# usually names a person) and mutelist resource globs can carry client names that no
# pattern recognises. The masked copy keeps only these fields; verify enforces it.
MUTE_KEPT = ("entry", "expires")
MUTELIST_ITEM_KEPT = ("entry", "check", "expires")
MUTELIST_ITEM_LISTS = ("expired", "unused")


def _is_name_key(key: str) -> bool:
    return key in NAME_KEYS or key.endswith(("_name", "_names"))


def _aws_owned(value: str) -> bool:
    low = value.strip().lower()
    return low in AWS_WORDS or bool(SERVICE_PRINCIPAL_RE.match(low))


def _is_identifier(value: str) -> bool:
    v = value.strip()
    if len(v) < 3 or v.lower() in GENERIC or v in CIDR_ANY or _aws_owned(v):
        return False
    if ENUM_RE.match(v) or DATE_RE.match(v) or TOKEN_RE.fullmatch(v):
        return False
    return not v.startswith("****")  # already masked key IDs


@dataclass
class Collected:
    names: dict[str, str] = field(default_factory=dict)  # real -> kind
    keep: set[str] = field(default_factory=set)  # AWS-owned names never masked

    def add(self, value: Any, kind: str) -> None:
        if isinstance(value, str) and _is_identifier(value) and value not in self.keep:
            self.names.setdefault(value, kind)


def _collect_arn(text: str, found: Collected) -> None:
    for m in ARN_RE.finditer(text):
        service, _region, account, resource = m.groups()
        if account == "aws" or (not account and service == "iam"):
            # AWS managed policy / role: keep, and never mask its name elsewhere.
            found.keep.add(resource.rsplit("/", 1)[-1])
            continue
        parts = re.split(r"([/:])", resource, maxsplit=1)
        rtype, sep, rest = (parts[0], parts[1], parts[2]) if len(parts) == 3 else (resource, "", "")
        name = rest if sep else rtype
        kind = f"{service}-{rtype}" if sep else service
        for part in [name, *name.split("/")]:
            if part and not RESOURCE_ID_RE.fullmatch(part) and not UUID_RE.fullmatch(part):
                found.add(part, kind)


def _walk_collect(obj: Any, found: Collected, key: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in METADATA_KEYS:
                continue
            if k in RESOURCE_KEYS:
                if k == "resource_arn" and isinstance(v, str):
                    _collect_arn(v, found)
                continue
            _walk_collect(v, found, str(k))
    elif isinstance(obj, list):
        for v in obj:
            _walk_collect(v, found, key)
    elif isinstance(obj, str):
        _collect_arn(obj, found)
        if _is_name_key(key):
            found.add(obj, key.removesuffix("s") if key.endswith("names") else key)


def _synthetic(res: dict[str, Any]) -> bool:
    """An account- or region-level setting whose name our checks generate."""
    rid, acct = str(res.get("resource_id", "")), str(res.get("account_id", ""))
    if not acct or acct not in rid:
        return False
    if not rid.startswith("arn:"):
        return True
    m = ARN_RE.match(rid)
    rest = re.split(r"[/:]", m.group(4), maxsplit=1)[-1] if m else ""
    return not _is_identifier(rest) or rest == m.group(4) if m else True


def _client_parts(doc: Any) -> list[Any]:
    """The parts of an output document that can carry client identifiers."""
    if not isinstance(doc, dict):
        return []
    parts: list[Any] = [doc.get("resources"), doc.get("evidence")]
    # Run-level artifacts listing identities beyond ``resources`` (iam_analysis, D-081).
    parts += [doc.get("principals"), doc.get("admins")]
    # Role chains (D-091): start/target names and every hop's principal ARNs.
    parts.append(doc.get("role_chains"))
    # Attack paths (D-082): every resource a path passes through, so names inside steps
    # (and in the narrative text built from them) are collected and replaced.
    resources = doc.get("resources")
    if isinstance(resources, list):
        parts += [r.get("steps") for r in resources if isinstance(r, dict)]
    run = doc.get("run")
    if isinstance(run, dict):
        parts.append({"client_name": run.get("client")})
        parts.append([{"account_name": a.get("name")} for a in run.get("accounts", []) or []])
    return [p for p in parts if p]


def _composite(name: str, others: set[str]) -> bool:
    """True if ``name`` is only other identifiers, masked key IDs and generic words."""
    rest = name
    for other in sorted(others - {name}, key=len, reverse=True):
        rest = rest.replace(other, " ")
    for rx in (ARN_RE, RESOURCE_ID_RE, IAM_ID_RE, UUID_RE, ACCOUNT_RE, REGION_RE):
        rest = rx.sub(" ", rest)
    rest = re.sub(r"\*{4}[A-Za-z0-9]{0,8}", " ", rest)
    words = [w for w in re.split(r"[\s/(),:]+", rest) if w]
    return all(w.lower() in GENERIC or _aws_owned(w) for w in words)


def collect(docs: Iterable[Any]) -> Collected:
    found = Collected()
    parts = [p for doc in docs for p in _client_parts(doc)]
    for part in parts:  # AWS-owned names first, so they are never collected as customer names
        _walk_collect(part, Collected(keep=found.keep))
    for part in parts:
        for res in part if isinstance(part, list) else []:
            if not isinstance(res, dict) or "resource_type" not in res or _synthetic(res):
                continue
            kind = str(res.get("resource_type") or "resource")
            for value in (res.get("resource_name"), res.get("resource_id")):
                if isinstance(value, str) and not value.startswith("arn:"):
                    found.add(value, kind)
        _walk_collect(part, found)
    names = set(found.names)
    for name in list(found.names):
        if name in found.keep or REGION_RE.fullmatch(name) or _composite(name, names):
            del found.names[name]
    return found


# --------------------------------------------------------------------- masking


class Masker:
    def __init__(self, tokens: TokenMap, collected: Collected | None = None) -> None:
        self.tokens = tokens
        if collected:
            for real, kind in collected.names.items():
                tokens.token(real, kind)
        known = sorted(
            # An older map may hold AWS words: they stay for unmasking, but are not masked.
            (r for r in tokens.forward if not TOKEN_RE.fullmatch(r) and not _aws_owned(r)),
            key=len,
            reverse=True,
        )
        self._known = (
            re.compile(
                r"(?<![A-Za-z0-9_-])("
                + "|".join(re.escape(k) for k in known)
                + r")(?![A-Za-z0-9_-])"
            )
            if known
            else None
        )

    def text(self, value: str) -> str:
        t = self.tokens
        if self._known:
            value = self._known.sub(lambda m: t.forward[m.group(1)], value)
        value = IAM_ID_RE.sub(lambda m: t.token(m.group(0), "iam-id"), value)
        value = RESOURCE_ID_RE.sub(lambda m: t.token(m.group(0), m.group(1)), value)
        value = UUID_RE.sub(lambda m: t.token(m.group(0), "uuid"), value)
        value = ACCOUNT_RE.sub(lambda m: t.token(m.group(0), "account"), value)
        value = EMAIL_RE.sub(lambda m: t.token(m.group(0), "email"), value)
        value = IPV4_RE.sub(
            lambda m: m.group(0) if m.group(1) in KEEP_IPS else t.token(m.group(1), "ip"), value
        )
        return HOST_RE.sub(self._host, value)

    def _host(self, m: re.Match[str]) -> str:
        host = m.group(0)
        low = host.lower()
        if low in KEEP_HOSTS or SERVICE_PRINCIPAL_RE.match(low) or TOKEN_RE.search(host):
            return host
        if low.endswith((".json", ".yaml", ".csv")):
            return host
        return self.tokens.token(host, "host")

    def value(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {
                self.text(str(k)): (v if k in UNMASKED_KEYS else self.value(v))
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [self.value(v) for v in obj]
        return obj


# --------------------------------------------------------------------- free text


def _mutelist_block(block: dict[str, Any]) -> dict[str, Any]:
    out = dict(block)
    for key in MUTELIST_ITEM_LISTS:
        items = out.get(key)
        if isinstance(items, list):
            out[key] = [
                {k: i[k] for k in MUTELIST_ITEM_KEPT if k in i} if isinstance(i, dict) else i
                for i in items
            ]
    return out


def strip_free_text(obj: Any) -> Any:
    """Drop accepted-risk free text (mute reason/approved_by, mutelist globs), D-077."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "mute" and isinstance(v, dict):
                out[k] = {f: v[f] for f in MUTE_KEPT if f in v}
            elif k == "mutelist" and isinstance(v, dict):
                out[k] = _mutelist_block(v)
            else:
                out[k] = strip_free_text(v)
        return out
    if isinstance(obj, list):
        return [strip_free_text(v) for v in obj]
    return obj


def _free_text_left(obj: Any) -> bool:
    """True if a mute or mutelist block still carries fields the masked copy must drop."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "mute" and isinstance(v, dict) and set(v) - set(MUTE_KEPT):
                return True
            if k == "mutelist" and isinstance(v, dict):
                for key in MUTELIST_ITEM_LISTS:
                    for item in v.get(key) or []:
                        if isinstance(item, dict) and set(item) - set(MUTELIST_ITEM_KEPT):
                            return True
            if _free_text_left(v):
                return True
    elif isinstance(obj, list):
        return any(_free_text_left(v) for v in obj)
    return False


# --------------------------------------------------------------------- run level

MASKED_SUFFIXES = (".json", ".csv")
# Audit logs stay with the raw run only: agents do not need them (D-084).
# They hold real identifiers and exact request parameters (D-095): never masked or copied.
UNMASKED_FILES = frozenset({"api_calls.json", "api_calls.csv", "api_calls_summary.csv"})


@dataclass
class MaskResult:
    masked_dir: Path
    files: int
    tokens_added: int
    problems: list[str]


def mask_run(run_dir: Path, masked_root: Path, map_path: Path) -> MaskResult:
    """Write a pseudonymised copy of ``run_dir`` under ``masked_root/<timestamp>``."""
    files = sorted(
        p
        for p in run_dir.rglob("*")
        if p.suffix in MASKED_SUFFIXES and p.is_file() and p.name not in UNMASKED_FILES
    )
    docs = [
        strip_free_text(json.loads(p.read_text(encoding="utf-8")))
        for p in files
        if p.suffix == ".json"
    ]
    tokens = TokenMap.load(map_path)
    before = len(tokens.forward)
    masker = Masker(tokens, collect(docs))
    target = masked_root / run_dir.name
    if target.exists():
        shutil.rmtree(target)
    for path in files:
        out = target / path.relative_to(run_dir)
        out.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix == ".json":
            data = masker.value(strip_free_text(json.loads(path.read_text(encoding="utf-8"))))
            out.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
        else:
            out.write_text(masker.text(path.read_text(encoding="utf-8")), encoding="utf-8")
    tokens.save(map_path)
    return MaskResult(target, len(files), len(tokens.forward) - before, verify(target, tokens))


def _real_pattern(tokens: TokenMap) -> re.Pattern[str] | None:
    """One compiled prefix-trie pattern for every real value in the map (or None).

    One pattern per real value recompiled thousands of patterns per file (re cache holds
    512) and took minutes.
    """
    reals = [
        real
        for real, token in tokens.forward.items()
        if len(real) >= 3 and not _aws_owned(real) and token not in tokens.common
    ]
    if not reals:
        return None
    return re.compile(r"(?<![A-Za-z0-9_-])" + _trie_pattern(reals) + r"(?![A-Za-z0-9_-])")


def pattern_problems(text: str) -> list[str]:
    """Identifier patterns left in ``text`` (tokens themselves are fine). Never echoes them."""
    scrubbed = TOKEN_RE.sub("", text)
    checks = [
        ("account ID", ACCOUNT_RE),
        ("IAM unique ID", IAM_ID_RE),
        ("resource ID", RESOURCE_ID_RE),
        ("UUID", UUID_RE),
        ("email", EMAIL_RE),
    ]
    problems = [f"{label} left unmasked" for label, rx in checks if rx.search(scrubbed)]
    if any(m.group(1) not in KEEP_IPS for m in IPV4_RE.finditer(scrubbed)):
        problems.append("IP address left unmasked")
    return problems


REAL_VALUE_PROBLEM = "a real identifier from the token map is still present"


def real_values_in(text: str, tokens: TokenMap) -> list[re.Match[str]]:
    """Each place ``text`` holds a real value from the map. For local display only."""
    real_re = _real_pattern(tokens)
    return list(real_re.finditer(text)) if real_re is not None else []


def can_be_common_word(value: str) -> bool:
    """An account ID, ARN, IP, email and the like is an identifier whatever the user says."""
    return not pattern_problems(value) and not value.startswith("arn:")


def text_problems(text: str, tokens: TokenMap) -> list[str]:
    """Problems in one piece of text a person typed, as ``verify`` finds them in a file."""
    problems = pattern_problems(text)
    real_re = _real_pattern(tokens)
    if real_re is not None and real_re.search(text):
        problems.append(REAL_VALUE_PROBLEM)
    return problems


def verify(masked_dir: Path, tokens: TokenMap, skip: Collection[str] = ()) -> list[str]:
    """Problems found in a masked copy: real values from the map or identifier patterns.

    ``skip`` names top-level folders to leave out.
    """
    problems: list[str] = []
    real_re = _real_pattern(tokens)
    for path in sorted(masked_dir.rglob("*")):
        if not path.is_file() or path.relative_to(masked_dir).parts[0] in skip:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(masked_dir)
        if path.suffix == ".json":  # catalog metadata is copied unchanged and not scanned
            data = json.loads(text)
            if _free_text_left(data):
                problems.append(f"{rel}: accepted-risk free text (reason, approver) left in")
            text = json.dumps(_drop_keys(data, UNMASKED_KEYS))
        problems += [f"{rel}: {problem}" for problem in pattern_problems(text)]
        if real_re is not None and real_re.search(text):
            problems.append(f"{rel}: {REAL_VALUE_PROBLEM}")
    return problems


def _trie_pattern(words: list[str]) -> str:
    """Regex matching any of ``words``, factored by common prefix so matching stays fast.

    Backtracking into shorter alternatives is kept, so a word that fails the trailing
    boundary still lets a shorter word that is its prefix match (same as one search each).
    """
    trie: dict[str, Any] = {}
    for word in words:
        node = trie
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def build(node: dict[str, Any]) -> str:
        ends = "" in node
        branches = [re.escape(ch) + build(child) for ch, child in node.items() if ch != ""]
        if not branches:
            return ""
        body = branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"
        if ends:
            return "(?:" + body + ")?"
        return body

    return build(trie)


def _drop_keys(obj: Any, keys: set[str]) -> Any:
    if isinstance(obj, dict):
        return {k: _drop_keys(v, keys) for k, v in obj.items() if k not in keys}
    if isinstance(obj, list):
        return [_drop_keys(v, keys) for v in obj]
    return obj


def unmask_tree(src: Path, dst: Path, tokens: TokenMap) -> int:
    """Copy ``src`` (file or folder) to ``dst`` with tokens replaced by real values."""
    files = [src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file())
    for path in files:
        out = dst if src.is_file() else dst / path.relative_to(src)
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            shutil.copyfile(path, out)
            continue
        out.write_text(tokens.unmask(text), encoding="utf-8")
    return len(files)
