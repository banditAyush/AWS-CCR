"""Secret detection and masking for evidence.

Output never contains a secret value. A finding records only its type, its
location (line number or key name) and a masked preview in which every
detected value is replaced by ``MASK``. Known non-secret prefixes (``AKIA``,
``ghp_`` ...) are kept because they identify the finding type.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MASK = "********"
PREVIEW_MAX = 120

# Key names whose values are treated as secrets regardless of content.
SENSITIVE_KEY = re.compile(
    r"(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|auth|session[_-]?key|client[_-]?secret|conn(ection)?[_-]?str)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Pattern:
    finding_type: str
    regex: re.Pattern[str]
    keep_prefix: int = 0  # characters of the match kept in the preview
    group: int = 0  # group holding the secret value


PATTERNS: tuple[_Pattern, ...] = (
    _Pattern(
        "Private key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
        ),
    ),
    _Pattern(
        "AWS access key ID", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), 4
    ),
    _Pattern(
        "AWS secret access key",
        re.compile(
            r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        group=1,
    ),
    _Pattern(
        "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"), 4
    ),
    _Pattern("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 4),
    _Pattern("Stripe key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"), 8),
    _Pattern("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), 4),
    _Pattern(
        "JSON web token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        3,
    ),
    _Pattern(
        "Credentials in URL",
        re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]+)@"),
        group=1,
    ),
    _Pattern(
        "Password or secret assignment",
        re.compile(
            r"(?i)(?:^|[\s;,{(\"'])(?:export\s+)?[A-Za-z0-9_.-]*"
            r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|"
            r"client[_-]?secret|auth[_-]?key)[A-Za-z0-9_.-]*[\"']?\s*(?:=|:|\s-p\s?)\s*"
            r"[\"']?([^\s\"';,]{4,})"
        ),
        group=1,
    ),
    _Pattern(
        "Password command-line flag",
        re.compile(r"(?:^|\s)(?:--password[= ]|-p)([^\s\"']{4,})"),
        group=1,
    ),
)


@dataclass(frozen=True)
class SecretFinding:
    finding_type: str
    location: str
    preview: str

    def as_dict(self) -> dict[str, str]:
        return {
            "finding_type": self.finding_type,
            "location": self.location,
            "preview": self.preview,
        }


def _spans(text: str) -> list[tuple[int, int, int, str]]:
    """Return (start, end, keep_prefix, type) spans of secret values in text."""
    spans: list[tuple[int, int, int, str]] = []
    for pat in PATTERNS:
        for m in pat.regex.finditer(text):
            start, end = m.span(pat.group)
            if start < 0 or end <= start:
                continue
            spans.append((start, end, pat.keep_prefix, pat.finding_type))
    spans.sort()
    merged: list[tuple[int, int, int, str]] = []
    for s in spans:
        if merged and s[0] < merged[-1][1]:
            prev = merged[-1]
            merged[-1] = (prev[0], max(prev[1], s[1]), min(prev[2], s[2]), prev[3])
        else:
            merged.append(s)
    return merged


def scrub_text(text: str) -> str:
    """Replace every detected secret value in ``text`` with the mask."""
    out: list[str] = []
    pos = 0
    for start, end, keep, _ in _spans(text):
        out.append(text[pos:start])
        out.append(text[start : start + keep] + MASK)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _preview(line: str) -> str:
    scrubbed = scrub_text(line.strip())
    return scrubbed if len(scrubbed) <= PREVIEW_MAX else scrubbed[: PREVIEW_MAX - 3] + "..."


def scan_text(text: str, source: str = "") -> list[SecretFinding]:
    """Find secrets in free text. Locations are line numbers (1-based)."""
    findings: list[SecretFinding] = []
    lines = text.splitlines() or [text]
    offsets: list[int] = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1
    seen: set[tuple[str, int]] = set()
    for start, _, _, ftype in _spans(text):
        lineno = max(i for i, off in enumerate(offsets) if off <= start) + 1
        if (ftype, lineno) in seen:
            continue
        seen.add((ftype, lineno))
        location = f"{source} line {lineno}".strip()
        findings.append(SecretFinding(ftype, location, _preview(lines[lineno - 1])))
    return findings


def scan_mapping(values: Mapping[str, Any], source: str = "") -> list[SecretFinding]:
    """Find secrets in key/value pairs (e.g. environment variables).

    A key whose name looks sensitive is always reported; otherwise the value
    is scanned for secret patterns. The preview never contains the value.
    """
    findings: list[SecretFinding] = []
    for key in sorted(values):
        value = "" if values[key] is None else str(values[key])
        location = f"{source} key {key}".strip()
        if SENSITIVE_KEY.search(key) and value:
            findings.append(SecretFinding("Sensitive key name", location, f"{key}={MASK}"))
            continue
        for f in scan_text(value):
            findings.append(SecretFinding(f.finding_type, location, f"{key}={MASK}"))
            break
    return findings


def masked_mapping(values: Mapping[str, Any]) -> dict[str, str]:
    """Return a copy with every value masked (keys kept for context)."""
    return {k: MASK for k in sorted(values)}
