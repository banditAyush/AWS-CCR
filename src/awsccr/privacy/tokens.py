"""Stable pseudonym tokens for one engagement (D-055).

Each real value gets one typed token (``ACCOUNT-1``, ``IAM-USER-3``, ``SG-2``). The map
is stored in the engagement's ``vault/`` (owner-only) so tokens stay identical across
runs, and so the final report can be re-identified locally.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

TOKEN_RE = re.compile(r"(?<![A-Za-z0-9-])([A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*-\d+)(?!\d)")


def token_type(raw: str) -> str:
    """'iam-user' -> 'IAM-USER'; anything odd becomes 'NAME'."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-").upper()
    if not cleaned or not cleaned[0].isalpha():
        return "NAME"
    return cleaned[:24]


@dataclass
class TokenMap:
    forward: dict[str, str] = field(default_factory=dict)  # real -> token
    reverse: dict[str, str] = field(default_factory=dict)  # token -> real
    counters: dict[str, int] = field(default_factory=dict)
    # Tokens the user marked as common words: still masked, no longer flagged as leaks (D-102).
    common: set[str] = field(default_factory=set)

    def token(self, real: str, kind: str) -> str:
        if real in self.forward:
            return self.forward[real]
        if real in self.reverse:  # already a token
            return real
        kind = token_type(kind)
        self.counters[kind] = self.counters.get(kind, 0) + 1
        tok = f"{kind}-{self.counters[kind]}"
        self.forward[real] = tok
        self.reverse[tok] = real
        return tok

    def unmask(self, text: str) -> str:
        return TOKEN_RE.sub(lambda m: self.reverse.get(m.group(1), m.group(1)), text)

    # ------------------------------------------------------------- persistence

    @classmethod
    def load(cls, path: Path) -> TokenMap:
        if not path.is_file():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        forward = {str(k): str(v) for k, v in data.get("forward", {}).items()}
        return cls(
            forward=forward,
            reverse={v: k for k, v in forward.items()},
            counters={str(k): int(v) for k, v in data.get("counters", {}).items()},
            common={str(t) for t in data.get("common", [])},
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            data: dict[str, object] = {"forward": self.forward, "counters": self.counters}
            if self.common:
                data["common"] = sorted(self.common)
            json.dump(data, fh, indent=1)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
