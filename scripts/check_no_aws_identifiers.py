"""Pre-commit hook: block AWS access keys, 12-digit account IDs and account ARNs.

The documented fake account ID (1234567890 followed by 12) is allowed only in
files under ``tests/`` and in Markdown documentation (``CLAUDE.md``,
``docs/*.md``), which names it as the test placeholder. Any other 12-digit
number is blocked everywhere.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path, PurePosixPath

ACCESS_KEY = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
ARN_WITH_ACCOUNT = re.compile(r"arn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):")
FAKE_ACCOUNT_ID = "1234567890" + "12"
FAKE_ALLOWED = ("tests/",)
FAKE_ALLOWED_FILES = {"CLAUDE.md"}
FAKE_ALLOWED_DOCS = re.compile(r"^docs/[^/]+\.md$")
BINARY_SUFFIXES = {".xlsx", ".xls", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip"}


def fake_allowed(path: str) -> bool:
    posix = PurePosixPath(path).as_posix()
    return (
        posix in FAKE_ALLOWED_FILES
        or posix.startswith(FAKE_ALLOWED)
        or bool(FAKE_ALLOWED_DOCS.match(posix))
    )


def scan_text(path: str, text: str) -> list[str]:
    problems: list[str] = []
    allow_fake = fake_allowed(path)
    for lineno, line in enumerate(text.splitlines(), start=1):
        if ACCESS_KEY.search(line):
            problems.append(f"{path}:{lineno}: AWS access key ID pattern")
        for match in ACCOUNT_ID.finditer(line):
            if match.group(0) == FAKE_ACCOUNT_ID and allow_fake:
                continue
            problems.append(f"{path}:{lineno}: 12-digit AWS account ID")
        for match in ARN_WITH_ACCOUNT.finditer(line):
            if match.group(1) == FAKE_ACCOUNT_ID and allow_fake:
                continue
            problems.append(f"{path}:{lineno}: ARN containing an account ID")
    return problems


def main(argv: list[str] | None = None) -> int:
    paths = sys.argv[1:] if argv is None else argv
    problems: list[str] = []
    for path in paths:
        p = Path(path)
        if p.suffix.lower() in BINARY_SUFFIXES or not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        problems.extend(scan_text(path, text))
    for problem in problems:
        print(problem)
    if problems:
        print(f"Blocked: remove AWS identifiers (use {FAKE_ACCOUNT_ID} under tests/ only).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
