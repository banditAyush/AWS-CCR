"""Tests for the pre-commit AWS identifier blocker."""

from __future__ import annotations

import check_no_aws_identifiers as hook

KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
REAL_LOOKING = "2109" + "87654321"


def test_access_key_blocked_everywhere() -> None:
    assert hook.scan_text("src/x.py", f"key = '{KEY}'")
    assert hook.scan_text("tests/x.py", f"key = '{KEY}'")
    assert hook.scan_text("a.py", "ASIA" + "Q" * 16)


def test_account_id_blocked() -> None:
    assert hook.scan_text("src/x.py", f"account = {REAL_LOOKING}")
    assert hook.scan_text("tests/x.py", f"account = {REAL_LOOKING}")


def test_arn_with_account_blocked() -> None:
    problems = hook.scan_text("docs/a.md", f"arn:aws:iam::{REAL_LOOKING}:role/x")
    assert any("ARN" in p for p in problems)


def test_fake_account_allowed_only_in_tests_and_docs() -> None:
    fake = "123456789012"
    assert hook.scan_text("tests/test_a.py", f"arn:aws:iam::{fake}:role/x") == []
    assert hook.scan_text("CLAUDE.md", f"e.g. `{fake}`") == []
    assert hook.scan_text("docs/RUNBOOK.md", fake) == []
    assert hook.scan_text("src/awsccr/x.py", fake)
    assert hook.scan_text("config/settings.example.yaml", fake)
    assert hook.scan_text("docs/sub/x.md", fake)
    # Real-looking IDs are blocked in docs too.
    assert hook.scan_text("docs/RUNBOOK.md", REAL_LOOKING)


def test_longer_numbers_not_flagged() -> None:
    assert hook.scan_text("src/x.py", "ts = 1234567890123") == []
    assert hook.scan_text("src/x.py", "AKIAX") == []
