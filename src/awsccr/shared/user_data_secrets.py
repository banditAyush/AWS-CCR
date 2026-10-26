"""User-data secret scanning (owner: EC2-05; reused by ASG-01).

Decodes base64 user data (plain, gzip, or MIME multipart) and scans it with
``core.redact``. Only findings (type, location, masked preview) leave this
module; the decoded text is never returned or stored.
"""

from __future__ import annotations

import base64
import binascii
import email
import gzip
import zlib
from dataclasses import dataclass

from awsccr.core.redact import SecretFinding, scan_text

MAX_DECODED_BYTES = 1_000_000  # user data is capped at 16 KB; this bounds decompression


@dataclass(frozen=True)
class UserDataScan:
    present: bool
    size_bytes: int
    findings: list[SecretFinding]
    decode_note: str = ""


def _decompress(raw: bytes) -> tuple[bytes, str]:
    if raw[:2] == b"\x1f\x8b":
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d.decompress(raw, MAX_DECODED_BYTES)
            return out, "gzip-compressed"
        except (OSError, zlib.error, gzip.BadGzipFile):
            return raw, "gzip header but could not decompress"
    return raw, ""


def _parts(text: str) -> list[tuple[str, str]]:
    """Split MIME multipart user data into (label, text) parts."""
    head = text.lstrip()[:2048].lower()
    if "content-type: multipart" not in head and not head.startswith("mime-version"):
        return [("", text)]
    msg = email.message_from_string(text)
    if not msg.is_multipart():
        return [("", text)]
    parts: list[tuple[str, str]] = []
    for i, part in enumerate(msg.walk()):
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        payload, _ = _decompress(payload)
        label = f"part {i} ({part.get_content_type()})"
        parts.append((label, payload.decode("utf-8", errors="replace")))
    return parts or [("", text)]


def scan_user_data(encoded: str | None, source: str = "userData") -> UserDataScan:
    """Scan base64 user data. Returns findings only, never the content."""
    if not encoded:
        return UserDataScan(present=False, size_bytes=0, findings=[])
    try:
        raw = base64.b64decode(encoded, validate=False)
    except (binascii.Error, ValueError):
        return UserDataScan(
            True, len(encoded), scan_text(encoded, source), "not valid base64; scanned as text"
        )
    raw, note = _decompress(raw)
    text = raw.decode("utf-8", errors="replace")
    findings: list[SecretFinding] = []
    for label, part in _parts(text):
        where = f"{source} {label}".strip()
        findings.extend(scan_text(part, where))
    return UserDataScan(present=True, size_bytes=len(raw), findings=findings, decode_note=note)
