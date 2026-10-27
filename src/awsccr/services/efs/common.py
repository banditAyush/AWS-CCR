"""Helpers shared by the EFS checks."""

from __future__ import annotations

from typing import Any

from awsccr.services.backup.common import Ident, labelled


def fs_ident(fs: dict[str, Any]) -> Ident:
    fs_id = str(fs["FileSystemId"])
    return labelled(fs.get("Name"), fs_id), fs_id, str(fs.get("FileSystemArn", ""))
