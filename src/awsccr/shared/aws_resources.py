"""Small helpers shared by collectors and checks."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


def tag_value(tags: Iterable[Mapping[str, Any]] | None, key: str) -> str | None:
    for tag in tags or []:
        if tag.get("Key") == key:
            value = tag.get("Value")
            return None if value is None else str(value)
    return None


def name_from_tags(tags: Iterable[Mapping[str, Any]] | None, default: str) -> str:
    """The ``Name`` tag, or ``default`` when it is missing or empty."""
    return tag_value(tags, "Name") or default
