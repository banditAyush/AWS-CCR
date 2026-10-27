"""Amazon WorkSpaces API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class WorkSpacesCollector(Collector):
    service = "workspaces"

    def workspaces(self) -> list[dict[str, Any]]:
        return self.memo("workspaces", lambda: self.paginate("describe_workspaces", "Workspaces"))
