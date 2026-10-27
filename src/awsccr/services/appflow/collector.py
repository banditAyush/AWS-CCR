"""Amazon AppFlow API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class AppFlowCollector(Collector):
    service = "appflow"

    def flows(self) -> list[dict[str, Any]]:
        """Flow summaries (ListFlows has no paginator)."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            token: str | None = None
            while True:
                kwargs: dict[str, Any] = {"maxResults": 100}
                if token:
                    kwargs["nextToken"] = token
                resp = self.call("list_flows", **kwargs)
                out.extend(resp.get("flows") or [])
                token = resp.get("nextToken")
                if not token:
                    return out

        return self.memo("flows", fetch)

    def flow(self, name: str) -> dict[str, Any]:
        return self.memo(("flow", name), lambda: self.call("describe_flow", flowName=name))
