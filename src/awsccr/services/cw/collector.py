"""CloudWatch, CloudWatch Logs and EventBridge API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class CwCollector(Collector):
    service = "cloudwatch"

    def alarms(self) -> list[dict[str, Any]]:
        """Metric and composite alarms; each carries ``_kind`` (metric | composite)."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            for page in self.pages("describe_alarms", AlarmTypes=["MetricAlarm", "CompositeAlarm"]):
                out += [{**a, "_kind": "metric"} for a in page.get("MetricAlarms", [])]
                out += [{**a, "_kind": "composite"} for a in page.get("CompositeAlarms", [])]
            return out

        return self.memo("alarms", fetch)

    def alarms_for_metric(self, metric: str, namespace: str) -> list[dict[str, Any]]:
        return self.memo(
            ("for_metric", metric, namespace),
            lambda: list(
                self.call("describe_alarms_for_metric", MetricName=metric, Namespace=namespace).get(
                    "MetricAlarms", []
                )
            ),
        )

    def metric_filters(self, log_group: str) -> list[dict[str, Any]]:
        return self.memo(
            ("filters", log_group),
            lambda: self.paginate(
                "describe_metric_filters", "metricFilters", service="logs", logGroupName=log_group
            ),
        )

    def event_buses(self) -> list[dict[str, Any]]:
        """EventBridge (CloudWatch Events) buses with their resource policies."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            kwargs: dict[str, Any] = {}
            while True:
                resp = self.call("list_event_buses", service="events", **kwargs)
                out.extend(resp.get("EventBuses", []))
                token = resp.get("NextToken")
                if not token:
                    return out
                kwargs = {"NextToken": token}

        return self.memo("event_buses", fetch)

    def event_bus_policy(self, name: str) -> str | None:
        """The bus resource policy (DescribeEventBus), or None when it has none."""
        return self.memo(
            ("bus_policy", name),
            lambda: (
                self.call("describe_event_bus", service="events", Name=name).get("Policy") or None
            ),
        )
