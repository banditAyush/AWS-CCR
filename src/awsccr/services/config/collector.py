"""AWS Config API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class ConfigCollector(Collector):
    service = "config"

    def recorders(self) -> list[dict[str, Any]]:
        return self.memo(
            "recorders",
            lambda: list(
                self.call("describe_configuration_recorders").get("ConfigurationRecorders", [])
            ),
        )

    def recorder_status(self) -> dict[str, dict[str, Any]]:
        """Recorder name -> status."""
        return self.memo(
            "recorder_status",
            lambda: {
                str(s["name"]): s
                for s in self.call("describe_configuration_recorder_status").get(
                    "ConfigurationRecordersStatus", []
                )
            },
        )

    def delivery_channels(self) -> list[dict[str, Any]]:
        return self.memo(
            "delivery_channels",
            lambda: list(self.call("describe_delivery_channels").get("DeliveryChannels", [])),
        )
