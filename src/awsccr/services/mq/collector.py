"""Amazon MQ API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class MqCollector(Collector):
    service = "mq"

    def brokers(self) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            summaries = self.paginate("list_brokers", "BrokerSummaries")
            return [dict(self.call("describe_broker", BrokerId=s["BrokerId"])) for s in summaries]

        return self.memo("brokers", fetch)

    def engine_versions(self, engine_type: str) -> list[str]:
        """Engine versions Amazon MQ currently offers for an engine type."""

        def fetch() -> list[str]:
            types = self.call("describe_broker_engine_types", EngineType=engine_type).get(
                "BrokerEngineTypes", []
            )
            return [str(v["Name"]) for t in types for v in t.get("EngineVersions", [])]

        return self.memo(("versions", engine_type), fetch)
