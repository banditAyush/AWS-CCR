"""SQS API access (regional)."""

from __future__ import annotations

from awsccr.core.collector import Collector


class SqsCollector(Collector):
    service = "sqs"

    def queue_urls(self) -> list[str]:
        return self.memo(
            "queues", lambda: [str(u) for u in self.paginate("list_queues", "QueueUrls")]
        )

    def attributes(self, url: str) -> dict[str, str]:
        return self.memo(
            ("attributes", url),
            lambda: dict(
                self.call("get_queue_attributes", QueueUrl=url, AttributeNames=["All"]).get(
                    "Attributes", {}
                )
            ),
        )
