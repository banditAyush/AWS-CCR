"""Amazon Data Firehose (and Kinesis Data Streams source) API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.collector import Collector


class FirehoseCollector(Collector):
    service = "firehose"

    def stream_names(self) -> list[str]:
        """All delivery stream names (ListDeliveryStreams has no paginator)."""

        def fetch() -> list[str]:
            names: list[str] = []
            while True:
                kwargs: dict[str, Any] = {"Limit": 100}
                if names:
                    kwargs["ExclusiveStartDeliveryStreamName"] = names[-1]
                resp = self.call("list_delivery_streams", **kwargs)
                page = [str(n) for n in resp.get("DeliveryStreamNames") or []]
                names.extend(page)
                if not resp.get("HasMoreDeliveryStreams") or not page:
                    return names

        return self.memo("stream_names", fetch)

    def stream(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("stream", name),
            lambda: dict(
                self.call("describe_delivery_stream", DeliveryStreamName=name).get(
                    "DeliveryStreamDescription"
                )
                or {}
            ),
        )

    def source_stream(self, stream_arn: str) -> dict[str, Any]:
        """Kinesis data stream summary (EncryptionType, KeyId) in the stream's region."""
        region = stream_arn.split(":")[3] or self.region

        def fetch() -> dict[str, Any]:
            resp = aws_helpers.call(
                self.client("kinesis", region), "describe_stream_summary", StreamARN=stream_arn
            )
            return dict(resp.get("StreamDescriptionSummary") or {})

        return self.memo(("source", stream_arn), fetch)
