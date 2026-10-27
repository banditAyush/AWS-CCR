"""KINESIS-01: Firehose Delivery Stream Server-side Encryption.

Direct PUT streams: server-side encryption must be ENABLED; an AWS owned key
is "Encryption present, not using CMK". Streams reading from a Kinesis data
stream cannot use Firehose SSE, so the source stream's encryption is
evaluated instead. Other sources (MSK, database) are flagged because Firehose
SSE is off and the source's encryption is not evaluated here.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, no_resources
from awsccr.services.kinesis.collector import FirehoseCollector
from awsccr.shared.kms_keys import NOT_CMK, cmk_verdict


class FirehoseDeliveryStreamServerSideEncryption(Check):
    id = "KINESIS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        fh = ctx.collector(FirehoseCollector)

        def ident(name: dict[str, Any]) -> Ident:
            stream = fh.stream(str(name["name"]))
            return str(name["name"]), str(name["name"]), str(stream.get("DeliveryStreamARN", ""))

        def evaluate(name: dict[str, Any]) -> Verdict:
            stream = fh.stream(str(name["name"]))
            stream_type = str(stream.get("DeliveryStreamType") or "DirectPut")
            sse = stream.get("DeliveryStreamEncryptionConfiguration") or {}
            base = {
                "delivery_stream_type": stream_type,
                "sse_status": sse.get("Status"),
                "sse_key_type": sse.get("KeyType"),
            }
            if stream_type == "KinesisStreamAsSource":
                source_arn = str(
                    ((stream.get("Source") or {}).get("KinesisStreamSourceDescription") or {}).get(
                        "KinesisStreamARN"
                    )
                    or ""
                )
                if not source_arn:
                    return False, "Source Kinesis data stream not reported; unverified.", base
                source = fh.source_stream(source_arn)
                encrypted = source.get("EncryptionType") == "KMS"
                compliant, reason, details = cmk_verdict(
                    ctx,
                    encrypted,
                    source.get("KeyId"),
                    unencrypted="Source Kinesis data stream is not encrypted.",
                )
                reason = "Source Kinesis data stream: " + reason[0].lower() + reason[1:]
                return compliant, reason, {**base, "source_stream_arn": source_arn, **details}
            enabled = sse.get("Status") == "ENABLED"
            if enabled and sse.get("KeyType") == "AWS_OWNED_CMK":
                details = {**base, "encrypted": True, "rating_condition": NOT_CMK}
                return False, "Server-side encryption uses an AWS owned key, not a CMK.", details
            compliant, reason, details = cmk_verdict(
                ctx,
                enabled,
                sse.get("KeyARN"),
                unencrypted="Server-side encryption is "
                + str(sse.get("Status") or "DISABLED").lower()
                + ".",
            )
            if stream_type != "DirectPut" and not enabled:
                # Firehose SSE does not apply to this source; its encryption is unknown here.
                details.pop("rating_condition", None)
                reason += f" Source is {stream_type}; source encryption not evaluated."
            return compliant, reason, {**base, **details}

        result = ctx.result()
        names = [{"name": n} for n in fh.stream_names()]
        evaluate_items(ctx, result, "firehose-delivery-stream", names, ident, evaluate)
        return no_resources(result, "Firehose delivery streams")
