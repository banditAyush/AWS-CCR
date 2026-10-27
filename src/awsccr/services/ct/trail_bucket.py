"""The S3 bucket behind a trail, for the CT bucket checks (CT-06, CT-09)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import NotFound
from awsccr.core.base_check import CheckContext
from awsccr.services.s3.collector import S3Collector


def trail_bucket(ctx: CheckContext, trail: dict[str, Any]) -> dict[str, Any]:
    """The trail's bucket as an S3 bucket record.

    A bucket that is not in this account (central logging account) cannot be
    evaluated here: it raises, so the trail is recorded as an error, never
    compliant.
    """
    name = str(trail.get("S3BucketName") or "")
    own = {b["Name"]: b for b in ctx.collector(S3Collector).buckets()}
    if name not in own:
        raise NotFound(
            "s3",
            "ListBuckets",
            "BucketNotInAccount",
            f"trail bucket {name or '(none)'} is not in this account; review it in its owner",
        )
    return own[name]
