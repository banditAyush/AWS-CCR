from __future__ import annotations

import threading
import time

import pytest

from awsccr.core.aws_helpers import AccessDenied
from awsccr.core.collector import Collector, CollectorCache
from awsccr.core.session import AccountSession


class Dummy(Collector):
    service = "ec2"


def test_memo_computes_once_across_threads(session: AccountSession) -> None:
    c = Dummy(session, "us-east-1")
    calls: list[int] = []

    def slow() -> int:
        calls.append(1)
        time.sleep(0.05)
        return 42

    out: list[int] = []
    threads = [threading.Thread(target=lambda: out.append(c.memo("k", slow))) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out == [42] * 8
    assert len(calls) == 1


def test_memo_caches_failures(session: AccountSession) -> None:
    c = Dummy(session, "us-east-1")
    calls: list[int] = []

    def boom() -> int:
        calls.append(1)
        raise AccessDenied("ec2", "DescribeInstances", "AccessDenied", "no")

    for _ in range(3):
        with pytest.raises(AccessDenied):
            c.memo("k", boom)
    assert len(calls) == 1


def test_cache_per_account_region(session: AccountSession) -> None:
    cache = CollectorCache()
    a = cache.get(Dummy, session, "us-east-1")
    assert cache.get(Dummy, session, "us-east-1") is a
    assert cache.get(Dummy, session, "eu-west-1") is not a
    assert a.client().meta.region_name == "us-east-1"
