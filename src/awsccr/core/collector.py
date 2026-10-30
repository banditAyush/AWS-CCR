"""Collector base: per-service API access, cached per (account, region)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from typing import Any, ClassVar, TypeVar

from botocore.client import BaseClient

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.session import AccountSession

T = TypeVar("T")
C = TypeVar("C", bound="Collector")


class Collector:
    """Base class for ``services/<service>/collector.py``.

    Subclasses set ``service`` (the boto3 client name) and expose methods that
    wrap ``self.call`` / ``self.paginate`` in ``self.memo`` so each API result
    (or failure) is fetched once per account and region, even when several
    checks run in parallel threads.
    """

    service: ClassVar[str]

    def __init__(self, session: AccountSession, region: str) -> None:
        self.session = session
        self.region = region
        self._memo: dict[Any, tuple[bool, Any]] = {}
        self._locks: dict[Any, threading.Lock] = {}
        self._guard = threading.Lock()

    @property
    def account_id(self) -> str:
        return self.session.account_id

    def client(self, service: str | None = None, region: str | None = None) -> BaseClient:
        return self.session.client(service or self.service, region or self.region)

    def call(self, method: str, *, service: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return aws_helpers.call(self.client(service), method, **kwargs)

    def paginate(
        self, method: str, result_key: str, *, service: str | None = None, **kwargs: Any
    ) -> list[Any]:
        return aws_helpers.paginate(self.client(service), method, result_key, **kwargs)

    def pages(
        self, method: str, *, service: str | None = None, **kwargs: Any
    ) -> Iterator[dict[str, Any]]:
        return aws_helpers.iter_pages(self.client(service), method, **kwargs)

    def peek(self, key: Any) -> tuple[bool, Any] | None:
        """Cached ``(ok, value_or_error)`` for ``key``, or ``None`` if never fetched.

        Never calls AWS. Used by post-process steps (D-074).
        """
        with self._guard:
            return self._memo.get(key)

    def memo(self, key: Any, fn: Callable[[], T]) -> T:
        """Compute ``fn()`` once per key. API failures are cached and re-raised."""
        with self._guard:
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            if key in self._memo:
                ok, value = self._memo[key]
                if ok:
                    return value  # type: ignore[no-any-return]
                raise value
            try:
                value = fn()
            except AwsCallError as exc:
                self._memo[key] = (False, exc)
                raise
            self._memo[key] = (True, value)
            return value


class CollectorCache:
    """Holds one collector instance per (collector class, account, region)."""

    def __init__(self) -> None:
        self._items: dict[tuple[type[Collector], int, str], Collector] = {}
        self._lock = threading.Lock()

    def get(self, cls: type[C], session: AccountSession, region: str) -> C:
        key = (cls, id(session), region)
        with self._lock:
            if key not in self._items:
                self._items[key] = cls(session, region)
            item = self._items[key]
        assert isinstance(item, cls)
        return item

    def cached(self, cls: type[C]) -> list[C]:
        """Every instance of ``cls`` created during the run (no new instances)."""
        with self._lock:
            items = [c for (k, _, _), c in self._items.items() if k is cls]
        return [c for c in items if isinstance(c, cls)]
