"""The one place API calls go through.

``call`` and ``paginate`` verify the operation exists in the installed botocore
model, record every (service, operation) for the IAM policy generator, and
translate failures into typed ``AwsCallError`` subclasses. Only read-only
operations are allowed (see ``READ_ONLY_PREFIXES``).
"""

from __future__ import annotations

import contextvars
import copy
import itertools
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from botocore.client import BaseClient
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

from awsccr.core.models import CheckError

MAX_MESSAGE = 300

# Operation name prefixes accepted as read-only (CamelCase API names). Any
# other operation is refused before the request is sent.
READ_ONLY_PREFIXES = ("Describe", "Get", "List", "Lookup", "Search")
# Explicit read-only exceptions that do not start with a read prefix.
READ_ONLY_EXCEPTIONS = frozenset(
    {
        "GenerateCredentialReport",  # IAM: builds the read-only credential report
        "AssumeRole",  # STS: obtains audit credentials, changes no resources
        "HeadBucket",
        "BatchGetAccountStatus",  # Inspector2: reads whether scanning is enabled (D-053)
    }
)
# Read operations that return secret values or customer data rather than
# configuration. Refused even though they match a read prefix.
DATA_ACCESS_DENYLIST = frozenset(
    {
        "GetSecretValue",
        "BatchGetSecretValue",
        "GetObject",
        "GetObjectTorrent",
        "GetParameter",
        "GetParameters",
        "GetParametersByPath",
        "GetParameterHistory",
        "GetItem",
        "GetRecords",
        "GetPasswordData",
        "GetConsoleOutput",
        "GetConsoleScreenshot",
        "GetLogEvents",
        "GetQueryResults",
        "GetFunction",  # returns a presigned URL to the deployment package
        "GetAuthorizationToken",
        "GetSessionToken",
        "GetFederationToken",
    }
)

ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "UnauthorizedAccess",
        "AuthorizationError",
        "AuthorizationErrorException",
        "Forbidden",
        "403",
    }
)
CREDENTIAL_CODES = frozenset(
    {
        "AuthFailure",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "ExpiredToken",
        "ExpiredTokenException",
        "SignatureDoesNotMatch",
        "InvalidAccessKeyId",
    }
)
NOT_ENABLED_CODES = frozenset(
    {
        "OptInRequired",
        "SubscriptionRequiredException",
        "InvalidAction",
        "UnsupportedOperation",
        "UnknownOperationException",
    }
)
THROTTLE_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "RequestThrottled",
        "RequestThrottledException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
        "SlowDown",
        "ProvisionedThroughputExceededException",
    }
)


class AwsCallError(Exception):
    """A failed AWS API call. Messages are short and contain no secrets."""

    error_type = "AwsCallError"

    def __init__(self, service: str, operation: str, code: str, message: str) -> None:
        self.service = service
        self.operation = operation
        self.code = code
        self.message = _short(message)
        super().__init__(f"{service}:{operation} {code}: {self.message}")

    def to_check_error(self, account_id: str = "", region: str | None = None) -> CheckError:
        return CheckError(
            error_type=self.error_type,
            message=f"{self.code}: {self.message}" if self.code else self.message,
            account_id=account_id,
            region=region,
            service=self.service,
            operation=self.operation,
        )


class AccessDenied(AwsCallError):
    error_type = "AccessDenied"


class CredentialError(AwsCallError):
    error_type = "CredentialError"


class ServiceNotEnabled(AwsCallError):
    """Service not subscribed/enabled, or not available in the region."""

    error_type = "ServiceNotEnabled"


class Throttled(AwsCallError):
    """Still throttled after botocore's retries were exhausted."""

    error_type = "Throttled"


class NotFound(AwsCallError):
    error_type = "NotFound"


class ReadOnlyViolation(RuntimeError):
    """Raised before sending any operation that is not read-only."""


def _short(message: str) -> str:
    message = " ".join(str(message).split())
    return message if len(message) <= MAX_MESSAGE else message[: MAX_MESSAGE - 3] + "..."


def classify(code: str) -> type[AwsCallError]:
    if code in ACCESS_DENIED_CODES:
        return AccessDenied
    if code in CREDENTIAL_CODES:
        return CredentialError
    if code in NOT_ENABLED_CODES:
        return ServiceNotEnabled
    if code in THROTTLE_CODES:
        return Throttled
    if (
        code.startswith("NoSuch")
        or code.endswith("NotFound")
        or code.endswith("NotFoundException")
        or code in {"404", "NotFound"}
    ):
        return NotFound
    return AwsCallError


def is_read_only(api_name: str) -> bool:
    if api_name in DATA_ACCESS_DENYLIST:
        return False
    if api_name in READ_ONLY_EXCEPTIONS:
        return True
    return api_name.startswith(READ_ONLY_PREFIXES)


# --------------------------------------------------------------------- recorder


@dataclass(frozen=True, order=True)
class RecordedOperation:
    service: str  # boto3 service name, e.g. "elbv2"
    signing_name: str  # usually the IAM action prefix, e.g. "elasticloadbalancing"
    operation: str  # CamelCase API name, e.g. "DescribeLoadBalancers"
    method: str  # boto3 method name, e.g. "describe_load_balancers"


class OperationRecorder:
    """Thread-safe record of every operation the collectors invoke."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ops: set[RecordedOperation] = set()

    def record(self, op: RecordedOperation) -> None:
        with self._lock:
            self._ops.add(op)

    def operations(self) -> list[RecordedOperation]:
        with self._lock:
            return sorted(self._ops)

    def clear(self) -> None:
        with self._lock:
            self._ops.clear()


RECORDER = OperationRecorder()


# --------------------------------------------------------------------- call log

# Account and caller the current thread is working for; set by the runner per task.
CALL_ACCOUNT: contextvars.ContextVar[str] = contextvars.ContextVar("CALL_ACCOUNT", default="")
CALL_PRINCIPAL: contextvars.ContextVar[str] = contextvars.ContextVar("CALL_PRINCIPAL", default="")
MAX_CALLS = 500_000  # hard cap so a runaway process cannot grow the log forever


class CallLog:
    """Thread-safe log of every AWS HTTP request (D-084, D-095).

    One entry per request on the wire: every page of a paginated call and every retry
    attempt. Each entry has the exact request parameters, method, host, path and query,
    user agent, HTTP status, error code and request ID (purple-team use). Credentials
    (the Authorization / security-token headers) and request or response bodies are
    never recorded. The log holds real identifiers and stays with the raw run.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: list[dict[str, Any]] = []
        self.dropped = 0
        self._seq = 0
        self._call_ids = itertools.count(1)

    def next_call_id(self) -> int:
        return next(self._call_ids)

    def add(self, entry: dict[str, Any]) -> None:
        with self._lock:
            if len(self._calls) >= MAX_CALLS:
                self.dropped += 1
                return
            self._seq += 1
            self._calls.append({"seq": self._seq, **entry})

    def take(self) -> tuple[list[dict[str, Any]], int]:
        """Return and clear every entry logged so far, plus the dropped count."""
        with self._lock:
            calls, dropped = self._calls, self.dropped
            self._calls, self.dropped, self._seq = [], 0, 0
            return calls, dropped


CALL_LOG = CallLog()


@contextmanager
def call_account(account_id: str, principal_arn: str = "") -> Iterator[None]:
    token = CALL_ACCOUNT.set(account_id)
    ptoken = CALL_PRINCIPAL.set(principal_arn)
    try:
        yield
    finally:
        CALL_PRINCIPAL.reset(ptoken)
        CALL_ACCOUNT.reset(token)


# Wire capture: botocore events fill a per-thread buffer that the wrappers drain after
# each page, so a page's attempts stay together even when the caller makes other
# calls between pages. Events run synchronously in the calling thread.
_WIRE = threading.local()
_HOOKED = "_awsccr_call_log_hooks"


def _attempts() -> list[dict[str, Any]]:
    buf: list[dict[str, Any]] | None = getattr(_WIRE, "attempts", None)
    if buf is None:
        buf = _WIRE.attempts = []
    return buf


def _on_params(params: dict[str, Any], **_: Any) -> None:
    _WIRE.params = copy.deepcopy(params)


def _on_request(request: Any, operation_name: str = "", **_: Any) -> None:
    url = urlsplit(str(request.url))
    _attempts().append(
        {
            "operation": operation_name,
            "started": time.time(),
            "params": getattr(_WIRE, "params", None),
            "http_method": str(request.method),
            "host": url.netloc,
            "path": url.path + (f"?{url.query}" if url.query else ""),
            "user_agent": str(request.headers.get("User-Agent", "")),
        }
    )


def _on_response(
    response_dict: dict[str, Any] | None = None,
    parsed_response: dict[str, Any] | None = None,
    exception: Exception | None = None,
    **_: Any,
) -> None:
    buf = _attempts()
    if not buf or "ended" in buf[-1]:
        return
    parsed = parsed_response or {}
    meta = parsed.get("ResponseMetadata") or {}
    headers = (response_dict or {}).get("headers") or meta.get("HTTPHeaders") or {}
    buf[-1].update(
        ended=time.time(),
        http_status=(response_dict or {}).get("status_code"),
        request_id=str(
            meta.get("RequestId") or headers.get("x-amz-request-id")
            or headers.get("x-amzn-requestid") or ""
        ),
        extended_request_id=str(meta.get("HostId") or headers.get("x-amz-id-2") or ""),
        error_code=str((parsed.get("Error") or {}).get("Code") or ""),
        transport_error=type(exception).__name__ if exception else "",
    )  # fmt: skip


def _hook(client: BaseClient) -> None:
    """Register the wire-capture handlers once per client."""
    if getattr(client.meta, _HOOKED, False):
        return
    events = client.meta.events
    events.register("before-parameter-build", _on_params)
    events.register("request-created", _on_request)
    events.register("response-received", _on_response)
    setattr(client.meta, _HOOKED, True)


def _drain() -> list[dict[str, Any]]:
    buf = _attempts()
    out = list(buf)
    buf.clear()
    _WIRE.params = None
    return out


def _log_requests(
    client: BaseClient,
    op: RecordedOperation,
    call_id: int,
    page: int,
    params: dict[str, Any],
    started: float,
    outcome: str,
    attempts: list[dict[str, Any]],
) -> None:
    """One entry per attempt of one page; one entry without wire data if none was seen."""
    base = {
        "call_id": call_id,
        "page": page,
        "account_id": CALL_ACCOUNT.get(),
        "principal_arn": CALL_PRINCIPAL.get(),
        "region": client.meta.region_name or "",
        "service": op.service,
        "event_source": f"{op.signing_name}.amazonaws.com",
        "operation": op.operation,
        "read_only": is_read_only(op.operation),
    }
    if not attempts:  # refused before sending, or answered without a request (stubs)
        attempts = [{"started": started, "params": params}]
    last = len(attempts) - 1
    for i, a in enumerate(attempts):
        ended = a.get("ended", time.time())
        status = a.get("http_status")
        result = "retried" if i < last else outcome
        CALL_LOG.add(
            {
                **base,
                "operation": a.get("operation") or op.operation,
                "attempt": i + 1,
                "ts": datetime.fromtimestamp(a["started"], UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "params": a["params"] if a.get("params") is not None else params,
                "http_method": a.get("http_method", ""),
                "host": a.get("host", ""),
                "path": a.get("path", ""),
                "user_agent": a.get("user_agent", ""),
                "http_status": status,
                "error_code": a.get("error_code") or a.get("transport_error") or "",
                "request_id": a.get("request_id", ""),
                "extended_request_id": a.get("extended_request_id", ""),
                "pages": 1 if i == last and outcome == "ok" else 0,
                "outcome": result,
                "duration_ms": round((ended - a["started"]) * 1000),
            }
        )


def _log_strays(client: BaseClient) -> None:
    """Requests made outside the wrappers (should not happen) are still logged."""
    for a in _drain():
        op = a.get("operation") or "Unknown"
        model = client.meta.service_model
        stray = RecordedOperation(
            service=model.service_name,
            signing_name=model.signing_name or model.endpoint_prefix,
            operation=op,
            method="",
        )
        code = a.get("error_code") or ("ok" if (a.get("http_status") or 500) < 300 else "error")
        _log_requests(client, stray, CALL_LOG.next_call_id(), 1, {}, a["started"], code, [a])


def _resolve(
    client: BaseClient, method: str, params: dict[str, Any] | None = None
) -> RecordedOperation:
    mapping: dict[str, str] = client.meta.method_to_api_mapping
    if method not in mapping:
        raise ValueError(
            f"{client.meta.service_model.service_name} has no operation {method!r} "
            "in the installed botocore model"
        )
    api_name = mapping[method]
    if not is_read_only(api_name):
        model = client.meta.service_model
        refused = RecordedOperation(
            service=model.service_name,
            signing_name=model.signing_name or model.endpoint_prefix,
            operation=api_name,
            method=method,
        )
        _log_requests(
            client, refused, CALL_LOG.next_call_id(), 1, dict(params or {}), time.time(),
            "refused", [],
        )  # fmt: skip
        raise ReadOnlyViolation(
            f"refusing non read-only operation {client.meta.service_model.service_name}:{api_name}"
        )
    model = client.meta.service_model
    return RecordedOperation(
        service=model.service_name,
        signing_name=model.signing_name or model.endpoint_prefix,
        operation=api_name,
        method=method,
    )


def _translate(op: RecordedOperation, exc: Exception) -> AwsCallError:
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        code = str(
            err.get("Code") or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        )
        message = str(err.get("Message") or code)
        return classify(code)(op.service, op.operation, code, message)
    if isinstance(exc, EndpointConnectionError):
        return ServiceNotEnabled(
            op.service, op.operation, "EndpointConnectionError", "endpoint not available in region"
        )
    if isinstance(exc, ConnectTimeoutError | ReadTimeoutError):
        return AwsCallError(op.service, op.operation, type(exc).__name__, "request timed out")
    return AwsCallError(op.service, op.operation, type(exc).__name__, str(exc))


def call(client: BaseClient, method: str, **kwargs: Any) -> dict[str, Any]:
    """Invoke one read-only operation and return the response dict."""
    _hook(client)
    _log_strays(client)
    op = _resolve(client, method, kwargs)
    RECORDER.record(op)
    call_id = CALL_LOG.next_call_id()
    started = time.time()
    try:
        response: dict[str, Any] = getattr(client, method)(**kwargs)
    except (ClientError, BotoCoreError) as exc:
        err = _translate(op, exc)
        _log_requests(client, op, call_id, 1, kwargs, started, err.code, _drain())
        raise err from exc
    _log_requests(client, op, call_id, 1, kwargs, started, "ok", _drain())
    response.pop("ResponseMetadata", None)
    return response


def iter_pages(client: BaseClient, method: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
    """Yield every page of a paginated operation (or the single response).

    Each page is logged as its own request(s) as soon as it arrives.
    """
    _hook(client)
    _log_strays(client)
    op = _resolve(client, method, kwargs)
    RECORDER.record(op)
    call_id = CALL_LOG.next_call_id()
    page_no, started = 1, time.time()
    try:
        if client.can_paginate(method):
            pages = iter(client.get_paginator(method).paginate(**kwargs))
        else:
            pages = iter([getattr(client, method)(**kwargs)])
        while True:
            try:
                page = next(pages)
            except StopIteration:
                _drain()  # nothing was sent for the end of iteration
                return
            _log_requests(client, op, call_id, page_no, kwargs, started, "ok", _drain())
            page.pop("ResponseMetadata", None)
            yield page
            page_no, started = page_no + 1, time.time()
    except (ClientError, BotoCoreError) as exc:
        err = _translate(op, exc)
        _log_requests(client, op, call_id, page_no, kwargs, started, err.code, _drain())
        raise err from exc


def paginate(client: BaseClient, method: str, result_key: str, **kwargs: Any) -> list[Any]:
    """Return all items under ``result_key`` across every page."""
    items: list[Any] = []
    for page in iter_pages(client, method, **kwargs):
        items.extend(page.get(result_key) or [])
    return items
