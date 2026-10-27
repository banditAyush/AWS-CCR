"""The one place API calls go through.

``call`` and ``paginate`` verify the operation exists in the installed botocore
model, record every (service, operation) for the IAM policy generator, and
translate failures into typed ``AwsCallError`` subclasses. Only read-only
operations are allowed (see ``READ_ONLY_PREFIXES``).
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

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


def _resolve(client: BaseClient, method: str) -> RecordedOperation:
    mapping: dict[str, str] = client.meta.method_to_api_mapping
    if method not in mapping:
        raise ValueError(
            f"{client.meta.service_model.service_name} has no operation {method!r} "
            "in the installed botocore model"
        )
    api_name = mapping[method]
    if not is_read_only(api_name):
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
    op = _resolve(client, method)
    RECORDER.record(op)
    try:
        response: dict[str, Any] = getattr(client, method)(**kwargs)
    except (ClientError, BotoCoreError) as exc:
        raise _translate(op, exc) from exc
    response.pop("ResponseMetadata", None)
    return response


def iter_pages(client: BaseClient, method: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
    """Yield every page of a paginated operation (or the single response)."""
    op = _resolve(client, method)
    RECORDER.record(op)
    try:
        if client.can_paginate(method):
            for page in client.get_paginator(method).paginate(**kwargs):
                page.pop("ResponseMetadata", None)
                yield page
        else:
            response = getattr(client, method)(**kwargs)
            response.pop("ResponseMetadata", None)
            yield response
    except (ClientError, BotoCoreError) as exc:
        raise _translate(op, exc) from exc


def paginate(client: BaseClient, method: str, result_key: str, **kwargs: Any) -> list[Any]:
    """Return all items under ``result_key`` across every page."""
    items: list[Any] = []
    for page in iter_pages(client, method, **kwargs):
        items.extend(page.get(result_key) or [])
    return items
