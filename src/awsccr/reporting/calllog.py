"""Call log enrichment for purple-team use (D-095): local time, CLI command, flat CSV.

Parameters are written exactly as sent (nothing truncated or masked). The equivalent
AWS CLI command is built from the botocore model: each request parameter becomes its
``--flag`` with the exact value. Continuation pages carry their token in ``params``;
their ``cli`` is the first page's command plus ``--starting-token`` with the raw token.
"""

from __future__ import annotations

import json
import shlex
from datetime import UTC, datetime
from functools import cache
from typing import Any

import botocore.session
from botocore import xform_name

from awsccr.core.cli_names import CLI_SERVICE, GLOBAL_CLI
from awsccr.reporting.runlabel import zone

CSV_COLUMNS = [
    "seq", "ts_local", "ts", "account_id", "principal_arn", "region", "service",
    "event_source", "operation", "http_method", "host", "path", "resource", "cli",
    "outcome", "http_status", "error_code", "request_id", "extended_request_id",
    "call_id", "page", "attempt", "duration_ms", "user_agent", "params",
]  # fmt: skip

RESOURCE_SUFFIXES = ("Name", "Names", "Id", "Ids", "Arn", "Arns", "Identifier", "Identifiers")


@cache
def _session() -> botocore.session.Session:
    return botocore.session.get_session()


@cache
def _paging(service: str, operation: str) -> tuple[set[str], set[str]]:
    """(input token names, limit key names) of an operation's paginator, if any."""
    try:
        model = _session().get_paginator_model(service)
        config = model.get_paginator(operation)
    except Exception:
        return set(), set()
    tokens = config.get("input_token") or []
    tokens = [tokens] if isinstance(tokens, str) else list(tokens)
    limit = config.get("limit_key")
    return set(tokens), {limit} if limit else set()


def local_time(ts: str) -> str:
    """``2026-11-03 16:22:55.244 IST`` from the UTC ``ts``; ``ts`` when it cannot parse."""
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC).astimezone()
    except ValueError:
        return ts
    return f"{dt:%Y-%m-%d %H:%M:%S}.{dt.microsecond // 1000:03d} {zone(dt)}"


def resource_of(params: dict[str, Any]) -> str:
    """The request's main identifier: ``Bucket``, or the first ``*Name/*Id/*Arn`` param."""
    for key, value in params.items():
        if key == "Bucket" or key.endswith(RESOURCE_SUFFIXES):
            if isinstance(value, list):
                return " ".join(str(v) for v in value)
            if isinstance(value, str | int):
                return str(value)
    return ""


def _value(value: Any) -> str:
    if isinstance(value, list) and all(isinstance(v, str | int | float) for v in value):
        return " ".join(shlex.quote(str(v)) for v in value)
    if isinstance(value, dict | list):
        return shlex.quote(json.dumps(value, separators=(",", ":"), default=str))
    return shlex.quote(str(value))


def cli_command(call: dict[str, Any]) -> str:
    """The equivalent AWS CLI command with the exact parameter values."""
    service, operation = str(call.get("service", "")), str(call.get("operation", ""))
    if not service or not operation:
        return ""
    params: dict[str, Any] = call.get("params") or {}
    tokens, limits = _paging(service, operation)
    parts = ["aws", CLI_SERVICE.get(service, service), xform_name(operation, "-")]
    starting = ""
    for key, value in params.items():
        if key in tokens:
            starting = str(value)  # the CLI takes the raw token as --starting-token
            continue
        if key in limits and tokens:
            parts += ["--page-size", shlex.quote(str(value))]
            continue
        flag = xform_name(key, "-")
        if value is True:
            parts.append(f"--{flag}")
        elif value is False:
            parts.append(f"--no-{flag}")
        else:
            parts += [f"--{flag}", _value(value)]
    if starting:
        parts += ["--starting-token", shlex.quote(starting)]
    if service not in GLOBAL_CLI and call.get("region"):
        parts += ["--region", str(call["region"])]
    return " ".join(parts)


def enrich(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add ``ts_local``, ``resource`` and ``cli`` to each entry (new entries only)."""
    out = []
    for c in calls:
        if "params" in c:
            params = c.get("params") or {}
            c = {
                **c,
                "ts_local": local_time(str(c.get("ts", ""))),
                "resource": resource_of(params),
                "cli": cli_command(c),
            }
        out.append(c)
    return out


def csv_rows(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            **{k: c.get(k, "") for k in CSV_COLUMNS},
            "params": json.dumps(c.get("params") or {}, separators=(",", ":"), default=str),
            "http_status": "" if c.get("http_status") is None else c["http_status"],
        }
        for c in calls
    ]
