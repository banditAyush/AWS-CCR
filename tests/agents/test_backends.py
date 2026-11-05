"""Model backend adapters over plain HTTP (D-062)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from awsccr.agents.backends import (
    BackendConfig,
    BackendError,
    Message,
    load_backends,
    location_problems,
    make_backend,
    parse_backends,
    private_host,
)
from awsccr.agents.backends import base as backend_base

FAKE_KEY = "test-key-not-real"  # pragma: allowlist secret


class Server:
    """Records requests and answers from a queue of (status, json) replies."""

    def __init__(self, *replies: tuple[int, dict[str, Any]]) -> None:
        self.replies = list(replies)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status, body = self.replies.pop(0)
        return httpx.Response(status, json=body)

    def body(self, i: int = -1) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.requests[i].content)
        return data


def openai_reply(text: str, finish: str = "stop") -> dict[str, Any]:
    return {"model": "m", "choices": [{"message": {"content": text}, "finish_reason": finish}]}


def cfg(**over: Any) -> BackendConfig:
    data = {"type": "openai_compatible", "base_url": "http://local/v1", "model": "m",
            "data_location": "local", "seed": 7, "json_mode": True} | over  # fmt: skip
    return BackendConfig.from_dict("test", data)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backend_base.time, "sleep", lambda _s: None)


def test_openai_compatible_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_KEY", FAKE_KEY)
    server = Server((200, openai_reply('{"a": 1}')))
    backend = make_backend(cfg(api_key_env="TEST_KEY"), httpx.MockTransport(server))
    out = backend.complete("sys", [Message("user", "hi")])
    assert out.text == '{"a": 1}'
    req = server.requests[0]
    assert str(req.url) == "http://local/v1/chat/completions"
    assert req.headers["authorization"] == f"Bearer {FAKE_KEY}"
    body = server.body()
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["temperature"] == 0 and body["seed"] == 7
    assert body["response_format"] == {"type": "json_object"}


def test_local_backend_needs_no_key() -> None:
    server = Server((200, openai_reply("{}")))
    make_backend(cfg(), httpx.MockTransport(server)).complete("s", [Message("user", "u")])
    assert "authorization" not in server.requests[0].headers


def test_missing_key_and_http_errors_never_echo_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TEST_KEY", raising=False)
    backend = make_backend(cfg(api_key_env="TEST_KEY"), httpx.MockTransport(Server()))
    with pytest.raises(BackendError, match="set the TEST_KEY variable"):
        backend.complete("s", [Message("user", "u")])
    monkeypatch.setenv("TEST_KEY", FAKE_KEY)
    err = {"error": {"type": "invalid_api_key", "message": f"bad key {FAKE_KEY}"}}
    backend = make_backend(cfg(api_key_env="TEST_KEY"), httpx.MockTransport(Server((401, err))))
    with pytest.raises(BackendError) as exc:
        backend.complete("s", [Message("user", "u")])
    assert "401" in str(exc.value) and FAKE_KEY not in str(exc.value)


def test_retries_rate_limits_then_succeeds() -> None:
    server = Server((429, {}), (503, {}), (200, openai_reply("{}")))
    make_backend(cfg(), httpx.MockTransport(server)).complete("s", [Message("user", "u")])
    assert len(server.requests) == 3


def test_cut_off_reply_is_an_error() -> None:
    server = Server((200, openai_reply("{", finish="length")))
    with pytest.raises(BackendError, match="cut off"):
        make_backend(cfg(), httpx.MockTransport(server)).complete("s", [Message("user", "u")])


def test_anthropic_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_KEY", FAKE_KEY)
    blocks = [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "{}"}]
    reply = {"model": "claude-opus-5-5", "stop_reason": "end_turn", "content": blocks}
    server = Server((200, reply))
    key_env = "TEST_KEY"  # pragma: allowlist secret
    c = cfg(type="anthropic", base_url="https://api.example", model="claude-opus-5-5",
            api_key_env=key_env, temperature=0, effort="high", data_location="cloud")  # fmt: skip
    out = make_backend(c, httpx.MockTransport(server)).complete("sys", [Message("user", "u")])
    assert out.text == "{}"
    req = server.requests[0]
    assert str(req.url) == "https://api.example/v1/messages"
    assert req.headers["x-api-key"] == FAKE_KEY
    assert req.headers["anthropic-version"] == "2026-10-21"
    body = server.body()
    assert body["system"] == "sys" and body["max_tokens"] == 16000
    assert body["output_config"] == {"effort": "high"}
    assert "temperature" not in body and "seed" not in body


def test_anthropic_refusal() -> None:
    reply = {"stop_reason": "refusal", "stop_details": {"category": "cyber"}, "content": []}
    c = cfg(type="anthropic", base_url="https://api.example")
    with pytest.raises(BackendError, match="declined"):
        make_backend(c, httpx.MockTransport(Server((200, reply)))).complete(
            "s", [Message("user", "u")]
        )


def test_template_and_config_errors(tmp_path: Path) -> None:
    conf = load_backends()
    assert {"ollama", "openai", "gemini", "claude-api", "claude-code"} <= set(conf.backends)
    assert all(conf.backends[n].data_location == "local" for n in conf.defaults.values())
    assert all(c.api_key_env or c.data_location == "local" or c.type == "claude_code"
               for c in conf.backends.values())  # fmt: skip
    with pytest.raises(BackendError, match="Claude Code"):
        make_backend(conf.backends["claude-code"])
    bad = tmp_path / "b.yaml"
    bad.write_text("backends:\n  x:\n    type: openai_compatible\n    api_key: oops\n")
    with pytest.raises(BackendError, match="unknown keys api_key"):
        load_backends(bad)


def test_parse_refuses_keys_bad_yaml_and_wrong_shapes() -> None:
    with pytest.raises(BackendError, match="unknown keys api_key"):
        parse_backends(
            "backends:\n  x:\n    type: anthropic\n    model: m\n    base_url: https://a\n"
            "    api_key: not-real\n"  # pragma: allowlist secret
        )
    with pytest.raises(BackendError, match="not valid YAML at line"):
        parse_backends("backends: [\n")
    for text in ("- a\n", "backends: 3\n", "backends:\n  x: 3\n", "defaults: 3\n"):
        with pytest.raises(BackendError):
            parse_backends(text)
    with pytest.raises(BackendError, match="type is required"):
        parse_backends("backends:\n  x:\n    model: m\n")
    with pytest.raises(BackendError, match="always sends data to the cloud"):
        parse_backends("backends:\n  x:\n    type: claude_code\n    data_location: local\n")


@pytest.mark.parametrize(
    ("url", "private"),
    [
        ("http://localhost:11434/v1", True),
        ("http://127.0.0.1:8000/v1", True),
        ("http://10.1.2.3/v1", True),
        ("http://gpu.local/v1", True),
        ("https://api.openai.com/v1", False),
        ("http://8.8.8.8/v1", False),
        ("http://localhost.example.com/v1", False),
        ("", False),
    ],
)
def test_private_host(url: str, private: bool) -> None:
    assert private_host(url) is private


def test_location_problems_flags_fake_local() -> None:
    conf = parse_backends(
        "backends:\n  x:\n    type: openai_compatible\n    model: m\n"
        "    base_url: https://api.openai.com/v1\n    data_location: local\n"
    )
    assert "x" in location_problems(conf)[0]
