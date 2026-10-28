"""Backend configuration, the adapter interface and the shared HTTP call (D-062)."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

import httpx
import yaml

from awsccr.core.catalog import REPO_ROOT

TEMPLATE_PATH = REPO_ROOT / "agents" / "backends.yaml"
BACKEND_TYPES = ("openai_compatible", "anthropic", "claude_code")
STAGES = ("triage", "write", "qa")
RETRY_STATUS = {408, 429, 500, 502, 503, 504, 529}


class BackendError(Exception):
    """A backend could not produce a reply. Messages never include keys or prompts."""


@dataclass(frozen=True)
class Message:
    role: Literal["user", "assistant"]
    content: str


@dataclass(frozen=True)
class Completion:
    text: str
    model: str
    usage: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BackendConfig:
    name: str
    type: str
    model: str = ""
    base_url: str = ""
    api_key_env: str | None = None
    data_location: Literal["local", "cloud"] = "cloud"
    temperature: float | None = 0.0
    seed: int | None = None
    json_mode: bool = False
    max_tokens: int | None = None
    effort: str | None = None
    timeout: float = 300.0
    description: str = ""

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> BackendConfig:
        known = set(cls.__dataclass_fields__) - {"name"}
        unknown = set(data) - known
        if unknown:
            raise BackendError(f"backend {name}: unknown keys {', '.join(sorted(unknown))}")
        cfg = cls(name=name, **data)
        if cfg.type not in BACKEND_TYPES:
            raise BackendError(f"backend {name}: type must be one of {', '.join(BACKEND_TYPES)}")
        if cfg.data_location not in ("local", "cloud"):
            raise BackendError(f"backend {name}: data_location must be local or cloud")
        if cfg.type != "claude_code" and not (cfg.model and cfg.base_url):
            raise BackendError(f"backend {name}: model and base_url are required")
        return cfg

    def api_key(self) -> str | None:
        """The key from the named environment variable; None when the backend needs none."""
        if not self.api_key_env:
            return None
        key = os.environ.get(self.api_key_env, "").strip()
        if not key:
            raise BackendError(f"backend {self.name}: set the {self.api_key_env} variable")
        return key


@dataclass(frozen=True)
class BackendsFile:
    backends: dict[str, BackendConfig]
    defaults: dict[str, str]  # stage -> backend name

    def get(self, name: str | None, stage: str) -> BackendConfig:
        chosen = name or self.defaults.get(stage)
        if not chosen:
            raise BackendError(f"no backend given and no default for the {stage} stage")
        if chosen not in self.backends:
            raise BackendError(f"unknown backend {chosen!r}; see backends.yaml")
        return self.backends[chosen]


def load_backends(path: Path | None = None) -> BackendsFile:
    """Read a backends file (an engagement's copy, or the shipped template)."""
    source = path if path is not None and path.is_file() else TEMPLATE_PATH
    data = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    backends = {
        str(n): BackendConfig.from_dict(str(n), dict(d or {}))
        for n, d in (data.get("backends") or {}).items()
    }
    defaults = {str(k): str(v) for k, v in (data.get("defaults") or {}).items()}
    for stage, name in defaults.items():
        if stage not in STAGES or name not in backends:
            raise BackendError(f"defaults: {stage} -> {name} is not a stage and known backend")
    return BackendsFile(backends=backends, defaults=defaults)


class Backend(Protocol):
    config: BackendConfig

    def complete(self, system: str, messages: list[Message]) -> Completion: ...


def post_json(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    name: str,
    retries: int = 2,
) -> dict[str, Any]:
    """POST with a short retry on rate limits and server errors; errors carry status only."""
    for attempt in range(retries + 1):
        try:
            response = client.post(url, headers=headers, json=body)
        except httpx.HTTPError as exc:
            if attempt == retries:
                raise BackendError(f"backend {name}: {type(exc).__name__} reaching {url}") from exc
        else:
            if response.status_code < 400:
                try:
                    data: dict[str, Any] = response.json()
                except ValueError as exc:
                    raise BackendError(f"backend {name}: response is not JSON") from exc
                return data
            if response.status_code not in RETRY_STATUS or attempt == retries:
                raise BackendError(
                    f"backend {name}: HTTP {response.status_code} {_error_type(response)}"
                )
        time.sleep(min(2.0**attempt, 8.0))
    raise BackendError(f"backend {name}: no response")  # pragma: no cover


def _error_type(response: httpx.Response) -> str:
    """The provider's error type or code, if any; never the full message."""
    try:
        err = response.json().get("error")
    except (ValueError, AttributeError):
        return ""
    if isinstance(err, dict):
        return str(err.get("type") or err.get("code") or err.get("status") or "")[:60]
    return ""


def make_backend(config: BackendConfig, transport: httpx.BaseTransport | None = None) -> Backend:
    if config.type == "claude_code":
        raise BackendError(
            f"backend {config.name} is Claude Code (agentic mode): run `claude` in the "
            "engagement folder instead"
        )
    client = httpx.Client(timeout=config.timeout, transport=transport)
    if config.type == "anthropic":
        from awsccr.agents.backends.anthropic import AnthropicBackend

        return AnthropicBackend(config, client)
    from awsccr.agents.backends.openai_compatible import OpenAICompatibleBackend

    return OpenAICompatibleBackend(config, client)
