"""OpenAI-compatible chat completions: OpenAI, Gemini, Azure, Ollama, vLLM, LM Studio (D-062)."""

from __future__ import annotations

from typing import Any

import httpx

from awsccr.agents.backends.base import BackendConfig, BackendError, Completion, Message, post_json


class OpenAICompatibleBackend:
    def __init__(self, config: BackendConfig, client: httpx.Client) -> None:
        self.config = config
        self.client = client

    def complete(self, system: str, messages: list[Message]) -> Completion:
        cfg = self.config
        headers = {"Content-Type": "application/json"}
        key = cfg.api_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        body: dict[str, Any] = {
            "model": cfg.model,
            "messages": [{"role": "system", "content": system}]
            + [{"role": m.role, "content": m.content} for m in messages],
        }
        if cfg.temperature is not None:
            body["temperature"] = cfg.temperature
        if cfg.seed is not None:
            body["seed"] = cfg.seed
        if cfg.max_tokens:
            body["max_tokens"] = cfg.max_tokens
        if cfg.json_mode:
            body["response_format"] = {"type": "json_object"}
        url = cfg.base_url.rstrip("/") + "/chat/completions"
        data = post_json(self.client, url, headers, body, cfg.name)
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise BackendError(f"backend {cfg.name}: unexpected response shape") from exc
        if choice.get("finish_reason") == "length":
            raise BackendError(f"backend {cfg.name}: reply cut off (raise max_tokens)")
        if choice.get("finish_reason") == "content_filter":
            raise BackendError(f"backend {cfg.name}: reply blocked by the provider's filter")
        return Completion(text=text, model=str(data.get("model") or cfg.model),
                          usage=dict(data.get("usage") or {}))  # fmt: skip
