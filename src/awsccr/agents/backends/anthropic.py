"""Claude via the Anthropic Messages API, over plain HTTP (D-062).

Uses API version 2026-10-21, which rejects sampling parameters (temperature, top_p, top_k),
so ``temperature`` and ``seed`` from the config are not sent; reproducibility comes from the
fixed prompts, schemas and validation instead. Depth is set with ``effort``.
"""

from __future__ import annotations

from typing import Any

import httpx

from awsccr.agents.backends.base import BackendConfig, BackendError, Completion, Message, post_json

API_VERSION = "2026-10-21"
DEFAULT_MAX_TOKENS = 16000


class AnthropicBackend:
    def __init__(self, config: BackendConfig, client: httpx.Client) -> None:
        self.config = config
        self.client = client

    def complete(self, system: str, messages: list[Message]) -> Completion:
        cfg = self.config
        headers = {"Content-Type": "application/json", "anthropic-version": API_VERSION}
        key = cfg.api_key()
        if key:
            headers["x-api-key"] = key
        body: dict[str, Any] = {
            "model": cfg.model,
            "max_tokens": cfg.max_tokens or DEFAULT_MAX_TOKENS,
            "system": system,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        if cfg.effort:
            body["output_config"] = {"effort": cfg.effort}
        url = cfg.base_url.rstrip("/") + "/v1/messages"
        data = post_json(self.client, url, headers, body, cfg.name)
        stop = data.get("stop_reason")
        if stop == "refusal":
            category = (data.get("stop_details") or {}).get("category")
            raise BackendError(f"backend {cfg.name}: model declined ({category or 'refusal'})")
        if stop == "max_tokens":
            raise BackendError(f"backend {cfg.name}: reply cut off (raise max_tokens)")
        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise BackendError(f"backend {cfg.name}: unexpected response shape")
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        return Completion(text=text, model=str(data.get("model") or cfg.model),
                          usage=dict(data.get("usage") or {}))  # fmt: skip
