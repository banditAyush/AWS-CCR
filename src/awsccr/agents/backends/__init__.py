"""Pluggable model backends for structured mode (D-062).

A backend turns a system prompt and a short conversation into the model's reply text. Two
adapters over plain HTTP cover most providers: ``openai_compatible`` (OpenAI/ChatGPT,
Gemini's OpenAI-compatible endpoint, Azure OpenAI, Ollama, vLLM, LM Studio, LocalAI) and
``anthropic`` (Claude via the Messages API). ``claude_code`` names agentic mode, which runs
Claude Code in the engagement folder (``agents/claude_session.py``), not through an adapter.

API keys are read from the environment variable a backend names, never from a file.
"""

from __future__ import annotations

from awsccr.agents.backends.base import (
    TEMPLATE_PATH,
    Backend,
    BackendConfig,
    BackendError,
    BackendsFile,
    Completion,
    Message,
    load_backends,
    location_problems,
    make_backend,
    parse_backends,
    private_host,
)

__all__ = [
    "TEMPLATE_PATH",
    "Backend",
    "BackendConfig",
    "BackendError",
    "BackendsFile",
    "Completion",
    "Message",
    "load_backends",
    "location_problems",
    "make_backend",
    "parse_backends",
    "private_host",
]
