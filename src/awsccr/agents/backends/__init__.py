"""Pluggable model backends for structured mode (D-062).

A backend turns a system prompt and a short conversation into the model's reply text. Two
adapters over plain HTTP cover most providers: ``openai_compatible`` (OpenAI/ChatGPT,
Gemini's OpenAI-compatible endpoint, Azure OpenAI, Ollama, vLLM, LM Studio, LocalAI) and
``anthropic`` (Claude via the Messages API). ``claude_code`` names agentic mode, which runs
interactively in the engagement folder and is not driven from here.

API keys are read from the environment variable a backend names, never from a file.
"""

from __future__ import annotations

from awsccr.agents.backends.base import (
    Backend,
    BackendConfig,
    BackendError,
    BackendsFile,
    Completion,
    Message,
    load_backends,
    make_backend,
)

__all__ = [
    "Backend",
    "BackendConfig",
    "BackendError",
    "BackendsFile",
    "Completion",
    "Message",
    "load_backends",
    "make_backend",
]
