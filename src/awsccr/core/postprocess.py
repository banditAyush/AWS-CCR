"""Run-level steps applied after every check has finished (D-074).

A step sees the whole ``RunResult`` while the collector cache is still alive,
so it can annotate resources (severity, mutes), add run-level artifacts
(written next to ``summary.json``) or add fields to the summary. Steps never
call AWS: collector data is read through ``CollectorCache.cached`` and
``Collector.peek`` only.

Each feature module registers its step with ``@step(order)`` and is listed in
``STEP_MODULES`` so it is imported before a run.
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

log = logging.getLogger(__name__)

# Modules that register steps. One line per feature.
STEP_MODULES: tuple[str, ...] = (
    "awsccr.rating.context_step",  # order 10: context severity (D-076)
    "awsccr.core.mutelist",  # order 50: accepted-risk mutes (D-077)
    "awsccr.shared.iam_analysis",  # order 70: IAM privilege-escalation analysis (D-081)
    "awsccr.shared.exposure",  # order 80: internet exposure inventory (D-079)
    "awsccr.shared.attack_signals",  # order 85: attack signals (D-090)
    "awsccr.shared.attack_paths",  # order 90: attack paths / toxic combinations (D-082)
)


@dataclass
class PostOptions:
    """Optional inputs for the steps. ``None`` means the feature is off."""

    context_path: Path | None = None
    mutelist_path: Path | None = None
    today: date = field(default_factory=lambda: datetime.now(UTC).date())


@dataclass
class PostContext:
    collectors: CollectorCache
    config: ChecksConfig
    options: PostOptions


Step = Callable[["RunResult", PostContext], None]
_STEPS: list[tuple[int, str, Step]] = []


def step(order: int) -> Callable[[Step], Step]:
    """Register a step. Lower ``order`` runs first; ties run by name."""

    def register(fn: Step) -> Step:
        name = f"{fn.__module__}.{fn.__qualname__}"
        if all(existing != name for _, existing, _ in _STEPS):
            _STEPS.append((order, name, fn))
        return fn

    return register


def load_steps() -> list[Step]:
    for module in STEP_MODULES:
        importlib.import_module(module)
    return [fn for _, _, fn in sorted(_STEPS, key=lambda s: (s[0], s[1]))]


def apply(run: RunResult, ctx: PostContext, steps: list[Step] | None = None) -> None:
    """Apply every step. A failing step is recorded in the summary, never hidden."""
    for fn in load_steps() if steps is None else steps:
        try:
            fn(run, ctx)
        except Exception as exc:
            log.exception("post-process step %s failed", fn.__qualname__)
            errors: list[dict[str, Any]] = run.summary_extras.setdefault("postprocess_errors", [])
            errors.append({"step": fn.__qualname__, "error": f"{type(exc).__name__}: {exc}"})
