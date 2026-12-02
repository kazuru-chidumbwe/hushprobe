"""The caller-boundary oracle with the rule that decided each outcome.

``classify`` in ``classifier/observability.py`` is the oracle every driver implements. ``decide``
walks the same rules in the same order and also returns which rule fired and why, so that a verdict
can be explained. A unit test checks that both agree on all 32 combinations of the five observations.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import importlib

importlib.import_module("hushprobe.paths")  # puts the repository root on sys.path for classifier/
from classifier.observability import FIELDS, Observation, Outcome, classify  # noqa: E402

__all__ = ["FIELDS", "Observation", "Outcome", "classify", "decide", "Rule", "RULES"]

OBSERVATION_MEANING = {
    "fired": "the peer delivered the injected failure (from the peer's delivery report)",
    "failed": "the library recorded the step as failed somewhere",
    "succeeded": "the library recorded the step as passed somewhere",
    "returned_error": "the call the application made returned an error or raised",
    "status_signal": "a field the call returned reports the step as failed",
}


@dataclass(frozen=True)
class Rule:
    outcome: Outcome
    test: Callable[[Observation], bool]
    because: str


RULES: tuple[Rule, ...] = (
    Rule(Outcome.INVALID, lambda o: o.failed and o.succeeded,
         "the library recorded the same step as both failed and passed, so the run cannot be counted as surfaced, status-only or silent"),
    Rule(Outcome.NOT_APPLICABLE, lambda o: not o.fired,
         "the peer did not deliver the failure, so nothing the library did is counted"),
    Rule(Outcome.SURFACED, lambda o: o.returned_error,
         "the failure was delivered and the call returned an error to the application"),
    Rule(Outcome.STATUS_ONLY, lambda o: o.status_signal,
         "the failure was delivered, the call returned normally, and only a returned field reports it"),
    Rule(Outcome.SILENT, lambda o: True,
         "the failure was delivered, and neither an error nor a returned field reports it to the application"),
)


def decide(o: Observation) -> tuple[Outcome, Rule]:
    """Return the outcome and the first rule that decided it (same order as ``classify``)."""
    for rule in RULES:
        if rule.test(o):
            return rule.outcome, rule
    raise AssertionError("the last rule always applies")
