"""Abstract Analyzer base class and the shared sum-and-cap rule engine."""
from __future__ import annotations

import abc
from collections.abc import Callable
from typing import Any, NamedTuple

from backend.core.report import RiskReport

MAX_SCORE = 100


class Rule(NamedTuple):
    """One scoring rule: points and reason added when predicate(data) is true."""

    points: int
    reason: str
    predicate: Callable[[Any], bool]


class Analyzer(abc.ABC):
    """Common contract for every analyzer."""

    @abc.abstractmethod
    def analyze(self, data: Any) -> RiskReport:
        """Validate ``data`` and return a RiskReport."""

    def _validate(self, data: Any) -> None:
        """Raise InvalidInputError for bad input; subclasses define the rules."""

    @staticmethod
    def _run_rules(data: Any, rules: list[Rule] | tuple[Rule, ...]) -> RiskReport:
        """Sum the points of matching rules, cap at 100, no combination bonuses."""
        total = 0
        reasons: list[str] = []
        impacts: list[int | None] = []
        for points, reason, predicate in rules:
            if predicate(data):
                total += points
                reasons.append(reason)
                impacts.append(points)
        return RiskReport(min(MAX_SCORE, total), reasons, impacts=impacts)
