"""Tests for the Analyzer base class and rule engine (Property 3)."""
import pytest

from backend.core.base import Analyzer, Rule
from backend.core.report import RiskReport
from backend.exceptions import InvalidInputError


class _Demo(Analyzer):
    def __init__(self, rules):
        self.rules = rules

    def analyze(self, data):
        self._validate(data)
        return self._run_rules(data, self.rules)


def _rules(*specs):
    """Build rules from (points, reason, fires) triples."""
    return [Rule(p, r, (lambda _d, f=f: f)) for p, r, f in specs]


def test_analyzer_cannot_be_instantiated():
    with pytest.raises(TypeError):
        Analyzer()


def test_subclass_without_analyze_cannot_be_instantiated():
    class Incomplete(Analyzer):
        pass

    with pytest.raises(TypeError):
        Incomplete()


def test_concrete_subclass_works():
    report = _Demo(_rules((10, "x", True))).analyze("hello")
    assert isinstance(report, RiskReport)
    assert report.score == 10


@pytest.mark.parametrize(
    "specs, score, reasons",
    [
        ([], 0, []),
        ([(10, "a", False), (20, "b", False)], 0, []),
        ([(10, "a", True)], 10, ["a"]),
        ([(10, "a", True), (20, "b", False), (30, "c", True)], 40, ["a", "c"]),
        ([(40, "a", True), (30, "b", True), (20, "c", True)], 90, ["a", "b", "c"]),
        ([(60, "a", True), (60, "b", True)], 100, ["a", "b"]),
        ([(100, "a", True)], 100, ["a"]),
        ([(100, "a", True), (1, "b", True)], 100, ["a", "b"]),
        ([(99, "a", True), (1, "b", True)], 100, ["a", "b"]),
        ([(30, "z", True), (15, "y", True)], 45, ["z", "y"]),
    ],
)
def test_property_3_sum_then_cap(specs, score, reasons):
    """**Validates: Requirements 2.3, 2.4**"""
    report = _Demo(_rules(*specs)).analyze("data")
    assert report.score == score
    assert report.reasons == reasons


def test_no_combination_bonus_for_all_subsets():
    """**Validates: Requirements 2.3, 2.4**"""
    points = [40, 30, 20, 15, 15]
    for mask in range(1 << len(points)):
        specs = [(p, f"r{i}", bool(mask >> i & 1)) for i, p in enumerate(points)]
        expected = min(100, sum(p for p, _, f in specs if f))
        assert _Demo(_rules(*specs)).analyze("x").score == expected


def test_predicate_receives_data():
    seen = []
    rule = Rule(5, "r", lambda d: seen.append(d) or d == "go")
    assert _Demo([rule]).analyze("go").score == 5
    assert _Demo([rule]).analyze("stop").score == 0
    assert seen == ["go", "stop"]


def test_rules_accept_tuple_container():
    rules = (Rule(10, "a", lambda _d: True),)
    assert Analyzer._run_rules("x", rules).score == 10


def test_default_validate_accepts_anything():
    assert Analyzer._validate(_Demo([]), None) is None


def test_validate_is_overridable_and_can_raise():
    class Strict(_Demo):
        def _validate(self, data):
            if not isinstance(data, str) or not data:
                raise InvalidInputError()

    analyzer = Strict(_rules((10, "a", True)))
    assert analyzer.analyze("ok").score == 10
    for bad in ("", None, 5):
        with pytest.raises(InvalidInputError):
            analyzer.analyze(bad)
