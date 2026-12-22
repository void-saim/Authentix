"""Tests for RiskReport (Properties 1 and 2)."""
import pytest

from backend.core.report import RiskReport


def expected_level(score: int) -> str:
    if score <= 29:
        return "Safe"
    if score <= 69:
        return "Suspicious"
    return "Dangerous"


@pytest.mark.parametrize(
    "raw, clamped",
    [(-1000, 0), (-1, 0), (0, 0), (50, 50), (100, 100), (101, 100), (10**9, 100),
     (49.4, 49), (49.6, 50), (-0.4, 0), (100.4, 100), (250.7, 100)],
)
def test_property_1_score_is_clamped(raw, clamped):
    """**Validates: Requirements 1.1**"""
    assert RiskReport(raw).score == clamped


@pytest.mark.parametrize("raw", range(-20, 141))
def test_property_1_score_always_in_range(raw):
    """**Validates: Requirements 1.1**"""
    assert 0 <= RiskReport(raw).score <= 100


@pytest.mark.parametrize("score", range(0, 101))
def test_property_2_level_matches_band(score):
    """**Validates: Requirements 1.2, 1.3, 1.4**"""
    assert RiskReport(score).level == expected_level(score)


@pytest.mark.parametrize(
    "score, level",
    [(0, "Safe"), (29, "Safe"), (30, "Suspicious"), (69, "Suspicious"),
     (70, "Dangerous"), (100, "Dangerous")],
)
def test_band_boundaries(score, level):
    assert RiskReport(score).level == level


@pytest.mark.parametrize("bad", ["50", None, [1], {"a": 1}, True, False, object()])
def test_bad_score_type_raises_type_error(bad):
    with pytest.raises(TypeError):
        RiskReport(bad)


def test_to_dict_contents():
    report = RiskReport(75, ["a", "b"])
    assert report.to_dict() == {"score": 75, "level": "Dangerous", "reasons": ["a", "b"]}


def test_reasons_default_empty():
    assert RiskReport(0).reasons == []
    assert RiskReport(0, None).reasons == []


def test_reasons_returns_copy():
    source = ["one"]
    report = RiskReport(10, source)
    source.append("mutated")
    assert report.reasons == ["one"]
    report.reasons.append("x")
    assert report.reasons == ["one"]
    report.to_dict()["reasons"].append("y")
    assert report.reasons == ["one"]


# ---- authentix-upgrade task 1.2: optional mode and impacts ----
from hypothesis import given, settings, strategies as st


@settings(max_examples=100, deadline=None)
@given(
    score=st.integers(min_value=-1000, max_value=1000),
    reasons=st.lists(st.text(max_size=20), max_size=6),
    mode=st.one_of(st.none(), st.text(min_size=1, max_size=20)),
    impacts=st.one_of(
        st.none(), st.lists(st.one_of(st.none(), st.integers(0, 100)), max_size=8)
    ),
)
def test_property_6_risk_report_stays_backward_compatible(score, reasons, mode, impacts):
    """Feature: authentix-upgrade, Property 6: Risk_Report stays backward compatible

    **Validates: Requirements 9.3, 9.4, 9.5**
    """
    plain = RiskReport(score, reasons).to_dict()
    assert set(plain) == {"score", "level", "reasons"}
    assert plain["score"] == max(0, min(100, score))
    assert plain["level"] == expected_level(plain["score"])

    report = RiskReport(score, reasons, mode=mode, impacts=impacts)
    data = report.to_dict()
    assert ("mode" in data) == (mode is not None)
    valid = impacts is not None and len(impacts) == len(reasons)
    assert ("impacts" in data) == valid
    if not valid:
        assert report.impacts == [None] * len(reasons)
    else:
        assert report.impacts == list(impacts)


def test_defaults_unset():
    report = RiskReport(10, ["a"])
    assert report.mode is None
    assert report.impacts == [None]


def test_mismatched_impacts_treated_as_unset():
    report = RiskReport(10, ["a", "b"], impacts=[1])
    assert report.impacts == [None, None]
    assert "impacts" not in report.to_dict()


def test_to_dict_with_mode_and_impacts():
    d = RiskReport(75, ["a"], mode="Online Verified", impacts=[40]).to_dict()
    assert d == {"score": 75, "level": "Dangerous", "reasons": ["a"],
                 "mode": "Online Verified", "impacts": [40]}


def test_with_mode_returns_copy():
    base = RiskReport(40, ["a"], impacts=[40])
    new = base.with_mode("Offline Heuristic Fallback")
    assert new is not base
    assert base.mode is None
    assert new.mode == "Offline Heuristic Fallback"
    assert (new.score, new.reasons, new.impacts) == (40, ["a"], [40])


def test_with_extra_adds_points_clamps_and_keeps_mode():
    base = RiskReport(60, ["a"], mode="Online Verified", impacts=[60])
    new = base.with_extra(75, ["b"], [75])
    assert new.score == 100
    assert new.reasons == ["a", "b"]
    assert new.impacts == [60, 75]
    assert new.mode == "Online Verified"
    assert base.score == 60 and base.reasons == ["a"]


def test_with_extra_without_prior_impacts():
    new = RiskReport(10, ["a"]).with_extra(5, ["b"], [5])
    assert new.score == 15
    assert new.impacts == [None, 5]
