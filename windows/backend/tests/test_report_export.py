"""Report export tests (no Qt): rendering, suffix handling, and safe errors."""

import json

import pytest

from backend.core.report import RiskReport
from backend.exceptions import AnalysisError, InvalidInputError
from backend.services.report_export import (
    NOTE,
    export_report,
    render_json,
    render_text,
)

REASONS = ["OTP maangna (Roman Urdu): pin batain", "Unicode: \u0627\u0631\u062f\u0648 \u00e9\u00e8 \u20ac"]


@pytest.fixture
def report():
    return RiskReport(75, REASONS)


def test_render_json_contents(report):
    data = json.loads(render_json(report, "message"))
    assert set(data) == {"tool", "score", "level", "reasons", "note", "generated_at"}
    assert data["tool"] == "message"
    assert data["score"] == 75
    assert data["level"] == "Dangerous"
    assert data["reasons"] == REASONS
    assert data["note"] == NOTE
    assert data["generated_at"]


def test_render_json_keeps_unicode_unescaped(report):
    text = render_json(report, "message")
    assert "pin batain" in text
    assert "\u0627\u0631\u062f\u0648" in text
    assert "\\u" not in text


def test_input_label_is_optional(report):
    assert "input" not in json.loads(render_json(report, "url"))
    assert json.loads(render_json(report, "url", "label"))["input"] == "label"
    assert "Input:" not in render_text(report, "url")
    assert "Input: label" in render_text(report, "url", "label")


def test_render_text_contents(report):
    text = render_text(report, "call")
    assert "Tool: call" in text
    assert "Result: Dangerous (75/100)" in text
    for reason in REASONS:
        assert f"- {reason}" in text
    assert text.rstrip().endswith(NOTE)


def test_render_text_without_reasons():
    assert "- None" in render_text(RiskReport(0), "url")


@pytest.mark.parametrize("name", ["r.json", "r.JSON"])
def test_export_json_by_suffix(tmp_path, report, name):
    target = tmp_path / name
    export_report(target, report, "url")
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["score"] == 75
    assert data["reasons"] == REASONS


@pytest.mark.parametrize("name", ["r.txt", "r.TXT"])
def test_export_text_by_suffix(tmp_path, report, name):
    target = tmp_path / name
    export_report(str(target), report, "url")
    text = target.read_text(encoding="utf-8")
    assert text.startswith("Authentix report")
    assert REASONS[0] in text and REASONS[1] in text


def test_unsupported_suffix_raises(tmp_path, report):
    target = tmp_path / "r.csv"
    with pytest.raises(InvalidInputError):
        export_report(target, report, "url")
    assert not target.exists()


def test_missing_suffix_raises(tmp_path, report):
    with pytest.raises(InvalidInputError):
        export_report(tmp_path / "report", report, "url")


def test_oserror_becomes_generic_analysis_error(tmp_path, report):
    target = tmp_path / "missing-dir" / "secret-name.json"
    with pytest.raises(AnalysisError) as info:
        export_report(target, report, "url")
    assert info.value.user_message == "The report could not be saved."
    assert "missing-dir" not in str(info.value)
    assert "secret-name" not in info.value.user_message


# -- mode and impacts (authentix-upgrade task 3.6) ---------------------
def test_json_includes_mode_and_impacts_when_set():
    rep = RiskReport(60, ["a", "b"], mode="Online Verified", impacts=[40, None])
    data = json.loads(render_json(rep, "url"))
    assert data["mode"] == "Online Verified"
    assert data["impacts"] == [40, None]


def test_text_includes_mode_and_impact_tags_when_set():
    rep = RiskReport(60, ["a", "b"], mode="Offline Heuristic Fallback", impacts=[40, None])
    text = render_text(rep, "url")
    assert "Mode: Offline Heuristic Fallback" in text
    assert "- a (+40 pts)" in text
    assert "- b\n" in text


def test_mode_without_impacts_and_neither():
    data = json.loads(render_json(RiskReport(5, ["a"], mode="Online Verified"), "url"))
    assert data["mode"] == "Online Verified" and "impacts" not in data
    plain = render_text(RiskReport(5, ["a"]), "url")
    assert "Mode:" not in plain and "pts" not in plain


from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402


@settings(max_examples=100, deadline=None)
@given(
    score=st.integers(0, 100),
    reasons=st.lists(st.text("abcdefgh ", min_size=1, max_size=12), max_size=5),
    mode=st.one_of(st.none(), st.sampled_from(["Online Verified", "Offline Heuristic Fallback"])),
    use_impacts=st.booleans(),
    secret=st.text("XYZ0123456789", min_size=8, max_size=16),
)
def test_property_24_exports_contain_report_and_never_input(
    score, reasons, mode, use_impacts, secret
):
    """Feature: authentix-upgrade, Property 24: Exports contain the report and never the input.

    **Validates: Requirements 20.5, 20.6**
    """
    impacts = [10] * len(reasons) if use_impacts else None
    rep = RiskReport(score, reasons, mode=mode, impacts=impacts)
    raw = render_json(rep, "message")
    data = json.loads(raw)
    assert {"tool", "score", "level", "reasons"} <= set(data)
    assert ("mode" in data) == (mode is not None)
    assert ("impacts" in data) == (impacts is not None)
    text = render_text(rep, "message")
    assert secret not in raw and secret not in text
