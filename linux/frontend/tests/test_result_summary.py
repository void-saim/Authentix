"""Task 4.11: Copy Summary, animated loading state, inline error state."""

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QPushButton

from backend.core.report import RiskReport
from frontend import themes as theme
from frontend.widgets.result_panel import NO_SIGNALS_TEXT, ResultPanel


def _panel(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    return panel


def _copy(panel) -> str:
    QGuiApplication.clipboard().clear()
    panel.findChild(QPushButton, "copySummaryButton").click()
    return QGuiApplication.clipboard().text()


def test_copy_summary_contents_without_input(qtbot):
    panel = _panel(qtbot)
    scanned = "http://secret-input.example/login?token=abc123"
    report = RiskReport(
        80, ["Suspicious word", "Odd domain"], mode="Online Verified", impacts=[40, None]
    )
    panel.show_report(report)
    text = _copy(panel)
    assert "Dangerous" in text
    assert "Risk score: 80/100" in text
    assert "Online Verified" in text
    assert "Suspicious word (+40 pts)" in text
    assert "Odd domain" in text
    assert scanned not in text and "abc123" not in text


def test_copy_summary_no_reasons_and_no_mode(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(0))
    text = _copy(panel)
    assert NO_SIGNALS_TEXT in text
    assert "Mode:" not in text
    assert "Safe" in text


def test_copy_summary_follows_latest_report(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(80, ["first"]))
    panel.show_report(RiskReport(10, ["second"]))
    text = _copy(panel)
    assert "second" in text and "first" not in text
    panel.show_loading()
    assert panel.summary_text() == ""


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    score=st.integers(0, 100),
    reasons=st.lists(st.text(min_size=1, max_size=20), max_size=5),
    mode=st.sampled_from([None, "Online Verified", "Offline Heuristic"]),
)
def test_property_28_copy_has_report_fields(qtbot, score, reasons, mode):
    """**Validates: Requirements 25.5**"""
    panel = _panel(qtbot)
    report = RiskReport(score, reasons, mode=mode)
    panel.show_report(report)
    text = _copy(panel)
    assert report.level in text
    assert f"{report.score}/100" in text
    if mode:
        assert mode in text
    for reason in reasons:
        assert reason in text
    if not reasons:
        assert NO_SIGNALS_TEXT in text


def test_loading_animates_and_stops_on_result(qtbot):
    theme.set_motion_enabled(True)
    try:
        panel = _panel(qtbot)
        panel.show_loading()
        assert panel.state() == "loading"
        assert panel.loading_animating()
        panel.show_report(RiskReport(10, ["r"]))
        assert not panel.loading_animating()
        panel.show_loading()
        assert panel.loading_animating()
        panel.show_error("boom")
        assert not panel.loading_animating()
        panel.show_loading()
        panel.show_empty()
        assert not panel.loading_animating()
    finally:
        theme.set_motion_enabled(False)


def test_loading_static_with_reduced_motion(qtbot):
    panel = _panel(qtbot)
    panel.show_loading()
    assert panel.state() == "loading"
    assert not panel.loading_animating()


def test_error_text_shown_inline_as_plain_text(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_error("<b>Could not read</b> the file.")
    assert panel.state() == "error"
    assert panel.error_text() == "<b>Could not read</b> the file."
    assert panel._error_label.isVisible()
    assert panel.reason_rows() == []


@pytest.mark.parametrize("score", [0, 50, 90])
def test_copy_button_present_in_result_state(qtbot, score):
    panel = _panel(qtbot)
    panel.show()
    panel.show_report(RiskReport(score, ["r"]))
    assert panel.findChild(QPushButton, "copySummaryButton").isVisible()
