"""Task 8.4: XAI breakdown, Engine_Pill, offline badge and quick-mark controls."""

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QPushButton

from backend.core.hybrid_engine import SignalFactor
from backend.core.report import RiskReport
from frontend.widgets.result_panel import (
    OFFLINE_BADGE_TEXT,
    ResultPanel,
    engine_pill_text,
    latency_text,
    signal_lines,
)

SIGNALS = (
    SignalFactor("Lookalike match", 85, "Impersonates JazzCash."),
    SignalFactor("Advance ML N-Gram anomaly", 43, "Model rates it 90/100."),
    SignalFactor("Missing HTTPS", 20, "No HTTPS."),
)


def _panel(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show()
    return panel


def _url_report(mode="online", reason=None, signals=SIGNALS, ms=12.34):
    report = RiskReport(
        90, [s.detail for s in signals], impacts=[s.points for s in signals]
    )
    return report.with_signals(signals, ms, mode, reason)


def test_signal_lines_are_signed():
    lines = signal_lines(
        (SignalFactor("A", 85, ""), SignalFactor("B", 0, ""), SignalFactor("C", -15, ""))
    )
    assert lines == ["+85 A", "+0 B", "-15 C"]


def test_engine_pill_text_and_latency():
    assert engine_pill_text("online") == "\u25cf Online (GSB + ML)"
    assert engine_pill_text("offline") == "\u25cf Offline (Local ML)"
    assert latency_text(12.34) == "Scan time: 12.3 ms"
    assert latency_text(None) == ""
    assert latency_text(float("nan")) == ""


def test_url_result_shows_xai_breakdown_and_latency(qtbot):
    panel = _panel(qtbot)
    panel.show_report(_url_report())
    assert panel.xai_lines() == [
        "+85 Lookalike match",
        "+43 Advance ML N-Gram anomaly",
        "+20 Missing HTTPS",
    ]
    assert panel.latency_label_text() == "Scan time: 12.3 ms"
    assert all(
        lbl.textFormat() == Qt.TextFormat.PlainText
        for lbl in panel.findChildren(QLabel, "xaiLine")
    )
    # Existing rendering stays: score wording and reason rows with impacts.
    assert panel._score_label.text() == "Risk score: 90/100"
    assert panel.reason_rows()[0] == ("Impersonates JazzCash.", "+85 pts")


@pytest.mark.parametrize(
    "mode,reason,pill,badge",
    [
        ("online", None, "\u25cf Online (GSB + ML)", False),
        ("offline", "disabled", "\u25cf Offline (Local ML)", False),
        ("offline", "no_verifier", "\u25cf Offline (Local ML)", False),
        ("offline", "gsb_unreachable", "\u25cf Offline (Local ML)", True),
    ],
)
def test_engine_pill_and_offline_badge(qtbot, mode, reason, pill, badge):
    panel = _panel(qtbot)
    panel.show_report(_url_report(mode, reason))
    assert panel.engine_text() == pill
    assert panel.offline_badge_visible() is badge
    assert panel._offline_badge.text() == OFFLINE_BADGE_TEXT
    assert panel._engine_pill.isVisible()


def test_quick_mark_and_metrics_buttons_emit(qtbot):
    panel = _panel(qtbot)
    panel.show_report(_url_report())
    seen = []
    panel.quick_mark_requested.connect(seen.append)
    for status in ("Safe", "Suspicious", "Dangerous"):
        button = panel.findChild(QPushButton, f"quickMark{status}")
        assert button.isVisible() and button.text() == status
        button.click()
    assert seen == ["Safe", "Suspicious", "Dangerous"]
    with qtbot.waitSignal(panel.model_metrics_requested, timeout=1000):
        panel._metrics_button.click()


def test_non_url_result_hides_url_controls(qtbot):
    panel = _panel(qtbot)
    panel.show_report(_url_report())
    assert panel.url_controls_visible()
    panel.show_report(RiskReport(40, ["msg reason"], impacts=[40]))
    assert not panel.url_controls_visible()
    assert panel.xai_lines() == []
    assert panel.engine_text() == ""
    assert not panel._xai_box.isVisible()
    assert not panel.findChild(QPushButton, "quickMarkSafe").isVisible()
    assert panel.reason_rows() == [("msg reason", "+40 pts")]


@pytest.mark.parametrize("action", ["empty", "loading", "error"])
def test_other_states_clear_url_controls(qtbot, action):
    panel = _panel(qtbot)
    panel.show_report(_url_report())
    {"empty": panel.show_empty, "loading": panel.show_loading,
     "error": lambda: panel.show_error("boom")}[action]()
    assert not panel.url_controls_visible()
    assert panel.xai_lines() == []


def test_offline_reason_not_in_to_dict():
    data = _url_report("offline", "gsb_unreachable").to_dict()
    assert "offline_reason" not in data
    assert data["engine_mode"] == "offline"
    assert _url_report("offline", "gsb_unreachable").offline_reason == "gsb_unreachable"
    carried = _url_report("offline", "gsb_unreachable").with_extra(5, ["x"], [5])
    assert carried.offline_reason == "gsb_unreachable"
    assert RiskReport(10).offline_reason is None
