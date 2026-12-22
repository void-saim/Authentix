"""Task 4.10: structured reason rows and the mode chip in ResultPanel."""

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QWidget

from backend.core.report import RiskReport
from frontend import themes as theme
from frontend.widgets.result_panel import NO_SIGNALS_TEXT, ResultPanel


def _panel(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    return panel


def _rows(panel):
    return panel.findChildren(QWidget, "reasonRow")


def _tags(panel):
    return panel.findChildren(QLabel, "impactTag")


def test_rows_match_reasons_in_order(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(60, ["a", "b", "c"], impacts=[40, None, 20]))
    assert len(_rows(panel)) == 3
    assert [r for r, _ in panel.reason_rows()] == ["a", "b", "c"]
    assert panel.reasons() == ["a", "b", "c"]
    assert panel.findChildren(QLabel, "noReasons") == []


def test_impact_tags_only_for_int_impacts(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_report(RiskReport(60, ["a", "b", "c"], impacts=[40, None, 20]))
    assert panel.reason_rows() == [("a", "+40 pts"), ("b", None), ("c", "+20 pts")]
    tags = _tags(panel)
    assert [t.isHidden() for t in tags] == [False, True, False]
    assert tags[0].text() == "+40 pts"
    panel.show_report(RiskReport(10, ["x"]))
    assert panel.reason_rows() == [("x", None)]
    assert all(t.isHidden() for t in _tags(panel))


@pytest.mark.parametrize(
    "mode,variant",
    [("Online Verified", "on"), ("Offline Heuristic Fallback", "off")],
)
def test_mode_chip_text_and_variant(qtbot, mode, variant):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(10, ["r"], mode=mode))
    assert panel.mode_text() == f"Mode: {mode}"
    assert panel._mode_label.property("variant") == variant
    assert not panel._mode_label.isHidden()


def test_mode_chip_hidden_without_mode(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(10, ["r"]))
    assert panel._mode_label.isHidden()
    assert panel.mode_text() == ""


def test_no_reasons_line_only_for_empty_list(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(0))
    labels = panel.findChildren(QLabel, "noReasons")
    assert len(labels) == 1
    assert labels[0].text() == NO_SIGNALS_TEXT
    assert labels[0].textFormat() == Qt.TextFormat.PlainText
    assert _rows(panel) == []
    panel.show_report(RiskReport(10, ["r"]))
    assert panel.findChildren(QLabel, "noReasons") == []


def test_markup_stays_literal_in_reason_and_tag(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(10, ["<b>x</b>"], impacts=[5]))
    labels = _rows(panel)[0].findChildren(QLabel)
    assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in labels)
    assert labels[0].text() == "<b>x</b>"
    assert labels[1].text() == "+5 pts"


def test_stale_rows_cleared(qtbot):
    panel = _panel(qtbot)
    panel.show_report(RiskReport(60, ["a", "b", "c"]))
    panel.show_report(RiskReport(10, ["z"]))
    assert [r for r, _ in panel.reason_rows()] == ["z"]
    panel.show_loading()
    assert panel.reason_rows() == []
    panel.show_report(RiskReport(10, ["q"]))
    panel.show_error("boom")
    assert panel.reason_rows() == []
    panel.show_report(RiskReport(10, ["q"]))
    panel.show_empty()
    assert panel.reason_rows() == []
    assert panel.reasons() == []


def test_many_and_long_reasons_do_not_widen_panel(qtbot):
    panel = _panel(qtbot)
    panel.resize(panel.minimumWidth(), 300)
    panel.show()
    reasons = [f"reason {i} " + "long words here " * 10 for i in range(30)]
    panel.show_report(RiskReport(80, reasons, impacts=[5] * 30))
    qtbot.wait(20)
    assert panel.width() == panel.minimumWidth()
    scroll = panel._reasons_scroll
    assert not scroll.horizontalScrollBar().isVisible()
    assert scroll.verticalScrollBar().maximum() > 0
    assert panel._reasons_body.width() <= scroll.viewport().width()


@pytest.mark.parametrize("level,score", [("Safe", 5), ("Suspicious", 45), ("Dangerous", 80)])
def test_strip_colour_follows_level(qtbot, qapp, level, score):
    theme.apply_theme(qapp, "light")
    panel = _panel(qtbot)
    panel.show_report(RiskReport(score, ["r"]))
    assert panel._strip.level() == level
    assert panel._strip.colour() == theme.level_colour(level)


def test_theme_switch_refresh_keeps_rows(qtbot, qapp):
    theme.apply_theme(qapp, "light")
    panel = _panel(qtbot)
    panel.show_report(RiskReport(80, ["r"], mode="Online Verified", impacts=[40]))
    theme.apply_theme(qapp, "dark")
    panel.refresh_theme()
    assert panel.level_colour_text() == theme.level_colour("Dangerous")
    assert panel.reason_rows() == [("r", "+40 pts")]
    theme.apply_theme(qapp, "light")
