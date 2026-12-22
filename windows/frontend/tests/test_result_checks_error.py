"""Task 4.11: online check rows and the inline error state in ResultPanel."""

import re

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QPushButton

from backend.core.report import RiskReport
from frontend import themes as theme
from frontend.widgets.result_panel import ResultPanel, summary_text

CHECKS = [
    ("Safe Browsing", "flagged"),
    ("Web search", "no key"),
    ("DNS/TLS", "ok"),
]


def _panel(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    return panel


def _rows(panel):
    return panel.findChildren(QLabel, "checkRow")


def test_check_rows_text_status_order(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_report(RiskReport(60, ["r"], checks=CHECKS))
    rows = _rows(panel)
    assert [r.text() for r in rows] == [
        "Safe Browsing: flagged",
        "Web search: no key",
        "DNS/TLS: ok",
    ]
    assert [r.property("status") for r in rows] == ["flagged", "no key", "ok"]
    assert all(r.textFormat() == Qt.TextFormat.PlainText for r in rows)
    assert panel.check_rows() == CHECKS
    heading = panel.findChild(QLabel, "fieldLabel")
    assert heading.text() == "Online checks"
    assert heading.isVisible()


def test_check_rows_hidden_without_checks_and_reset(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_report(RiskReport(10, ["r"]))
    assert panel.check_rows() == []
    assert _rows(panel) == []
    assert not panel._checks_box.isVisible()
    panel.show_report(RiskReport(10, ["r"], checks=CHECKS))
    assert panel._checks_box.isVisible()
    panel.show_report(RiskReport(10, ["r"], checks=[("DNS/TLS", "skipped")]))
    assert panel.check_rows() == [("DNS/TLS", "skipped")]
    assert len(_rows(panel)) == 1
    panel.show_report(RiskReport(10, ["r"]))
    assert panel.check_rows() == [] and not panel._checks_box.isVisible()
    for reset in (panel.show_empty, panel.show_loading, lambda: panel.show_error("x")):
        panel.show_report(RiskReport(10, ["r"], checks=CHECKS))
        reset()
        assert panel.check_rows() == []


STATUS_COLOUR = {
    "flagged": "dangerous", "denied": "dangerous",
    "not reached": "suspicious", "not verified": "suspicious", "problem found": "suspicious",
    "no match": "safe", "verified": "safe", "ok": "safe",
    "no key": "muted", "skipped": "muted",
}


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_qss_has_colour_rule_per_status(mode):
    palette = theme.DARK if mode == "dark" else theme.LIGHT
    qss = theme.build_qss(palette)
    for status, key in STATUS_COLOUR.items():
        pattern = re.compile(
            r'QLabel#checkRow\[status="%s"\][^{]*\{\s*color:\s*(#[0-9a-fA-F]{6})' % re.escape(status)
        )
        found = pattern.search(qss)
        assert found, status
        assert found.group(1) == palette[key]
    assert "gradient" not in qss.lower()


def test_summary_gains_checks_block_only_when_set():
    plain = summary_text(RiskReport(10, ["r"]))
    assert "Online checks" not in plain
    text = summary_text(RiskReport(10, ["r"], checks=CHECKS))
    assert text.startswith(plain)
    assert text.endswith(
        "Online checks:\n  Safe Browsing: flagged\n  Web search: no key\n  DNS/TLS: ok"
    )


def test_no_scanned_input_or_key_in_rows_or_summary(qtbot):
    panel = _panel(qtbot)
    scanned = "http://sentinel-input.example/?key=AIzaSECRET"
    report = RiskReport(40, ["Suspicious word"], checks=CHECKS)
    panel.show_report(report)
    blob = "\n".join(r.text() for r in _rows(panel)) + panel.summary_text()
    assert "sentinel-input" not in blob and "AIza" not in blob and scanned not in blob


def test_error_state_heading_message_and_literal_text(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_error("<b>x</b>")
    assert panel.state() == "error"
    assert panel.error_text() == "<b>x</b>"
    title = panel.findChild(QLabel, "errorTitle")
    assert title.text() == "Could not complete the scan"
    assert title.textFormat() == Qt.TextFormat.PlainText
    assert title.isVisible()
    assert panel._error_label.textFormat() == Qt.TextFormat.PlainText
    assert panel._strip.isVisible()
    assert panel._strip.colour() == theme.level_colour("Dangerous")


def test_dismiss_returns_to_empty_and_emits(qtbot):
    panel = _panel(qtbot)
    panel.show()
    panel.show_error("boom")
    button = panel.findChild(QPushButton, "ghostButton")
    assert button.text() == "Dismiss"
    with qtbot.waitSignal(panel.dismissed, timeout=1000):
        button.click()
    assert panel.state() == "empty"
    assert not panel._strip.isVisible()


def test_theme_switch_refresh_keeps_checks_and_error_strip(qtbot, qapp):
    theme.apply_theme(qapp, "light")
    panel = _panel(qtbot)
    panel.show_report(RiskReport(80, ["r"], checks=CHECKS))
    theme.apply_theme(qapp, "dark")
    panel.refresh_theme()
    assert panel.check_rows() == CHECKS
    panel.show_error("boom")
    assert panel._strip.colour() == theme.DARK["dangerous"]
    theme.apply_theme(qapp, "light")
    panel.refresh_theme()
    assert panel._strip.colour() == theme.LIGHT["dangerous"]
