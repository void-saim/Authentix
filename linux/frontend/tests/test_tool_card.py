"""Card workspace for the three text tools (task 4.7)."""

from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QPushButton

from backend.core.call_script import MAX_CALL_SCRIPT_LENGTH
from backend.core.message import MAX_MESSAGE_LENGTH
from backend.core.report import RiskReport
from backend.core.url import MAX_URL_LENGTH
from frontend.main_window import TEXT_TOOLS, MainWindow
from frontend.widgets import tool_card

LIMITS = {
    "url": MAX_URL_LENGTH,
    "message": MAX_MESSAGE_LENGTH,
    "call": MAX_CALL_SCRIPT_LENGTH,
}
LABELS = {"url": "Link to check", "message": "Message text", "call": "What the caller said"}
KEYS = ["url", "message", "call", "qr", "screenshot"]


class _Service:
    def __init__(self):
        self.calls = []

    def _scan(self, name, value):
        self.calls.append((name, value))
        return RiskReport(10, ["r"])

    def scan_url(self, v):
        return self._scan("url", v)

    def scan_message(self, v):
        return self._scan("message", v)

    def scan_call(self, v):
        return self._scan("call", v)

    def scan_qr(self, v):
        return self._scan("qr", v)

    def scan_screenshot(self, v):
        return self._scan("screenshot", v)

    def history(self):
        return []


@pytest.fixture
def window(qtbot):
    w = MainWindow(scan_service=_Service())
    qtbot.addWidget(w)
    return w


def _select(window, key):
    window.tool_list.setCurrentRow(KEYS.index(key))
    return window.tool_cards[key]


@pytest.mark.parametrize("key", TEXT_TOOLS)
def test_card_labels_hint_and_counter(window, key):
    card = _select(window, key)
    assert card.objectName() == "card"
    assert card.field_label.text() == LABELS[key]
    assert card.hint_label.text() == f"Up to {LIMITS[key]} characters"
    assert card.counter_label.text() == f"0 / {LIMITS[key]}"
    assert card.clear_button.objectName() == "clearButton"
    assert card.clear_button.text() == "Clear"
    assert window.analyze_buttons[key] is card.analyze_button
    assert window.input_widgets[key] is card.editor


@pytest.mark.parametrize("key", TEXT_TOOLS)
def test_counter_updates_and_flags_over_limit(window, key):
    card = _select(window, key)
    card.editor.setPlainText("abc")
    assert card.counter_label.text() == f"3 / {LIMITS[key]}"
    assert card.counter_label.property("over") is False
    card.editor.setPlainText("x" * (LIMITS[key] + 1))
    assert card.counter_label.property("over") is True
    card.editor.setPlainText("x" * LIMITS[key])
    assert card.counter_label.property("over") is False


def test_limits_come_from_analyzer_constants():
    assert tool_card.CARD_SPECS["url"][1] == MAX_URL_LENGTH
    assert tool_card.CARD_SPECS["message"][1] == MAX_MESSAGE_LENGTH
    assert tool_card.CARD_SPECS["call"][1] == MAX_CALL_SCRIPT_LENGTH
    source = Path(tool_card.__file__).read_text(encoding="utf-8")
    for number in ("2048", "5000"):
        assert number not in source


def test_clear_empties_only_the_input(qtbot, window):
    card = _select(window, "url")
    card.editor.setPlainText("http://a.example")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.result_panel.state() == "result", timeout=5000)
    card.clear_button.click()
    assert card.editor.toPlainText() == ""
    assert window.result_panel.state() == "result"


def test_analyze_button_names_and_run_scan(qtbot, window):
    card = _select(window, "message")
    button = window.analyze_buttons["message"]
    assert button.text() == "Analyze Risk"
    assert button.objectName() == "primaryButton"
    assert button.accessibleName() == "Analyze message"
    card.editor.setPlainText("hello")
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.result_panel.state() == "result", timeout=5000)
    assert window.scan_service.calls == [("message", "hello")]


def test_busy_disables_clear_input_and_analyze(window):
    card = _select(window, "call")
    assert card.clear_button.isEnabled()
    window._set_busy(True)
    assert not card.clear_button.isEnabled()
    assert not card.editor.isEnabled()
    assert not card.analyze_button.isEnabled()
    window._set_busy(False)
    assert card.clear_button.isEnabled()
    assert card.editor.isEnabled()
    assert card.analyze_button.isEnabled()


def test_clear_enabled_without_service(qtbot):
    w = MainWindow(scan_service=None)
    qtbot.addWidget(w)
    for key in TEXT_TOOLS:
        assert w.tool_cards[key].clear_button.isEnabled()
        assert not w.analyze_buttons[key].isEnabled()


def test_ctrl_return_triggers_analyze(qtbot, window):
    window.show()
    qtbot.waitExposed(window)
    window.activateWindow()
    card = _select(window, "url")
    card.editor.setPlainText("http://a.example")
    card.editor.setFocus()
    qtbot.waitUntil(lambda: card.editor.hasFocus(), timeout=3000)
    QTest.keyClick(card.editor, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
    qtbot.waitUntil(lambda: window.scan_service.calls != [], timeout=5000)
    assert window.scan_service.calls[0] == ("url", "http://a.example")


def test_tab_order_input_clear_analyze(qtbot, window):
    window.show()
    qtbot.waitExposed(window)
    card = _select(window, "url")
    chain = []
    widget = card.editor.nextInFocusChain()
    while widget is not card.editor and len(chain) < 50:
        if widget in (card.clear_button, card.analyze_button):
            chain.append(widget)
        widget = widget.nextInFocusChain()
    assert chain == [card.clear_button, card.analyze_button]


def test_card_has_labels_only_plain_text(window):
    card = _select(window, "url")
    for label in card.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText
    assert len(card.findChildren(QPushButton)) == 2
