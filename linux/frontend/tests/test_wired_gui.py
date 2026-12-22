"""Wired GUI tests: tools -> workers -> ResultPanel, history, and export.

A fake ScanService replaces the real one; nothing touches the network, the
real QSettings, or the user data folder.
"""

import json
import threading
from pathlib import Path

import pytest
from PySide6.QtCore import Qt, QThreadPool, QTimer
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialog, QFileDialog, QMessageBox

from backend.core.report import RiskReport
from backend.exceptions import (
    AnalysisError,
    DatabaseError,
    InvalidInputError,
    UnsupportedFileError,
)
from frontend import workers
from frontend.main_window import IMAGE_TOOLS, TEXT_TOOLS, MainWindow

KEYS = ["url", "message", "call", "qr", "screenshot"]
SCAN_METHODS = {
    "url": "scan_url",
    "message": "scan_message",
    "call": "scan_call",
    "qr": "scan_qr",
    "screenshot": "scan_screenshot",
}
SENTINEL = "SENTINEL-input-7f3a9c"
REASONS = ["First reason", "Second reason: pin batain"]


class FakeService:
    """Records calls; can return a report, raise an error, or block on a gate."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []
        self.report = RiskReport(75, REASONS)
        self.error: Exception | None = None
        self.gate: threading.Event | None = None
        self.entered = threading.Event()
        self.rows: list[dict] = []
        self.history_calls = 0
        self.clear_calls = 0
        self.clear_error: Exception | None = None
        self.closed = False

    def _scan(self, name: str, value):
        self.calls.append((name, value))
        self.entered.set()
        if self.gate is not None:
            assert self.gate.wait(10), "gate was never released"
        if self.error is not None:
            raise self.error
        self.rows = [
            {
                "timestamp": f"t{len(self.calls)}",
                "input_type": name,
                "input_text": "x",
                "score": self.report.score,
                "level": self.report.level,
            },
            *self.rows,
        ]
        return self.report

    def scan_url(self, value):
        return self._scan("scan_url", value)

    def scan_message(self, value):
        return self._scan("scan_message", value)

    def scan_call(self, value):
        return self._scan("scan_call", value)

    def scan_qr(self, value):
        return self._scan("scan_qr", value)

    def scan_screenshot(self, value):
        return self._scan("scan_screenshot", value)

    def history(self):
        self.history_calls += 1
        return list(self.rows)

    def clear_history(self):
        self.clear_calls += 1
        if self.clear_error is not None:
            raise self.clear_error
        self.rows = []

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def no_real_log(monkeypatch):
    """The unexpected-error path must not write to the real log folder."""
    monkeypatch.setattr(workers, "log_unexpected", lambda *a, **k: None)


@pytest.fixture
def dialogs(monkeypatch):
    """Record any modal dialog use; tests assert the list stays empty."""
    used: list[str] = []
    for name in ("information", "warning", "critical", "question", "about"):
        monkeypatch.setattr(
            QMessageBox, name, staticmethod(lambda *a, _n=name, **k: used.append(_n))
        )
    monkeypatch.setattr(QMessageBox, "exec", lambda self, *a: used.append("exec") or 0)
    monkeypatch.setattr(QDialog, "exec", lambda self, *a: used.append("exec") or 0)
    return used


@pytest.fixture
def fake():
    svc = FakeService()
    yield svc
    if svc.gate is not None:
        svc.gate.set()
    QThreadPool.globalInstance().waitForDone(5000)


@pytest.fixture
def window(qtbot, fake, dialogs):
    w = MainWindow(scan_service=fake)
    qtbot.addWidget(w)
    return w


@pytest.fixture
def image_path(tmp_path):
    path = tmp_path / "img.png"
    image = QImage(8, 8, QImage.Format.Format_RGB32)
    image.fill(0xFF00FF)
    assert image.save(str(path))
    return path


def give_input(window, key, image_path):
    """Set the input for ``key`` and select its page."""
    window.tool_list.setCurrentRow(KEYS.index(key))
    if key in TEXT_TOOLS:
        window.input_widgets[key].setPlainText(f"{key} {SENTINEL}")
        return f"{key} {SENTINEL}"
    window.input_widgets[key]._accept_path(image_path)
    return image_path


def wait_state(qtbot, window, state):
    qtbot.waitUntil(lambda: window.result_panel.state() == state, timeout=5000)


# -- scans fill the result panel -------------------------------------
@pytest.mark.parametrize("key", KEYS)
def test_scan_fills_result_panel(qtbot, window, fake, dialogs, image_path, key):
    expected = give_input(window, key, image_path)
    QTest.mouseClick(window.analyze_buttons[key], Qt.MouseButton.LeftButton)
    wait_state(qtbot, window, "result")

    assert fake.calls == [(SCAN_METHODS[key], expected)]
    panel = window.result_panel
    assert panel.level_text() == "Dangerous"
    assert "75" in panel._score_label.text()
    assert panel.reasons() == REASONS
    assert window.last_tool == key
    assert window.last_report is fake.report
    assert dialogs == []


def test_pasted_image_bytes_reach_the_service(qtbot, window, fake):
    window.tool_list.setCurrentRow(KEYS.index("qr"))
    image = QImage(6, 6, QImage.Format.Format_RGB32)
    image.fill(0x00AA00)
    window.input_widgets["qr"]._accept_image(image)
    window.analyze_buttons["qr"].click()
    wait_state(qtbot, window, "result")
    name, value = fake.calls[0]
    assert name == "scan_qr"
    assert isinstance(value, bytes) and value.startswith(b"\x89PNG")


# -- errors ----------------------------------------------------------
@pytest.mark.parametrize(
    "error",
    [
        InvalidInputError("Bad input message."),
        UnsupportedFileError("Bad file message."),
        AnalysisError("Analysis failed message."),
        DatabaseError("Database failed message."),
    ],
)
def test_known_errors_show_inline_message(qtbot, window, fake, dialogs, error):
    fake.error = error
    window.input_widgets["url"].setPlainText("anything")
    before = fake.history_calls
    window.analyze_buttons["url"].click()
    wait_state(qtbot, window, "error")
    assert window.result_panel.error_text() == error.user_message
    assert fake.history_calls == before
    assert window.last_report is None
    assert not window.export_action.isEnabled()
    assert dialogs == []


def test_unexpected_error_shows_generic_message_only(qtbot, window, fake, dialogs):
    fake.error = RuntimeError(f"boom {SENTINEL} Traceback")
    window.input_widgets["message"].setPlainText("hello")
    window.tool_list.setCurrentRow(KEYS.index("message"))
    before = fake.history_calls
    window.analyze_buttons["message"].click()
    wait_state(qtbot, window, "error")
    text = window.result_panel.error_text()
    assert text == workers.GENERIC_ERROR
    assert "boom" not in text and SENTINEL not in text
    assert "Traceback" not in text and "RuntimeError" not in text
    assert fake.history_calls == before
    assert dialogs == []


def test_error_for_image_tool_and_recovery(qtbot, window, fake, image_path):
    give_input(window, "screenshot", image_path)
    fake.error = UnsupportedFileError("Unsupported file. Use a PNG or JPEG image up to 5 MB.")
    window.analyze_buttons["screenshot"].click()
    wait_state(qtbot, window, "error")
    assert window.analyze_buttons["screenshot"].isEnabled()
    fake.error = None
    window.analyze_buttons["screenshot"].click()
    wait_state(qtbot, window, "result")
    assert len(fake.calls) == 2


# -- busy state ------------------------------------------------------
def test_buttons_and_inputs_disabled_while_scanning(qtbot, window, fake, image_path):
    give_input(window, "qr", image_path)
    window.input_widgets["url"].setPlainText("http://a.example")
    window.tool_list.setCurrentRow(KEYS.index("url"))
    fake.gate = threading.Event()
    window.analyze_buttons["url"].click()
    assert window.result_panel.state() == "loading"
    assert fake.entered.wait(5)

    assert all(not b.isEnabled() for b in window.analyze_buttons.values())
    for key in TEXT_TOOLS:
        assert not window.input_widgets[key].isEnabled()
    for key in IMAGE_TOOLS:
        assert not window.input_widgets[key].isEnabled()

    # A second click, direct or on another tool, must not start another scan.
    window.analyze_buttons["url"].click()
    window.analyze_buttons["qr"].click()
    window.run_scan("url")
    window.run_scan("qr")
    assert len(fake.calls) == 1

    fake.gate.set()
    wait_state(qtbot, window, "result")
    for key in TEXT_TOOLS:
        assert window.analyze_buttons[key].isEnabled()
        assert window.input_widgets[key].isEnabled()
    assert window.analyze_buttons["qr"].isEnabled()  # image still selected
    assert not window.analyze_buttons["screenshot"].isEnabled()  # none selected
    assert window.input_widgets["qr"].isEnabled()
    assert len(fake.calls) == 1


def test_event_loop_keeps_running_while_scan_blocks(qtbot, window, fake):
    window.input_widgets["url"].setPlainText("http://a.example")
    fake.gate = threading.Event()
    ticks = []
    timer = QTimer(window)
    timer.setInterval(10)
    timer.timeout.connect(lambda: ticks.append(1))
    timer.start()
    window.analyze_buttons["url"].click()
    assert fake.entered.wait(5)
    qtbot.waitUntil(lambda: len(ticks) >= 3, timeout=3000)
    assert window.result_panel.state() == "loading"
    timer.stop()
    fake.gate.set()
    wait_state(qtbot, window, "result")


# -- history ---------------------------------------------------------
def test_history_refreshes_after_each_successful_scan(qtbot, window, fake):
    assert window.history_table.row_count() == 0
    window.input_widgets["url"].setPlainText("http://a.example")
    for expected in (1, 2):
        window.analyze_buttons["url"].click()
        qtbot.waitUntil(lambda: window.history_table.row_count() == expected, timeout=5000)
    assert window.result_panel.state() == "result"


def test_clear_history_button_empties_table(qtbot, window, fake):
    fake.rows = [{"timestamp": "t", "input_type": "url", "input_text": "x",
                  "score": 1, "level": "Safe"}]
    window.refresh_history()
    assert window.history_table.row_count() == 1
    window.history_table._clear_button.click()
    assert fake.clear_calls == 1
    assert window.history_table.row_count() == 0


def test_clear_history_database_error_goes_to_status_bar(window, fake, dialogs):
    fake.rows = [{"timestamp": "t", "input_type": "url", "input_text": "x",
                  "score": 1, "level": "Safe"}]
    window.refresh_history()
    fake.clear_error = DatabaseError("History could not be cleared.")
    window.history_table._clear_button.click()
    assert window.statusBar().currentMessage() == "History could not be cleared."
    assert window.history_table.row_count() == 1
    assert dialogs == []


# -- shortcuts -------------------------------------------------------
def test_ctrl_return_in_text_input_triggers_analyze(qtbot, window, fake):
    window.show()
    qtbot.waitExposed(window)
    window.activateWindow()
    window.tool_list.setCurrentRow(KEYS.index("message"))
    editor = window.input_widgets["message"]
    editor.setPlainText("hello there")
    editor.setFocus()
    qtbot.waitUntil(lambda: editor.hasFocus(), timeout=3000)
    QTest.keyClick(editor, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
    wait_state(qtbot, window, "result")
    assert fake.calls == [("scan_message", "hello there")]


@pytest.mark.parametrize("key", KEYS)
def test_paste_shortcut_routes_only_to_current_image_page(window, key):
    pasted: dict[str, int] = {k: 0 for k in IMAGE_TOOLS}
    for k in IMAGE_TOOLS:
        window.input_widgets[k].paste = lambda _k=k: pasted.__setitem__(_k, pasted[_k] + 1)
    window.tool_list.setCurrentRow(KEYS.index(key))
    window._paste_shortcut.activated.emit()
    expected = {k: (1 if k == key else 0) for k in IMAGE_TOOLS}
    assert pasted == expected


def test_paste_ignored_while_busy(qtbot, window, fake, image_path):
    give_input(window, "qr", image_path)
    pasted = []
    window.input_widgets["qr"].paste = lambda: pasted.append(1)
    fake.gate = threading.Event()
    window.analyze_buttons["qr"].click()
    assert fake.entered.wait(5)
    window._paste_shortcut.activated.emit()
    assert pasted == []
    fake.gate.set()
    wait_state(qtbot, window, "result")
    window._paste_shortcut.activated.emit()
    assert pasted == [1]


# -- export ----------------------------------------------------------
def pick(monkeypatch, path, selected="JSON (*.json)"):
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(path), selected))
    )


def scan_once(qtbot, window, key="message"):
    window.tool_list.setCurrentRow(KEYS.index(key))
    window.input_widgets[key].setPlainText(f"please send otp {SENTINEL}")
    window.analyze_buttons[key].click()
    wait_state(qtbot, window, "result")


def test_export_action_enabled_only_after_successful_scan(qtbot, window):
    assert not window.export_action.isEnabled()
    scan_once(qtbot, window)
    assert window.export_action.isEnabled()


def test_export_json_is_valid_and_has_no_input(qtbot, window, monkeypatch, tmp_path):
    scan_once(qtbot, window)
    target = tmp_path / "out.json"
    pick(monkeypatch, target)
    window.export_current_report()
    raw = target.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert set(data) == {"tool", "score", "level", "reasons", "note", "generated_at"}
    assert data["tool"] == "message"
    assert data["score"] == 75 and data["level"] == "Dangerous"
    assert data["reasons"] == REASONS
    assert SENTINEL not in raw
    assert window.statusBar().currentMessage() == "Report saved."


def test_export_text_has_no_input(qtbot, window, monkeypatch, tmp_path):
    scan_once(qtbot, window)
    target = tmp_path / "out.txt"
    pick(monkeypatch, target, "Text (*.txt)")
    window.export_current_report()
    raw = target.read_text(encoding="utf-8")
    assert "Result: Dangerous (75/100)" in raw
    assert "First reason" in raw
    assert SENTINEL not in raw


@pytest.mark.parametrize(
    "selected,suffix", [("JSON (*.json)", ".json"), ("Text (*.txt)", ".txt")]
)
def test_export_appends_suffix_from_filter(qtbot, window, monkeypatch, tmp_path, selected, suffix):
    scan_once(qtbot, window)
    pick(monkeypatch, tmp_path / "report", selected)
    window.export_current_report()
    assert (tmp_path / f"report{suffix}").is_file()
    assert window.statusBar().currentMessage() == "Report saved."


def test_export_unsupported_suffix_shows_status_message(qtbot, window, monkeypatch, tmp_path, dialogs):
    scan_once(qtbot, window)
    pick(monkeypatch, tmp_path / "out.csv")
    window.export_current_report()
    assert window.statusBar().currentMessage() == "Choose a .json or .txt file name."
    assert list(tmp_path.iterdir()) == []
    assert dialogs == []


def test_export_cancel_does_nothing(qtbot, window, monkeypatch, tmp_path):
    scan_once(qtbot, window)
    window.statusBar().clearMessage()
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: ("", ""))
    )
    window.export_current_report()
    assert window.statusBar().currentMessage() == ""
    assert list(tmp_path.iterdir()) == []


def test_export_oserror_shows_generic_status_message(qtbot, window, monkeypatch, tmp_path, dialogs):
    scan_once(qtbot, window)
    pick(monkeypatch, tmp_path / "no-such-dir" / "out.json")
    window.export_current_report()
    assert window.statusBar().currentMessage() == "The report could not be saved."
    assert dialogs == []


def test_export_without_report_does_not_open_dialog(window, monkeypatch):
    def fail(*a, **k):
        raise AssertionError("dialog must not open")

    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(fail))
    window.export_current_report()


def test_image_path_is_a_path_object(qtbot, window, fake, image_path):
    give_input(window, "screenshot", image_path)
    window.analyze_buttons["screenshot"].click()
    wait_state(qtbot, window, "result")
    assert isinstance(fake.calls[0][1], Path)
