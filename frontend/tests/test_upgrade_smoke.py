"""GUI smoke tests for the upgraded window (offline, isolated settings, no motion)."""

import pytest
from PySide6.QtCore import QSettings

from backend.core.report import RiskReport
from backend.exceptions import AnalysisError
from frontend import demo_samples, themes as theme
from frontend.main_window import TOOLS, MainWindow

KEYS = [t[0] for t in TOOLS]
REASONS = ["Link uses a lookalike domain", "Asks for a PIN"]


class FakeService:
    """In-memory stand-in for ScanService; never touches the network."""

    has_web_verifier = False

    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.error: Exception | None = None
        self.online_flag = False

    def set_online_enabled(self, enabled: bool) -> None:
        self.online_flag = enabled

    def scan_url(self, value):
        if self.error is not None:
            raise self.error
        report = RiskReport(80, REASONS)
        self.rows.insert(
            0,
            {
                "timestamp": "2024-01-01T00:00:00",
                "input_type": "url",
                "input_text": str(value),
                "score": report.score,
                "level": report.level,
            },
        )
        return report

    scan_message = scan_call = scan_qr = scan_screenshot = scan_url

    def history(self):
        return list(self.rows)

    def clear_history(self):
        self.rows = []


@pytest.fixture
def svc():
    return FakeService()


@pytest.fixture
def window(qtbot, svc):
    win = MainWindow(scan_service=svc)
    qtbot.addWidget(win)
    return win


def _wait_state(qtbot, win, state):
    qtbot.waitUntil(lambda: win.result_panel.state() == state, timeout=5000)


def test_window_launches(window):
    assert window.windowTitle() == "Authentix"
    assert window.result_panel.state() == "empty"
    assert window.current_tool() == "url"
    assert not theme.motion_enabled()


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_theme_switching_applies_and_persists(window, mode):
    other = "dark" if mode == "light" else "light"
    window.set_theme(other)
    window.set_theme(mode)
    expected = theme.LIGHT if mode == "light" else theme.DARK
    assert theme.current_palette() == expected
    assert theme.load_saved_mode() == mode
    assert QSettings("Authentix", "Authentix").value(theme.SETTINGS_KEY) == mode


def test_demo_sample_loads_without_scanning(window, svc):
    sample = demo_samples.samples_for("url")[0]
    window.load_demo_sample(sample)
    assert window.input_widgets["url"].toPlainText() == sample.payload
    assert window.analyze_buttons["url"].isEnabled()
    assert window.result_panel.state() == "empty"
    assert svc.rows == []


def test_mocked_scan_updates_result_panel(qtbot, window, svc):
    window.input_widgets["url"].setPlainText("http://lookalike.example/")
    window.analyze_buttons["url"].click()
    _wait_state(qtbot, window, "result")
    panel = window.result_panel
    assert panel.level_text() == "Dangerous"
    assert panel.level_colour_text() == theme.level_colour("Dangerous")
    assert "80" in panel._score_label.text()
    assert panel.reasons() == REASONS
    assert len(panel.reason_rows()) == len(REASONS)
    assert window.history_table.row_count() == 1


def test_failing_service_shows_inline_error(qtbot, window, svc, monkeypatch):
    err = AnalysisError("Analysis failed message.")
    svc.error = err
    window.input_widgets["url"].setPlainText("http://a.example/")
    window.analyze_buttons["url"].click()
    _wait_state(qtbot, window, "error")
    assert window.result_panel.error_text() == err.user_message
    assert window.history_table.row_count() == 0
    assert window.analyze_buttons["url"].isEnabled()


def test_clear_history_empties_table(qtbot, window, svc):
    window.input_widgets["url"].setPlainText("http://a.example/")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.history_table.row_count() == 1, timeout=5000)
    window.history_table._clear_button.click()
    assert svc.rows == []
    assert window.history_table.row_count() == 0


def test_online_toggle_persists_in_qsettings(qtbot, window, svc):
    assert window.online_enabled() is True
    window.online_action.trigger()
    assert window.online_enabled() is False
    assert QSettings("Authentix", "Authentix").value("online/enabled", True, type=bool) is False
    window.online_action.trigger()
    assert QSettings("Authentix", "Authentix").value("online/enabled", False, type=bool) is True
    window.online_action.trigger()
    again = MainWindow(scan_service=svc)
    qtbot.addWidget(again)
    assert again.online_enabled() is False
    assert not again.online_action.isChecked()
