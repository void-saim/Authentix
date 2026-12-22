"""Online Mode setting and first-use notice in MainWindow (no real network)."""

import pytest
from PySide6.QtCore import QSettings

from backend.core.report import RiskReport
from frontend import main_window as mw
from frontend.main_window import MainWindow


class FakeService:
    """Stands in for ScanService; records online flag changes."""

    def __init__(self, verifier: bool = True) -> None:
        self.has_web_verifier = verifier
        self.flag = False
        self.calls: list[bool] = []

    def set_online_enabled(self, enabled: bool) -> None:
        self.flag = enabled
        self.calls.append(enabled)

    def scan_url(self, text):
        return RiskReport(0, [])

    scan_message = scan_call = scan_qr = scan_screenshot = scan_url

    def history(self):
        return []

    def clear_history(self):
        pass


def _settings() -> QSettings:
    return QSettings("Authentix", "Authentix")


def _window(qtbot, svc, choice, shown):
    win = MainWindow(scan_service=svc)
    qtbot.addWidget(win)

    def fake():
        shown.append(1)
        return choice

    win._show_online_notice = fake
    return win


def _scan(qtbot, win, key="url", text="http://example.test/"):
    win.input_widgets[key].setPlainText(text)
    win.run_scan(key)
    qtbot.waitUntil(lambda: not win._busy, timeout=5000)


def test_defaults_and_service_offline_until_accepted(qtbot):
    svc = FakeService()
    win = MainWindow(scan_service=svc)
    qtbot.addWidget(win)
    assert win.online_enabled() is True
    assert win.online_notice_acknowledged() is False
    assert svc.flag is False
    assert win.online_action.isChecked()
    win.set_online_enabled(True)
    assert svc.flag is False


def test_enable_stores_ack_and_turns_service_online(qtbot):
    svc, shown = FakeService(), []
    win = _window(qtbot, svc, "enable", shown)
    _scan(qtbot, win)
    assert len(shown) == 1
    assert win.online_notice_acknowledged() is True
    assert svc.flag is True
    assert _settings().value("online/notice_acknowledged", False, type=bool) is True


def test_stay_offline_persists_disabled_without_ack(qtbot):
    svc, shown = FakeService(), []
    win = _window(qtbot, svc, "offline", shown)
    _scan(qtbot, win)
    assert win.online_enabled() is False
    assert _settings().value("online/enabled", True, type=bool) is False
    assert win.online_notice_acknowledged() is False
    assert svc.flag is False
    assert not win.online_action.isChecked()


def test_cancel_stays_offline_without_storing(qtbot):
    svc, shown = FakeService(), []
    win = _window(qtbot, svc, "cancel", shown)
    _scan(qtbot, win)
    assert win.online_enabled() is True
    assert win.online_notice_acknowledged() is False
    assert svc.flag is False


@pytest.mark.parametrize("choice", ["enable", "offline", "cancel"])
def test_notice_shown_once(qtbot, choice):
    svc, shown = FakeService(), []
    win = _window(qtbot, svc, choice, shown)
    _scan(qtbot, win)
    _scan(qtbot, win)
    assert len(shown) == 1


def test_menu_action_toggles_and_persists(qtbot):
    svc = FakeService()
    win = MainWindow(scan_service=svc)
    qtbot.addWidget(win)
    win.online_action.trigger()
    assert win.online_enabled() is False
    assert _settings().value("online/enabled", True, type=bool) is False
    win.online_action.trigger()
    assert win.online_enabled() is True
    win2 = MainWindow(scan_service=svc)
    qtbot.addWidget(win2)
    assert win2.online_enabled() is True


def test_acknowledged_and_enabled_syncs_service_at_start(qtbot):
    _settings().setValue("online/notice_acknowledged", True)
    svc = FakeService()
    win = MainWindow(scan_service=svc)
    qtbot.addWidget(win)
    assert svc.flag is True
    win.set_online_enabled(False)
    assert svc.flag is False


def test_notice_text_has_privacy_statements():
    text = mw.ONLINE_NOTICE_TEXT
    for part in (
        "without its query string or fragment",
        "registered domain and the brand name",
        "host name",
        "never sent",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "GOOGLE_CUSTOM_SEARCH_API_KEY",
        "GOOGLE_CUSTOM_SEARCH_CX",
        "never logged or stored",
        "turned off",
    ):
        assert part in text


def test_service_without_verifier_never_shows_notice(qtbot):
    svc, shown = FakeService(verifier=False), []
    win = _window(qtbot, svc, "enable", shown)
    _scan(qtbot, win)
    assert shown == []


def test_message_without_links_and_call_skip_notice(qtbot):
    svc, shown = FakeService(), []
    win = _window(qtbot, svc, "enable", shown)
    _scan(qtbot, win, "message", "hello there")
    _scan(qtbot, win, "call", "hello")
    assert shown == []
    _scan(qtbot, win, "message", "see https://example.test/x")
    assert len(shown) == 1


@pytest.mark.parametrize(
    ("clicked", "expected"),
    [
        (mw.ONLINE_ENABLE_LABEL, "enable"),
        (mw.ONLINE_STAY_OFFLINE_LABEL, "offline"),
        (None, "cancel"),
    ],
)
def test_notice_dialog_button_mapping(qtbot, monkeypatch, clicked, expected):
    win = MainWindow(scan_service=FakeService())
    qtbot.addWidget(win)
    seen = {}

    def fake_exec(self):
        seen["text"] = self.text()
        seen["buttons"] = {b.text(): b for b in self.buttons()}
        seen["clicked"] = seen["buttons"].get(clicked)
        return 0

    monkeypatch.setattr(mw.QMessageBox, "exec", fake_exec)
    monkeypatch.setattr(mw.QMessageBox, "clickedButton", lambda self: seen["clicked"])
    assert win._show_online_notice() == expected
    assert set(seen["buttons"]) == {mw.ONLINE_ENABLE_LABEL, mw.ONLINE_STAY_OFFLINE_LABEL}
