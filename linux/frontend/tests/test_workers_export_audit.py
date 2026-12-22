"""Task 3.6 audit gaps: slow online scans, error recovery, export content, quit wait."""

import json
import threading
import time

import pytest
from PySide6.QtCore import QSettings, QThreadPool, QTimer
from PySide6.QtWidgets import QFileDialog

import frontend.application as application
from backend.core.report import RiskReport
from backend.storage.threat_db import ThreatDatabase
from backend.exceptions import InvalidInputError
from frontend.main_window import MainWindow
from frontend.workers import ScanWorker
from backend.services.scan_service import ScanService
from backend.services.web_verifier import MODE_ONLINE, OnlineVerdict

SLOW_SECONDS = 0.6


class SlowVerifier:
    """Online verifier stand-in that blocks the worker thread for a while."""

    def __init__(self) -> None:
        self.thread_names: list[str] = []

    def verify(self, facts, url):
        self.thread_names.append(threading.current_thread().name)
        time.sleep(SLOW_SECONDS)
        return OnlineVerdict(
            points=15,
            reasons=("Slow online check reason.",),
            impacts=(15,),
            completed=1,
            attempted=1,
        )


@pytest.fixture(autouse=True)
def drain_pool():
    yield
    QThreadPool.globalInstance().waitForDone(5000)


def _enable_online_settings() -> None:
    settings = QSettings("Authentix", "Authentix")
    settings.setValue("online/enabled", True)
    settings.setValue("online/notice_acknowledged", True)
    settings.sync()


def test_slow_online_scan_keeps_event_loop_alive_and_recovers(qtbot):
    _enable_online_settings()
    db = ThreatDatabase(":memory:")
    verifier = SlowVerifier()
    service = ScanService(db, use_model=False, web_verifier=verifier)
    window = MainWindow(scan_service=service)
    qtbot.addWidget(window)
    assert service.online_enabled is True

    ticks: list[int] = []
    timer = QTimer(window)
    timer.setInterval(10)
    timer.timeout.connect(lambda: ticks.append(1))
    timer.start()

    window.input_widgets["url"].setPlainText("http://jazzcash-verify.xyz/login")
    window.analyze_buttons["url"].click()
    assert window.result_panel.state() == "loading"
    qtbot.waitUntil(lambda: len(ticks) >= 5, timeout=3000)
    assert window.result_panel.state() == "loading"  # still running, GUI responsive
    qtbot.waitUntil(lambda: window.result_panel.state() == "result", timeout=10000)
    timer.stop()

    assert verifier.thread_names and verifier.thread_names[0] != threading.main_thread().name
    assert window.last_report.mode == MODE_ONLINE
    assert window.history_table.row_count() == 1
    assert all(b.isEnabled() for k, b in window.analyze_buttons.items() if k in ("url", "message", "call"))
    assert window.input_widgets["url"].isEnabled()
    service.close()
    db.close()


class ErrService:
    def __init__(self) -> None:
        self.error: Exception | None = InvalidInputError("Bad input message.")
        self.rows: list[dict] = []

    def scan_url(self, value):
        if self.error is not None:
            raise self.error
        return RiskReport(40, ["r"], mode="Online Verified", impacts=[40])

    scan_message = scan_call = scan_qr = scan_screenshot = scan_url

    def history(self):
        return list(self.rows)

    def clear_history(self):
        self.rows = []


def test_error_reenables_buttons_and_inputs(qtbot):
    svc = ErrService()
    window = MainWindow(scan_service=svc)
    qtbot.addWidget(window)
    window.input_widgets["url"].setPlainText("x")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.result_panel.state() == "error", timeout=5000)
    assert not window._busy
    for key in ("url", "message", "call"):
        assert window.analyze_buttons[key].isEnabled()
        assert window.input_widgets[key].isEnabled()
    for key in ("qr", "screenshot"):
        assert window.input_widgets[key].isEnabled()


def _pick(monkeypatch, path):
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(path), "JSON (*.json)"))
    )


def test_export_is_the_active_report_with_mode_and_impacts(qtbot, monkeypatch, tmp_path):
    svc = ErrService()
    svc.error = None
    window = MainWindow(scan_service=svc)
    qtbot.addWidget(window)
    window.input_widgets["url"].setPlainText("SENTINEL-input-31337")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.result_panel.state() == "result", timeout=5000)

    # A later failed scan must not change which report is exported.
    svc.error = InvalidInputError("Bad input message.")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.result_panel.state() == "error", timeout=5000)

    target = tmp_path / "r.json"
    _pick(monkeypatch, target)
    window.export_current_report()
    raw = target.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert data["mode"] == "Online Verified"
    assert data["impacts"] == [40]
    assert data["score"] == 40
    assert "SENTINEL-input-31337" not in raw


def test_export_never_triggers_the_online_notice(qtbot, monkeypatch, tmp_path):
    class Svc(ErrService):
        has_web_verifier = True

        def set_online_enabled(self, enabled):
            pass

    svc = Svc()
    svc.error = None
    window = MainWindow(scan_service=svc)
    qtbot.addWidget(window)
    shown: list[int] = []
    window._show_online_notice = lambda: shown.append(1) or "cancel"
    window.input_widgets["url"].setPlainText("http://a.example")
    window.analyze_buttons["url"].click()
    qtbot.waitUntil(lambda: window.result_panel.state() == "result", timeout=5000)
    assert shown == [1]

    _pick(monkeypatch, tmp_path / "r.json")
    window.export_current_report()
    assert shown == [1]
    assert (tmp_path / "r.json").is_file()
    assert window.statusBar().currentMessage() == "Report saved."


def test_shutdown_waits_for_a_running_slow_worker():
    done = threading.Event()

    def slow():
        time.sleep(0.5)
        done.set()
        return 1

    worker = ScanWorker(slow)
    QThreadPool.globalInstance().start(worker)
    application.make_shutdown(None)()
    assert done.is_set()
