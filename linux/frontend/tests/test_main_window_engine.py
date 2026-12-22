"""MainWindow hybrid-engine wiring: Edit menu, marks, toggles, retrain, presets.

No network: services use an in-memory database, a temp marks file and the
isolated models/data folders from backend/tests/conftest.py. Retrain workers are fakes.

**Validates: Requirements 10.1, 10.2, 10.3, 10.4, 10.9, 11.1, 11.2, 11.5, 11.6,
11.8, 11.9, 11.10, 11.11, 11.12, 12.7, 12.8, 13.1, 13.3**
"""

import json
import re
import threading
from datetime import datetime, timedelta, timezone

import pytest
from PySide6.QtCore import QSettings, QThreadPool
from PySide6.QtWidgets import QDialog, QMessageBox

from backend.core.report import RiskReport
from backend.storage.threat_db import ThreatDatabase
from backend.storage.trust_marks import TrustMarkRepository
from frontend import demo_samples
from frontend.main_window import (
    ADVANCE_MODE_KEY,
    ONLINE_CHECK_KEY,
    MainWindow,
    count_new_marks,
    format_rejected_message,
    format_update_summary,
    mark_domain_for,
    should_auto_retrain,
)
from frontend.workers import ModelUpdateSignals, ScanWorker
from backend.services.scan_service import ScanService
from backend.scripts.train_url_model import TrainResult

NOW = datetime(2024, 6, 2, 12, 0, tzinfo=timezone.utc)


class FakeUpdateWorker(ScanWorker):
    """Stands in for ModelUpdateWorker: returns ``result`` or raises ``error``."""

    def __init__(self, result=None, error=None, gate=None):
        def run():
            if gate is not None:
                assert gate.wait(10)
            if error is not None:
                raise error
            return result

        super().__init__(run)
        self.signals = ModelUpdateSignals()


@pytest.fixture
def boxes(monkeypatch):
    shown: list[tuple[str, str, str]] = []
    for name in ("information", "warning"):
        monkeypatch.setattr(
            QMessageBox, name,
            staticmethod(lambda _p, title, text, *a, _n=name: shown.append((_n, title, text))),
        )
    monkeypatch.setattr(QDialog, "exec", lambda self, *a: shown.append(("exec", "", "")) or 0)
    return shown


@pytest.fixture
def repo(tmp_path):
    return TrustMarkRepository(tmp_path / "marks.json")


@pytest.fixture
def svc(repo):
    db = ThreatDatabase(":memory:")
    service = ScanService(db, trust_marks=repo)
    yield service
    QThreadPool.globalInstance().waitForDone(10000)
    service.close()
    db.close()


def _window(qtbot, service, **kwargs):
    win = MainWindow(scan_service=service, **kwargs)
    qtbot.addWidget(win)
    return win


def _scan(qtbot, win, key, text):
    win.tool_list.setCurrentRow(["url", "message", "call", "qr", "screenshot"].index(key))
    win.input_widgets[key].setPlainText(text)
    win.run_scan(key)
    qtbot.waitUntil(lambda: not win._busy, timeout=20000)


def _accept_online():
    qs = QSettings("Authentix", "Authentix")
    qs.setValue("online/notice_acknowledged", True)
    qs.sync()


# -- Edit menu ---------------------------------------------------------------
def test_edit_menu_layout_and_mnemonics(qtbot, svc):
    win = _window(qtbot, svc)
    menus = [a.text() for a in win.menuBar().actions()]
    assert menus == ["&File", "&Edit", "&View", "&Tools", "&Help"]
    letters = [t[t.index("&") + 1].lower() for t in menus]
    assert len(set(letters)) == len(letters)
    items = [("-" if a.isSeparator() else a.text().replace("&&", "+").replace("&", ""))
             for a in win.edit_menu.actions()]
    assert items == [
        "Mark Current Website as Safe",
        "Mark Current Website as Suspicious",
        "Mark Current Website as Dangerous",
        "-",
        "Manage Saved Website Marks...",
        "-",
        "Update Threat Intel + Retrain Model...",
    ]
    keys = [re.search(r"&([^&])", a.text().replace("&&", "")).group(1).lower()
            for a in win.edit_menu.actions() if not a.isSeparator()]
    assert len(set(keys)) == len(keys)


def test_mark_actions_follow_displayed_result(qtbot, svc):
    win = _window(qtbot, svc)
    assert not any(a.isEnabled() for a in win.mark_actions.values())
    _scan(qtbot, win, "url", "http://example-shop.example/login")
    assert win.current_url == "http://example-shop.example/login"
    assert all(a.isEnabled() for a in win.mark_actions.values())
    _scan(qtbot, win, "message", "hello there")
    assert win.current_url is None
    assert not any(a.isEnabled() for a in win.mark_actions.values())


def test_mark_current_saves_and_rescans(qtbot, svc, repo):
    win = _window(qtbot, svc)
    _scan(qtbot, win, "url", "https://jazcash.cm.pk/login")
    assert win.last_report.score >= 55
    win.mark_actions["Safe"].trigger()
    qtbot.waitUntil(lambda: not win._busy, timeout=20000)
    assert repo.get("jazcash.cm.pk").status == "Safe"
    assert repo.get("cm.pk") is None  # never the whole cm.pk suffix
    assert win.last_report.score == 5 and win.last_report.level == "Safe"
    win.result_panel.quick_mark_requested.emit("Dangerous")
    qtbot.waitUntil(lambda: not win._busy, timeout=20000)
    assert repo.get("jazcash.cm.pk").status == "Dangerous"
    assert win.last_report.score == 95


def test_manage_marks_dialog_opens(qtbot, svc, boxes):
    win = _window(qtbot, svc)
    win.manage_marks_action.trigger()
    assert ("exec", "", "") in boxes


def test_mark_domain_for():
    assert mark_domain_for("https://www.jazzcash.com.pk/x") == "jazzcash.com.pk"
    assert mark_domain_for("https://jazzcash.com.pk") == "jazzcash.com.pk"
    assert mark_domain_for("https://jazcash.cm.pk/login") == "jazcash.cm.pk"
    assert mark_domain_for("http://1.2.3.4/x") == "1.2.3.4"
    assert mark_domain_for("") is None


# -- toggles -----------------------------------------------------------------
def test_toggles_default_on_persist_and_reach_service(qtbot, svc):
    win = _window(qtbot, svc)
    assert win.online_check_box.isChecked() and win.advance_mode_box.isChecked()
    assert svc.online_check is True and svc.advance_mode is True
    win.advance_mode_box.setChecked(False)
    win.online_check_box.setChecked(False)
    assert svc.advance_mode is False and svc.online_check is False
    qs = QSettings("Authentix", "Authentix")
    assert qs.value(ADVANCE_MODE_KEY, True, type=bool) is False
    assert qs.value(ONLINE_CHECK_KEY, True, type=bool) is False
    again = _window(qtbot, svc)
    assert not again.advance_mode_box.isChecked() and not again.online_check_box.isChecked()


def test_online_check_needs_online_mode(qtbot, svc):
    win = _window(qtbot, svc)
    assert win.online_check_box.isEnabled()
    win.set_online_enabled(False)
    assert not win.online_check_box.isEnabled()
    win.set_online_enabled(True)
    assert win.online_check_box.isEnabled()


def test_update_controls_live_in_status_bar(qtbot, svc):
    win = _window(qtbot, svc)
    bar = win.statusBar()
    for widget in (win.update_model_button, win.online_check_box, win.advance_mode_box):
        assert bar.isAncestorOf(widget)
    assert win.update_model_button.text() == "Update Model"
    assert win.update_model_button.isEnabled() and win.retrain_action.isEnabled()
    assert not _window(qtbot, None).update_model_button.isEnabled()


# -- retrain -----------------------------------------------------------------
def _accepted():
    return TrainResult(accepted=True, accuracy=0.9612, total_samples=48213,
                       new_threats_count=1532, trained_at="2024-06-01T12:00:00+00:00")


def test_summary_and_rejected_texts():
    text = format_update_summary(_accepted())
    for part in ("New Threats Learned: 1532", "Total Samples: 48213",
                 "Validation Accuracy: 96.12%", "2024-06-01T12:00:00+00:00"):
        assert part in text
    rejected = format_rejected_message(TrainResult(accepted=False, accuracy=0.912))
    assert "91.20%" in rejected and "previous model was kept" in rejected


def test_manual_update_disables_controls_and_shows_summary(qtbot, svc, boxes):
    gate = threading.Event()
    win = _window(qtbot, svc, model_update_factory=lambda s: FakeUpdateWorker(_accepted(), gate=gate))
    assert win.start_model_update()
    assert not win.update_model_button.isEnabled() and not win.retrain_action.isEnabled()
    assert not win.start_model_update()  # only one at a time
    gate.set()
    qtbot.waitUntil(lambda: win.update_model_button.isEnabled(), timeout=10000)
    assert win.retrain_action.isEnabled()
    kind, _title, text = boxes[-1]
    assert kind == "information" and "Validation Accuracy: 96.12%" in text


def test_rejected_and_offline_runs_notify(qtbot, svc, boxes):
    from backend.exceptions import UpdateError
    from frontend.workers import OFFLINE_ERROR

    results = [FakeUpdateWorker(TrainResult(accepted=False, accuracy=0.9)),
               FakeUpdateWorker(error=UpdateError(OFFLINE_ERROR))]
    win = _window(qtbot, svc, model_update_factory=lambda s: results.pop(0))
    win.update_model_button.click()
    qtbot.waitUntil(lambda: len(boxes) == 1, timeout=10000)
    assert "previous model was kept" in boxes[0][2]
    qtbot.waitUntil(lambda: win.update_model_button.isEnabled(), timeout=10000)
    win.retrain_action.trigger()
    qtbot.waitUntil(lambda: len(boxes) == 2, timeout=10000)
    assert boxes[1][0] == "warning" and "appears to be offline" in boxes[1][2]


def test_should_auto_retrain_examples():
    fresh = (NOW - timedelta(hours=1)).isoformat()
    stale = (NOW - timedelta(hours=25)).isoformat()
    assert should_auto_retrain(True, None, 0, NOW)
    assert should_auto_retrain(True, stale, 0, NOW)
    assert should_auto_retrain(True, fresh, 5, NOW)
    assert not should_auto_retrain(True, fresh, 4, NOW)
    assert not should_auto_retrain(False, None, 9, NOW)
    assert not should_auto_retrain(False, stale, 0, NOW)


def test_count_new_marks_counts_only_recent_safe_and_dangerous(repo):
    for i, status in enumerate(("Safe", "Dangerous", "Suspicious")):
        repo.add_or_update(f"site{i}.example", status)
    assert count_new_marks(repo.list(), None) == 2
    assert count_new_marks(repo.list(), "2000-01-01T00:00:00+00:00") == 2
    assert count_new_marks(repo.list(), "2999-01-01T00:00:00+00:00") == 0


def _write_metrics(path, trained_at):
    path.write_text(json.dumps({"trained_at": trained_at, "total_samples": 1,
                                "new_threats_count": 0, "accuracy": 0.95, "precision": 0.95,
                                "recall": 0.95, "f1_score": 0.95}), encoding="utf-8")


def test_auto_retrain_trigger_in_window(qtbot, svc, repo, tmp_path, boxes):
    started = []

    def factory(service):
        started.append(service)
        return FakeUpdateWorker(_accepted())

    metrics = tmp_path / "model_metrics.json"
    win = _window(qtbot, svc, model_update_factory=factory, metrics_path=metrics)
    assert started == []  # never on construction
    assert not win.maybe_start_auto_retrain(NOW)  # notice not accepted: Online Mode is off
    _accept_online()
    _write_metrics(metrics, (NOW - timedelta(hours=1)).isoformat())
    assert not win.maybe_start_auto_retrain(NOW)  # fresh, no marks
    _write_metrics(metrics, (NOW - timedelta(hours=30)).isoformat())
    assert win.maybe_start_auto_retrain(NOW)
    qtbot.waitUntil(lambda: not win._retraining, timeout=10000)
    assert len(started) == 1 and boxes == []  # background run: status bar only
    win.set_online_enabled(False)
    metrics.unlink()
    assert not win.maybe_start_auto_retrain(NOW)
    assert len(started) == 1


# -- demo presets ------------------------------------------------------------
class PresetService:
    def __init__(self):
        self.calls = []

    def _scan(self, name, value):
        self.calls.append((name, value))
        return RiskReport(10, ["ok"])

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


def test_demo_presets_load_and_scan(qtbot):
    service = PresetService()
    win = _window(qtbot, service)
    labels = [a.text() for a in win.demo_presets_menu.actions()]
    presets = demo_samples.demo_presets()
    assert labels == [p.label for p in presets]
    win.preset_actions[3].trigger()
    qtbot.waitUntil(lambda: not win._busy, timeout=10000)
    assert win.current_tool() == "message"
    assert service.calls == [("message", presets[3].payload)]
    win.preset_actions[1].trigger()
    qtbot.waitUntil(lambda: not win._busy, timeout=10000)
    assert win.current_tool() == "url"
    assert service.calls[-1] == ("url", presets[1].payload)
    win._set_busy(True)
    assert not any(a.isEnabled() for a in win.preset_actions)
    win._set_busy(False)
    assert all(a.isEnabled() for a in win.preset_actions)
    assert not any(a.isEnabled() for a in _window(qtbot, None).preset_actions)


def test_model_metrics_entry(qtbot, svc, boxes):
    win = _window(qtbot, svc)
    win.metrics_action.trigger()
    win.result_panel.model_metrics_requested.emit()
    assert boxes.count(("exec", "", "")) == 2
