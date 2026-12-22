"""Load Demo Sample control and the sample catalogue (offline, no scans started)."""
from __future__ import annotations

import pytest

from backend.storage.threat_db import ThreatDatabase
from frontend import demo_samples
from frontend.main_window import IMAGE_TOOLS, TEXT_TOOLS, TOOLS, MainWindow
from backend.services.scan_service import ScanService
from frontend.tests.test_online_notice import FakeService

ALL_TOOLS = [t[0] for t in TOOLS]


def _window(qtbot, svc="default"):
    service = FakeService() if svc == "default" else svc
    win = MainWindow(scan_service=service)
    qtbot.addWidget(win)
    return win


def _labels(win) -> list[str]:
    win._rebuild_demo_menu()
    return [a.text() for a in win.demo_menu.actions()]


@pytest.mark.parametrize("tool", ALL_TOOLS)
def test_each_tool_lists_its_samples(qtbot, tool):
    win = _window(qtbot)
    win.tool_list.setCurrentRow(ALL_TOOLS.index(tool))
    expected = [s.label for s in demo_samples.samples_for(tool)]
    assert expected
    assert _labels(win) == expected


@pytest.mark.parametrize("tool", TEXT_TOOLS)
def test_loading_fills_text_input_without_scanning(qtbot, tool):
    win = _window(qtbot)
    win.tool_list.setCurrentRow(ALL_TOOLS.index(tool))
    started = []
    win.start_worker = lambda *a, **k: started.append(1)
    sample = demo_samples.samples_for(tool)[0]
    win.demo_menu.actions()[0].trigger()
    assert win.input_widgets[tool].toPlainText() == sample.payload
    assert not started


@pytest.mark.parametrize("tool", IMAGE_TOOLS)
def test_loading_image_sample_reaches_dropzone_and_enables_analyze(qtbot, tool):
    win = _window(qtbot)
    win.tool_list.setCurrentRow(ALL_TOOLS.index(tool))
    started = []
    win.start_worker = lambda *a, **k: started.append(1)
    assert not win.analyze_buttons[tool].isEnabled()
    sample = demo_samples.samples_for(tool)[0]
    win._rebuild_demo_menu()
    win.demo_menu.actions()[0].trigger()
    assert win.input_widgets[tool].current_source() == sample.payload
    assert isinstance(sample.payload, bytes)
    assert win.analyze_buttons[tool].isEnabled()
    assert not started


def test_qr_falls_back_to_committed_files_without_qrcode(monkeypatch):
    monkeypatch.setattr(demo_samples, "_import_qrcode", lambda: None)
    samples = demo_samples.samples_for("qr")
    assert len(samples) == 2
    assert all(s.payload[:4] == b"\x89PNG" for s in samples)


def test_qr_omitted_when_nothing_available(monkeypatch, tmp_path):
    monkeypatch.setattr(demo_samples, "_import_qrcode", lambda: None)
    monkeypatch.setattr(demo_samples, "SAMPLES_DIR", tmp_path)
    assert demo_samples.samples_for("qr") == []


def test_empty_qr_menu_does_not_raise(qtbot, monkeypatch, tmp_path):
    monkeypatch.setattr(demo_samples, "_import_qrcode", lambda: None)
    monkeypatch.setattr(demo_samples, "SAMPLES_DIR", tmp_path)
    win = _window(qtbot)
    win.tool_list.setCurrentRow(ALL_TOOLS.index("qr"))
    assert _labels(win) == ["No samples available"]
    assert not win.demo_menu.actions()[0].isEnabled()


def test_disabled_while_busy_and_without_service(qtbot):
    win = _window(qtbot)
    assert win.demo_button.isEnabled()
    win._set_busy(True)
    assert not win.demo_button.isEnabled()
    win._set_busy(False)
    assert win.demo_button.isEnabled()
    assert not _window(qtbot, svc=None).demo_button.isEnabled()


def test_menu_lives_in_header_bar(qtbot):
    win = _window(qtbot)
    assert win.demo_button.text() == "Load Demo Sample"
    assert win.header_bar.isAncestorOf(win.demo_button)


@pytest.mark.parametrize("tool", ALL_TOOLS)
def test_sample_expected_levels_match_offline_scan(tool):
    db = ThreatDatabase(":memory:")
    try:
        service = ScanService(db)
        for sample in demo_samples.samples_for(tool):
            scan = {
                "url": service.scan_url,
                "message": service.scan_message,
                "call": service.scan_call,
                "qr": service.scan_qr,
                "screenshot": service.scan_screenshot,
            }[tool]
            report = scan(sample.payload)
            assert report.level == sample.expected_level, sample.label
            if sample.label == "Official domain trap link":
                assert report.score >= 70
    finally:
        db.close()
