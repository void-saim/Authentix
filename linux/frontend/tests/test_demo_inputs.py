"""Demo and safe sample inputs: the expected scores that the README repeats.

Task 10.3 copies DEMO_TABLE into the README; this test keeps it true.
Fixtures are generated in memory, not read from demo_samples/.
"""
from __future__ import annotations

import pytest

from backend.storage.threat_db import ThreatDatabase
from backend.services.scan_service import ScanService
from frontend.tools import make_demo_samples as samples

BISP_SMS = (
    "Mubarak ho! Aap ne BISP 8171 se Rs 25000 inam jeeta hai. "
    "Abhi click karein http://bisp-8171-inam.xyz aur apna CNIC OTP batain. "
    "NADRA verification zaroori hai."
)
NADRA_CALL = (
    "Hello, I am calling from NADRA. Your CNIC will be blocked today. "
    "Tell me the OTP sent to your phone and install AnyDesk."
)
BENIGN_CALL = "Hello, this is a reminder that your appointment is tomorrow at 10 am. Thank you."

# (name, tool, input, expected score, expected level)
DEMO_TABLE = [
    ("Demo 1: JazzCash lookalike URL", "url", "http://jazzcash-verify.xyz/login", 97, "Dangerous"),
    ("Demo 2: BISP 8171 Roman Urdu prize SMS", "message", BISP_SMS, 100, "Dangerous"),
    ("Demo 3: NADRA CNIC-block call script", "call", NADRA_CALL, 100, "Dangerous"),
    ("Demo 4: QR with bad .tk link", "qr", samples.QR_BAD_URL, 97, "Dangerous"),
    ("Demo 4b: QR with bit.ly shortened link", "qr", samples.QR_SHORTENED_URL, 75, "Dangerous"),
    ("Demo 5: Photoshop-tagged screenshot", "screenshot", "edited", 60, "Suspicious"),
    ("Safe URL", "url", "https://www.jazzcash.com.pk", 0, "Safe"),
    ("Safe message (genuine OTP notice)", "message", "Your OTP is 4821, do not share it", 0, "Safe"),
    ("Safe call", "call", BENIGN_CALL, 0, "Safe"),
    ("Safe QR", "qr", samples.QR_SAFE_URL, 0, "Safe"),
    ("Safe screenshot (plain PNG)", "screenshot", "plain", 5, "Safe"),
]


def _scan(service: ScanService, tool: str, value: str):
    if tool == "url":
        return service.scan_url(value)
    if tool == "message":
        return service.scan_message(value)
    if tool == "call":
        return service.scan_call(value)
    if tool == "qr":
        return service.scan_qr(samples.qr_png(value))
    image = samples.edited_screenshot_jpeg() if value == "edited" else samples.plain_screenshot_png()
    return service.scan_screenshot(image)


@pytest.mark.parametrize(
    "name,tool,value,score,level", DEMO_TABLE, ids=[row[0] for row in DEMO_TABLE]
)
def test_demo_sample_scores(name, tool, value, score, level):
    db = ThreatDatabase(":memory:")
    try:
        report = _scan(ScanService(db), tool, value)
    finally:
        db.close()
    assert (report.score, report.level) == (score, level)


def test_generated_files_match_in_memory_samples(tmp_path, monkeypatch):
    monkeypatch.setattr(samples, "OUTPUT_DIR", tmp_path / "out")
    samples.main()
    expected = samples.sample_files()
    assert {p.name for p in (tmp_path / "out").iterdir()} == set(expected)
    db = ThreatDatabase(":memory:")
    service = ScanService(db)

    def written(name: str) -> bytes:
        return (tmp_path / "out" / name).read_bytes()

    try:
        assert service.scan_qr(written("qr_bad_url.png")).level == "Dangerous"
        assert service.scan_qr(written("qr_shortened_url.png")).level == "Dangerous"
        assert service.scan_qr(written("qr_safe.png")).level == "Safe"
        assert service.scan_screenshot(written("screenshot_edited.jpg")).score == 60
        assert service.scan_screenshot(written("screenshot_plain.png")).level == "Safe"
    finally:
        db.close()
