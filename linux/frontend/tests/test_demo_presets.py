"""Demo-menu presets (Requirement 13): data only, no Qt window needed."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from backend.storage.threat_db import ThreatDatabase
from frontend import demo_samples
from backend.services.scan_service import ScanService

ROOT = Path(__file__).resolve().parent.parent.parent
ARTIFACT = ROOT / "backend" / "models" / "authentix_advance_url.joblib"
TOP_DOMAINS = ROOT / "backend" / "data" / "top_domains.txt"


def test_presets_cover_requirement_13_inputs():
    presets = demo_samples.demo_presets()
    assert [(p.label, p.tool) for p in presets] == [
        ("Official Legitimate Site", "url"),
        ("Unseen Lookalike Typosquat", "url"),
        ("Zero-Day Homoglyph Phishing", "url"),
        ("Social Engineering SMS Lure", "message"),
    ]
    assert [p.payload for p in presets[:3]] == [
        "https://jazzcash.com.pk",
        "https://jazcash.cm.pk/login",
        "https://netfIix-account-verify.xyz",
    ]
    sms = presets[3].payload
    assert "BISP" in sms and "parcel" in sms.lower() and "fee" in sms.lower()
    assert all(p.start_scan for p in presets)


def test_existing_samples_unchanged_and_never_auto_scan():
    for tool in ("url", "message", "call", "qr", "screenshot"):
        for sample in demo_samples.samples_for(tool):
            assert sample.start_scan is False
    preset_labels = {p.label for p in demo_samples.demo_presets()}
    url_labels = {s.label for s in demo_samples.samples_for("url")}
    assert not preset_labels & url_labels
    assert demo_samples.demo_presets() is not demo_samples.demo_presets()


@pytest.mark.skipif(not (ARTIFACT.is_file() and TOP_DOMAINS.is_file()),
                    reason="trained artifact or top_domains.txt not present")
def test_preset_levels_with_shipped_models(tmp_path, monkeypatch):
    pytest.importorskip("sklearn")
    data = tmp_path / "data"
    data.mkdir()
    shutil.copy(TOP_DOMAINS, data / TOP_DOMAINS.name)
    monkeypatch.setenv("AUTHENTIX_MODELS_DIR", str(ARTIFACT.parent))
    monkeypatch.setenv("AUTHENTIX_DATA_DIR", str(data))
    db = ThreatDatabase(":memory:")
    try:
        service = ScanService(db)
        for preset in demo_samples.demo_presets():
            scan = service.scan_url if preset.tool == "url" else service.scan_message
            assert scan(preset.payload).level == preset.expected_level, preset.label
    finally:
        db.close()
