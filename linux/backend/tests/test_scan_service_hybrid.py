"""ScanService wiring of the hybrid URL engine (task 7.2)."""
import pytest

from backend.core.url import URLAnalyzer
from backend.storage.threat_db import ThreatDatabase
from backend.storage.trust_marks import TrustMarkRepository
from backend.services.scan_service import ScanService


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def test_scores_match_legacy_analyzer_without_artifact(db):
    svc = ScanService(db)
    legacy = URLAnalyzer(is_known_bad=db.is_known_bad, model=svc._model)
    for url in ("https://example.com", "http://192.168.0.1/login", "http://free-gift.xyz/claim"):
        assert svc.scan_url(url).score == legacy.analyze(url).score


def test_scan_url_report_carries_signals(db):
    report = ScanService(db).scan_url("http://free-gift.xyz/claim")
    data = report.to_dict()
    assert "signals" in data and "scan_ms" in data and data["engine_mode"]


def test_trust_mark_decides_score_and_survives_clear_history(db, tmp_path):
    marks = TrustMarkRepository(tmp_path / "marks.json")
    marks.add_or_update("free-gift.xyz", "Safe")
    svc = ScanService(db, trust_marks=marks)
    assert svc.trust_marks is marks
    safe_score = svc.scan_url("http://free-gift.xyz/claim").score
    svc.clear_history()
    assert svc.history() == []
    assert [m.domain for m in marks.list()] == ["free-gift.xyz"]
    assert svc.scan_url("http://free-gift.xyz/claim").score == safe_score


def test_engine_error_falls_back_to_legacy_analyzer(db):
    class Broken:
        trust_marks = None

        def assess(self, url):
            raise RuntimeError("boom")

    svc = ScanService(db, hybrid_engine=Broken())
    expected = URLAnalyzer(is_known_bad=db.is_known_bad, model=svc._model)
    url = "http://free-gift.xyz/claim"
    assert svc.scan_url(url).score == expected.analyze(url).score
    assert len(svc.history()) == 1


def test_mode_toggles_default_on_and_reload_without_artifact(db):
    svc = ScanService(db)
    assert svc.advance_mode and svc.online_check and not svc.online_enabled
    svc.advance_mode = False
    svc.online_check = False
    assert not svc.advance_mode and not svc.online_check
    # No artifact in the isolated models dir: reload fails, nothing breaks.
    assert svc.reload_advance_model() is False
    assert 0 <= svc.scan_url("https://example.com").score <= 100
