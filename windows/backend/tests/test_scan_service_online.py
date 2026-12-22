"""ScanService online step (Step B) with a fake transport. No real network."""
from __future__ import annotations

import inspect

import pytest

from backend.storage.threat_db import ThreatDatabase
from backend.services.scan_service import ScanService
from backend.services.web_verifier import (
    ENV_SAFE_BROWSING_KEY,
    MODE_OFFLINE,
    MODE_ONLINE,
    SAFE_BROWSING_REASON,
    WebVerifier,
)
from backend.tests.web_fakes import FakeTransport, fail

KEYS = {ENV_SAFE_BROWSING_KEY: "test-key"}
MATCH = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
HOST = "plain-example-site.example"
URL = f"https://{HOST}/page?token=secret"


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def make(db, transport, env=KEYS, enabled=True):
    verifier = WebVerifier(transport=transport, env=env)
    service = ScanService(db=db, use_model=False, web_verifier=verifier)
    service.online_enabled = enabled
    return service


def test_signature_has_optional_web_verifier():
    params = inspect.signature(ScanService.__init__).parameters
    assert params["web_verifier"].default is None
    assert params["db"].default is None


def test_default_service_is_offline(db):
    service = ScanService(db=db, use_model=False)
    assert service.online_enabled is False
    report = service.scan_url(URL)
    assert report.mode is None
    assert "mode" not in report.to_dict()


def test_match_adds_75_marks_online_and_teaches_db(db):
    transport = FakeTransport(post=MATCH)
    service = make(db, transport)
    report = service.scan_url(URL)
    assert report.score == 75
    assert report.mode == MODE_ONLINE
    assert SAFE_BROWSING_REASON in report.reasons
    assert len(report.impacts) == len(report.reasons)
    assert report.impacts[report.reasons.index(SAFE_BROWSING_REASON)] == 75
    assert db.is_known_bad(HOST)
    # Offline rescan now hits the 60-point known-bad rule.
    service.online_enabled = False
    calls = len(transport.calls)
    again = service.scan_url(URL)
    assert again.score == 60
    assert again.mode == MODE_OFFLINE
    assert len(transport.calls) == calls


def test_history_stores_only_the_url_text(db):
    service = make(db, FakeTransport(post=MATCH))
    service.scan_url(URL)
    row = service.history()[0]
    assert "test-key" not in str(row)
    assert row["input_type"] == "url"


def test_transport_failure_keeps_step_a_score(db):
    service = make(db, FakeTransport(post=fail("timeout")))
    report = service.scan_url(URL)
    assert report.score == 0
    assert report.mode == MODE_OFFLINE
    assert not db.is_known_bad(HOST)


def test_no_keys_gives_offline_fallback_label(db):
    transport = FakeTransport()
    report = make(db, transport, env={}).scan_url(URL)
    assert report.score == 0
    assert report.mode == MODE_OFFLINE
    assert transport.calls == []


def test_online_disabled_never_calls_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport, enabled=False).scan_url(URL)
    assert transport.calls == []
    assert report.mode == MODE_OFFLINE
    assert report.score == 0


def test_official_host_never_reaches_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_url("https://www.jazzcash.com.pk/")
    assert transport.calls == []
    assert report.score == 0
    assert report.mode == MODE_OFFLINE


def test_raw_ip_never_reaches_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_url("http://203.0.113.9/x")
    assert transport.calls == []
    assert report.mode == MODE_OFFLINE


def test_score_is_clamped_and_impacts_parallel(db):
    service = make(db, FakeTransport(post=MATCH))
    report = service.scan_url("http://jazzcash-verify.xyz/login")
    assert report.score == 100
    assert report.mode == MODE_ONLINE
    assert len(report.impacts) == len(report.reasons)


def test_verifier_exception_never_fails_scan(db):
    class Boom:
        def verify(self, facts, url):
            raise ValueError("bad")

    service = ScanService(db=db, use_model=False, web_verifier=Boom())
    service.online_enabled = True
    report = service.scan_url(URL)
    assert report.score == 0
    assert report.mode == MODE_OFFLINE


def test_database_error_on_save_does_not_fail_scan(db, monkeypatch):
    from backend.exceptions import DatabaseError

    def broken(host, source):
        raise DatabaseError()

    monkeypatch.setattr(db, "add_learned_host", broken)
    report = make(db, FakeTransport(post=MATCH)).scan_url(URL)
    assert report.score == 75
