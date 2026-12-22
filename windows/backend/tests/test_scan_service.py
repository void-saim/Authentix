"""Tests for ScanService. Only in-memory databases; the user data dir is never touched."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from backend.core import qr as qr_module
from backend.core.message import MessageAnalyzer
from backend.core.report import RiskReport
from backend.core.url import URLAnalyzer
from backend.storage import threat_db
from backend.storage.threat_db import SEED_DOMAINS, ThreatDatabase
from backend.exceptions import (
    AnalysisError,
    DatabaseError,
    InvalidInputError,
    UnsupportedFileError,
)
from backend.services import scan_service as service_module
from backend.services.scan_service import ScanService
from backend.tests.helpers import flat_image, qr_png, to_bytes

CALL_SCRIPT = (
    "This is NADRA. Tell me the OTP now or your CNIC will be blocked. "
    "Pay a fee and install AnyDesk."
)
BAD_URL = "http://jazzcash-verify.xyz/login"
SAFE_URL = "https://www.jazzcash.com.pk"


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    try:
        database.close()
    except DatabaseError:
        pass


@pytest.fixture
def service(db):
    return ScanService(db)


def _png_bytes() -> bytes:
    return to_bytes(flat_image())


# (method, input factory, input_type, score, level, stored label)
SUCCESS_CASES = [
    ("scan_url", lambda tmp: BAD_URL, "url", 97, "Dangerous", BAD_URL),
    ("scan_url", lambda tmp: SAFE_URL, "url", 0, "Safe", SAFE_URL),
    ("scan_message", lambda tmp: "hello, lunch at noon?", "message", 0, "Safe",
     "hello, lunch at noon?"),
    ("scan_call", lambda tmp: CALL_SCRIPT, "call", 100, "Dangerous", CALL_SCRIPT),
    ("scan_qr", lambda tmp: qr_png(BAD_URL), "qr", None, "Dangerous", None),
    ("scan_screenshot", lambda tmp: _png_bytes(), "screenshot", 5, "Safe", None),
]


@pytest.mark.parametrize("method,make,input_type,score,level,label", SUCCESS_CASES)
def test_scan_returns_report_and_records_exactly_one_row(
    service, tmp_path, method, make, input_type, score, level, label
):
    data = make(tmp_path)
    before = service.history()
    report = getattr(service, method)(data)
    assert isinstance(report, RiskReport)
    assert report.level == level
    if score is not None:
        assert report.score == score
    rows = service.history()
    assert len(rows) == len(before) + 1
    newest = rows[0]
    assert newest["input_type"] == input_type
    assert newest["score"] == report.score
    assert newest["level"] == report.level
    if label is not None:
        assert newest["input_text"] == label
    assert rows[1:] == before


def test_history_is_newest_first(service):
    service.scan_url(SAFE_URL)
    service.scan_url(BAD_URL)
    service.scan_call(CALL_SCRIPT)
    assert [r["input_type"] for r in service.history()] == ["call", "url", "url"]
    assert [r["score"] for r in service.history()] == [100, 97, 0]


def _missing_zbar(monkeypatch):
    def broken():
        raise AnalysisError(qr_module.ZBAR_MISSING_MESSAGE)

    monkeypatch.setattr(qr_module, "_load_zbar", broken)


FAILURE_CASES = [
    ("scan_url", "", InvalidInputError, None),
    ("scan_message", "   ", InvalidInputError, None),
    ("scan_call", "", InvalidInputError, None),
    ("scan_qr", to_bytes(flat_image()), InvalidInputError, None),
    ("scan_screenshot", b"GIF89a-not-a-png", UnsupportedFileError, None),
    ("scan_qr", qr_png("hello"), AnalysisError, "Install zbar: sudo pacman -S zbar"),
]


@pytest.mark.parametrize("method,data,error,message", FAILURE_CASES)
def test_failed_scans_raise_unchanged_and_are_not_recorded(
    service, monkeypatch, method, data, error, message
):
    service.scan_url(SAFE_URL)
    if error is AnalysisError:
        _missing_zbar(monkeypatch)
    with pytest.raises(error) as info:
        getattr(service, method)(data)
    assert type(info.value) is error
    assert isinstance(info.value.user_message, str) and info.value.user_message
    if message is not None:
        assert info.value.user_message == message
    assert len(service.history()) == 1


def test_input_truncated_to_100_chars(service):
    text = "a" * 150
    service.scan_message(text)
    assert service.history()[0]["input_text"] == "a" * 100


def test_qr_and_screenshot_store_safe_labels(service, tmp_path):
    qr_path = tmp_path / "secret-code.png"
    qr_path.write_bytes(qr_png(SAFE_URL))
    shot_path = tmp_path / "shot.png"
    shot_path.write_bytes(_png_bytes())
    service.scan_qr(qr_path)
    service.scan_screenshot(str(shot_path))
    payload = qr_png(SAFE_URL)
    service.scan_qr(payload)
    shot = _png_bytes()
    service.scan_screenshot(shot)
    texts = [r["input_text"] for r in service.history()][::-1]
    assert texts == [
        "secret-code.png",
        "shot.png",
        f"image bytes ({len(payload)} bytes)",
        f"image bytes ({len(shot)} bytes)",
    ]


def test_history_limited_to_50_and_clear(service):
    for _ in range(55):
        service.scan_url(SAFE_URL)
    assert len(service.history()) == 50
    service.clear_history()
    assert service.history() == []


def test_save_failure_still_returns_report_and_logs(service, db, monkeypatch):
    calls = []

    def failing_save(*args, **kwargs):
        raise DatabaseError()

    monkeypatch.setattr(db, "save_scan", failing_save)
    monkeypatch.setattr(
        service_module, "log_unexpected",
        lambda exc, context=None: calls.append((exc, context)),
    )
    secret = "http://secret-sentinel-host.xyz/login"
    report = service.scan_url(secret)
    assert isinstance(report, RiskReport)
    assert len(calls) == 1
    exc, context = calls[0]
    assert context == "save_scan"
    assert isinstance(exc, DatabaseError)
    assert "secret-sentinel" not in repr(calls)
    assert service.history() == []


def test_save_failure_log_text_has_no_scanned_text(service, db, monkeypatch, tmp_path):
    import logging

    from backend.logging_setup import configure_logging, shutdown_logging

    monkeypatch.setattr(db, "save_scan", lambda *a, **k: (_ for _ in ()).throw(DatabaseError()))
    log_path = configure_logging(tmp_path)
    try:
        service.scan_message("sentinel-secret-text http://x.xyz")
        for handler in logging.getLogger("authentix").handlers:
            handler.flush()
    finally:
        shutdown_logging()
    content = log_path.read_text(encoding="utf-8")
    assert "DatabaseError" in content and "[save_scan]" in content
    assert "sentinel-secret-text" not in content


def _url_score_without_db(url: str) -> int:
    return URLAnalyzer().analyze(url).score


def test_feed_host_adds_exactly_60(service, db):
    url = "https://evil-host.example/login"
    base = service.scan_url(url).score
    assert base == _url_score_without_db(url)
    db.bulk_insert_hosts(["evil-host.example"], "test")
    assert service.scan_url(url).score == base + 60


@pytest.mark.parametrize("host", [SEED_DOMAINS[0], f"www.{SEED_DOMAINS[1]}", SEED_DOMAINS[4]])
def test_seed_domains_add_exactly_60(service, host):
    url = f"https://{host}/"
    # The baseline includes the lure +20 for these hosts, so the sum can hit the cap.
    assert service.scan_url(url).score == min(100, _url_score_without_db(url) + 60)


def test_message_with_known_bad_link_gets_linked_url_bonus(service, db):
    text = "see https://evil-host.example/x for details"
    plain = MessageAnalyzer().analyze(text).score
    assert service.scan_message(text).score == plain
    db.bulk_insert_hosts(["evil-host.example"], "test")
    assert service.scan_message(text).score == plain + 10


def test_external_db_stays_open_after_close(db):
    ScanService(db).close()
    assert db.fetch_recent() == []  # still usable


def test_context_manager_does_not_close_external_db(db):
    with ScanService(db) as svc:
        svc.scan_url(SAFE_URL)
    assert len(db.fetch_recent()) == 1


def test_default_db_is_created_under_patched_path_and_closed(tmp_path, monkeypatch):
    path = tmp_path / "data" / "authentix.db"
    path.parent.mkdir()
    monkeypatch.setattr(threat_db, "default_db_path", lambda: path)
    with ScanService() as svc:
        svc.scan_url(SAFE_URL)
        owned = svc.db
        assert len(svc.history()) == 1
    assert path.exists()
    with pytest.raises(DatabaseError):
        owned.fetch_recent()


def test_service_module_imports_no_qt_or_network():
    tree = ast.parse(Path(service_module.__file__).read_text(encoding="utf-8"))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    banned = {"PySide6", "PyQt5", "PyQt6", "shiboken6", "socket", "urllib", "http",
              "requests", "httpx", "ssl", "ftplib", "smtplib"}
    assert roots.isdisjoint(banned)


# --- Task 1.13: learned URL model wired through ScanService -----------------


@pytest.mark.parametrize("url", ["https://www.jazzcash.com.pk/", "https://iris.fbr.gov.pk/"])
def test_service_official_hosts_are_safe(service, url):
    report = service.scan_url(url)
    assert report.level == "Safe"


@pytest.mark.parametrize("url", [
    "http://jazzcash-verify.xyz/login",
    "https://j4zzcash.com.pk/claim",
    "https://bisp.gov.pk.reward-claim.top/8171",
])
def test_service_impersonation_scores_at_least_30(service, url):
    assert service.scan_url(url).score >= 30


def test_retrain_url_model_shifts_score_and_saves(db, tmp_path):
    from backend.core.url_model import UrlModel, default_weights_path

    service = ScanService(db)
    url = "http://quiet-parcel-notice.example/track"
    before_p = service._model.probability(url)
    before_score = service.scan_url(url).score
    examples = [(url, True), ("http://quiet-parcel-notice.example/pay", True)]
    assert service.retrain_url_model(examples) is True
    assert service._model.probability(url) > before_p
    assert service.scan_url(url).score >= before_score
    # Weights were written to the (test-redirected) default path and reload.
    assert default_weights_path().is_file()
    assert UrlModel.load().probability(url) == pytest.approx(service._model.probability(url))


def test_retrain_url_model_without_model_returns_false(db):
    service = ScanService(db, use_model=False)
    assert service.retrain_url_model([("http://x.example/", True)]) is False
