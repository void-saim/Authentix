"""Core checks for the hybrid threat suite (task 9.1).

(a) ``https://jazcash.cm.pk`` (and ``/login``) is Dangerous (>= 80) with Google
    Safe Browsing clean, matching, or unreachable, with or without the model.
(b) ``https://jazzcash.com.pk`` is Safe (<= 15) with no penalty points.
(c) Unseen typosquats are flagged by ``AdvanceMLPredictor`` offline.
(d) Trust marks survive ``clear_history()`` and can be changed and deleted.
(e) A network failure or timeout gives offline mode without an exception, and
    an offline Update Model run leaves the existing artifact byte-for-byte (the
    ModelUpdateWorker half lives in frontend/tests/test_model_update_worker_offline.py).

No real network (``backend.tests.netguard``) and no writes to the real ``backend/models/``
or ``backend/data/`` folders: the real artifact is only read, through a symlink or copy
in a tmp folder. Tests that need the trained model skip when it is missing.

**Validates: Requirements 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 15.7, 15.8, 15.9**
"""
from __future__ import annotations

import shutil
import socket
from pathlib import Path

import pytest

from backend.core.hybrid_engine import (
    LOOKALIKE_TITLE,
    MODEL_FILENAME,
    TOP_DOMAINS_FILENAME,
    AdvanceMLPredictor,
)
from backend.core.report import SAFE_MAX
from backend.storage.threat_db import ThreatDatabase
from backend.storage.trust_marks import TrustMarkRepository
from backend.services.scan_service import ScanService
from backend.services.web_verifier import ENV_SAFE_BROWSING_KEY, MODE_OFFLINE, WebVerifier
from backend.tests.netguard import block_network  # noqa: F401 - autouse: blocks real network
from backend.tests.web_fakes import FakeTransport, fail

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REAL_ARTIFACT = PROJECT_ROOT / "backend" / "models" / MODEL_FILENAME
REAL_TOP_DOMAINS = PROJECT_ROOT / "backend" / "data" / TOP_DOMAINS_FILENAME

FAKE_ENV = {ENV_SAFE_BROWSING_KEY: "test-key"}
GSB_MATCH = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
TYPOSQUATS = ("https://jazcash.cm.pk", "https://jazcash.cm.pk/login")
OFFICIAL = "https://jazzcash.com.pk"
# Typosquats the trainer never generates (letter insertions, not drops or swaps).
UNSEEN_TYPOSQUATS = (
    "http://easypaissa.com.pk/verify-account",
    "http://jazzcassh.com.pk/otp-confirm",
)


# --------------------------------------------------------------------------- helpers


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


@pytest.fixture(scope="session")
def real_artifact() -> Path:
    """The trained artifact, or skip when it (or scikit-learn) is missing."""
    pytest.importorskip("sklearn")
    pytest.importorskip("joblib")
    if not REAL_ARTIFACT.is_file():
        pytest.skip(f"trained model not found at {REAL_ARTIFACT}")
    if not AdvanceMLPredictor(REAL_ARTIFACT).is_available:
        pytest.skip("trained model could not be loaded")
    return REAL_ARTIFACT


def _link_or_copy(source: Path, target: Path) -> None:
    try:
        target.symlink_to(source)
    except OSError:
        shutil.copy2(source, target)


@pytest.fixture
def advance_model(real_artifact, tmp_path, monkeypatch):
    """Point the default ScanService at the real model and top domains (read only)."""
    models = tmp_path / "advance_models"
    data = tmp_path / "advance_data"
    models.mkdir()
    data.mkdir()
    _link_or_copy(real_artifact, models / MODEL_FILENAME)
    if REAL_TOP_DOMAINS.is_file():
        shutil.copy2(REAL_TOP_DOMAINS, data / TOP_DOMAINS_FILENAME)
    monkeypatch.setenv("AUTHENTIX_MODELS_DIR", str(models))
    monkeypatch.setenv("AUTHENTIX_DATA_DIR", str(data))


@pytest.fixture(params=["heuristics_only", "advance_ml"])
def engine_kind(request) -> str:
    """Run a check without the model (always) and with the real model (if present)."""
    if request.param == "advance_ml":
        request.getfixturevalue("advance_model")
    return request.param


def failing_transport(error: BaseException) -> FakeTransport:
    return FakeTransport(post=error, get=error, resolve=error, tls=error)


def transport_for(gsb: str) -> FakeTransport:
    if gsb == "clean":
        return FakeTransport(post={})
    if gsb == "match":
        return FakeTransport(post=GSB_MATCH)
    return failing_transport(fail("network"))


def online_service(db, transport: FakeTransport) -> ScanService:
    """The production wiring: the GSB client shares the verifier's transport."""
    service = ScanService(db, web_verifier=WebVerifier(transport, env=FAKE_ENV))
    service.online_enabled = True
    return service


def gsb_was_asked(transport: FakeTransport) -> bool:
    return any(method == "post_json" and "threatMatches" in target
               for method, target, _body in transport.calls)


def assert_model_state(service: ScanService, engine_kind: str) -> None:
    available = service.hybrid_engine.predictor.is_available
    assert available is (engine_kind == "advance_ml")


class FailingSession:
    """A ``requests.Session`` stand-in whose every download fails."""

    def __init__(self, error: BaseException) -> None:
        self.error = error
        self.calls: list[tuple[str, object]] = []

    def get(self, url, timeout=None, **_kwargs):
        self.calls.append((url, timeout))
        raise self.error


def _requests_errors():
    requests = pytest.importorskip("requests")
    return {"connection": requests.ConnectionError("refused"),
            "timeout": requests.Timeout("timed out")}


def snapshot(*folders: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for folder in folders for p in sorted(folder.rglob("*"))
            if p.is_file()}


@pytest.fixture
def existing_artifacts(tmp_path) -> tuple[Path, Path]:
    """tmp models/ and data/ folders holding a copy of the existing artifacts."""
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir()
    data.mkdir()
    artifact = models / MODEL_FILENAME
    if REAL_ARTIFACT.is_file():
        shutil.copy2(REAL_ARTIFACT, artifact)
    else:
        artifact.write_bytes(b"existing-model-bytes")
    (models / "model_metrics.json").write_text('{"accuracy": 0.97}', encoding="utf-8")
    (data / TOP_DOMAINS_FILENAME).write_text("jazzcash.com.pk\n", encoding="utf-8")
    return models, data


# --------------------------------------------------------------------------- suite setup


def test_real_network_is_blocked():
    with pytest.raises(AssertionError, match="real network access"):
        socket.getaddrinfo("example.com", 443)


# --------------------------------------------------------------------------- (a)


@pytest.mark.parametrize("gsb", ["clean", "match", "unreachable"])
@pytest.mark.parametrize("url", TYPOSQUATS)
def test_jazzcash_typosquat_is_dangerous(db, engine_kind, url, gsb):
    transport = transport_for(gsb)
    service = online_service(db, transport)
    report = service.scan_url(url)

    assert_model_state(service, engine_kind)
    assert report.score >= 80
    assert report.level == "Dangerous"
    lookalike = [s for s in report.signals if s.title == LOOKALIKE_TITLE]
    assert lookalike and lookalike[0].points == 85
    assert "jazzcash.com.pk" in lookalike[0].detail
    assert gsb_was_asked(transport)
    if gsb == "unreachable":
        assert report.engine_mode == "offline"
        assert report.offline_reason == "gsb_unreachable"
        assert report.mode == MODE_OFFLINE
    else:
        assert report.engine_mode == "online"
        assert report.offline_reason is None
    if gsb == "match":
        assert report.score >= 95


# --------------------------------------------------------------------------- (b)


@pytest.mark.parametrize("online", [False, True])
def test_official_jazzcash_is_safe_without_penalty(db, engine_kind, online):
    transport = FakeTransport(post=GSB_MATCH)  # would flag it if it were ever sent
    service = online_service(db, transport)
    service.online_enabled = online
    report = service.scan_url(OFFICIAL)

    assert_model_state(service, engine_kind)
    assert report.score <= 15
    assert report.level == "Safe"
    assert all(s.points <= 0 for s in report.signals), report.signals
    assert not any(s.title == LOOKALIKE_TITLE for s in report.signals)
    assert transport.calls == []  # official hosts are never sent online


# --------------------------------------------------------------------------- (c)


@pytest.fixture(scope="session")
def offline_training_corpus(real_artifact):
    """URLs and hosts of the deterministic offline training corpus."""
    from backend.scripts import train_url_model as trainer

    data = trainer.add_trust_marks_and_synthetic(trainer.fetch_training_data(offline=True), [])
    urls = {s.url for s in data.samples}
    return urls, {trainer._host_of(u) for u in urls}


@pytest.mark.parametrize("url", UNSEEN_TYPOSQUATS)
def test_unseen_typosquat_is_flagged_by_advance_ml_offline(real_artifact, offline_training_corpus,
                                                          url):
    from backend.scripts import train_url_model as trainer

    urls, hosts = offline_training_corpus
    assert url not in urls and trainer._host_of(url) not in hosts

    predictor = AdvanceMLPredictor(real_artifact)
    assert predictor.is_available
    assert predictor.predict(url) > SAFE_MAX  # Suspicious or Dangerous


# --------------------------------------------------------------------------- (d)


def test_trust_marks_survive_clear_history_and_can_be_changed_and_deleted(db, tmp_path):
    path = tmp_path / "user_trust_marks.json"
    marks = TrustMarkRepository(path)
    service = ScanService(db, trust_marks=marks)
    expected = {"good-shop.example": ("Safe", 5),
                "odd-shop.example": ("Suspicious", 55),
                "evil-shop.example": ("Dangerous", 95)}
    for domain, (status, _score) in expected.items():
        marks.add_or_update(domain, status)
    for domain, (_status, score) in expected.items():
        assert service.scan_url(f"http://{domain}/").score == score

    service.clear_history()

    assert service.history() == []
    reloaded = TrustMarkRepository(path)  # read back from disk
    assert {m.domain: m.status for m in reloaded.list()} == {
        d: s for d, (s, _score) in expected.items()}
    for domain, (_status, score) in expected.items():
        assert service.scan_url(f"http://{domain}/").score == score

    marks.change_status("odd-shop.example", "Dangerous")
    assert TrustMarkRepository(path).get("odd-shop.example").status == "Dangerous"
    assert service.scan_url("http://odd-shop.example/").score == 95

    marks.delete("evil-shop.example")
    assert TrustMarkRepository(path).get("evil-shop.example") is None
    after = service.scan_url("http://evil-shop.example/")
    assert not any(s.title.startswith("Your saved mark") for s in after.signals)
    assert sorted(m.domain for m in TrustMarkRepository(path).list()) == [
        "good-shop.example", "odd-shop.example"]


# --------------------------------------------------------------------------- (e)


@pytest.mark.parametrize("error", [fail("network"), fail("timeout"),
                                   TimeoutError("timed out"), ConnectionError("refused")],
                         ids=["transport-network", "transport-timeout", "timeout", "connection"])
def test_network_failure_gives_offline_mode_without_exception(db, error):
    transport = failing_transport(error)
    service = online_service(db, transport)
    report = service.scan_url("http://free-gift-claim.xyz/claim")

    assert gsb_was_asked(transport)
    assert report.engine_mode == "offline"
    assert report.offline_reason == "gsb_unreachable"
    assert report.mode == MODE_OFFLINE
    assert 0 <= report.score <= 100
    assert len(service.history()) == 1


@pytest.mark.parametrize("kind", ["connection", "timeout"])
def test_offline_train_and_validate_keeps_existing_artifact(existing_artifacts, kind):
    pytest.importorskip("sklearn")
    from backend.scripts import train_url_model as trainer

    models, data_path = existing_artifacts
    before = snapshot(models, data_path)
    session = FailingSession(_requests_errors()[kind])
    data = trainer.fetch_training_data(session, fallback_benign=300, fallback_malicious=150)

    assert data.all_feeds_failed
    assert len(session.calls) == 4
    assert all(timeout == trainer.FEED_TIMEOUT for _url, timeout in session.calls)
    # gate=0.0: only the network requirement can stop the write.
    result = trainer.train_and_validate(data, gate=0.0, models_path=models,
                                        data_path=data_path, require_network=True)
    assert result.aborted and not result.accepted
    assert "offline" in result.message
    assert snapshot(models, data_path) == before
