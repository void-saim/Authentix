"""Scan service: runs the five analyzers and records each scan in history."""
from __future__ import annotations

from pathlib import Path
from types import TracebackType
from typing import Protocol

from backend.core.call_script import CallScriptAnalyzer
from backend.core.hybrid_engine import (
    AdvanceMLPredictor,
    HybridEngine,
    LookalikeDetector,
    URLAssessment,
)
from backend.core.message import MessageAnalyzer
from backend.core.qr import QRAnalyzer
from backend.core.patterns import OfficialStatus
from backend.core.report import RiskReport
from backend.core.screenshot import ScreenshotAnalyzer
from backend.core.url import URLAnalyzer
from backend.core.url_model import UrlModel
from backend.storage.threat_db import HISTORY_LIMIT, ThreatDatabase
from backend.storage.trust_marks import TrustMarkRepository
from backend.exceptions import AuthentixError
from backend.logging_setup import log_unexpected
from backend.services.gsb_client import GoogleSafeBrowsingClient
from backend.services.web_verifier import (
    CHECK_NAMES,
    MODE_OFFLINE,
    MODE_ONLINE,
    STATUS_NOT_REACHED,
    STATUS_SKIPPED,
)


def _all_checks(status: str) -> tuple[tuple[str, str], ...]:
    """Every check with the same status (nothing was sent, or nothing came back)."""
    return tuple((name, status) for name in CHECK_NAMES)


def _image_label(data: object) -> str:
    """Return a safe history label for an image input (never image content)."""
    if isinstance(data, (bytes, bytearray)):
        return f"image bytes ({len(data)} bytes)"
    return Path(str(data)).name or "image file"


SAFE_BROWSING_SOURCE = "safe-browsing"
# One URL for a QR scan (the riskiest); up to three links for a message.
MAX_ONLINE_LINKS = 3
MAX_ONLINE_QR_URLS = 1


class WebVerifierLike(Protocol):
    """Online step interface; implemented by ``web_verifier.WebVerifier``."""

    def verify(self, facts, url: str):  # -> OnlineVerdict
        ...


class ScanService:
    """Composes the analyzers and the threat database for the GUI."""

    def __init__(self, db: ThreatDatabase | None = None,
                 model: UrlModel | None = None, use_model: bool = True,
                 web_verifier: WebVerifierLike | None = None,
                 hybrid_engine: HybridEngine | None = None,
                 trust_marks: TrustMarkRepository | None = None) -> None:
        """Create the service.

        ``model=None`` loads the learned model with ``UrlModel.load()`` (bundled
        weights when no valid weights file exists). Pass a ``UrlModel`` to use
        your own, or ``use_model=False`` for the rule-only analyzer.

        ``hybrid_engine`` and ``trust_marks`` are optional; by default the
        service builds them (reading ``backend/models/`` and ``backend/data/``, or the folders
        named by ``AUTHENTIX_MODELS_DIR`` / ``AUTHENTIX_DATA_DIR``).
        """
        self._web_verifier = web_verifier
        self._online_enabled = False
        self._advance_mode = True
        self._online_check = True
        self._owns_db = db is None
        self._db = ThreatDatabase() if db is None else db
        if not use_model:
            self._model: UrlModel | None = None
        else:
            self._model = UrlModel.load() if model is None else model
        urls = URLAnalyzer(is_known_bad=self._db.is_known_bad, model=self._model)
        messages = MessageAnalyzer(
            url_analyzer=urls, approved_phrases=self._db.approved_phrases
        )
        self._url = urls
        if trust_marks is None:
            trust_marks = getattr(hybrid_engine, "trust_marks", None) or TrustMarkRepository()
        self._trust_marks = trust_marks
        self._engine = hybrid_engine if hybrid_engine is not None else self._build_engine(urls)
        self._message = messages
        self._call = CallScriptAnalyzer()
        self._qr = QRAnalyzer(urls, messages)
        self._screenshot = ScreenshotAnalyzer()

    def _build_engine(self, urls: URLAnalyzer) -> HybridEngine:
        """Default engine: shares the analyzer, marks, legacy model and verifier transport."""
        transport = getattr(self._web_verifier, "transport", None)
        gsb = None
        # The rule-only service (use_model=False) keeps today's online behaviour:
        # only the existing WebVerifier checks run, so its points stay unchanged.
        if transport is not None and self._model is not None:
            gsb = GoogleSafeBrowsingClient(transport, getattr(self._web_verifier, "env", None))
        return HybridEngine(
            urls, self._trust_marks, LookalikeDetector(),
            AdvanceMLPredictor(legacy=self._model), gsb,
            advance_mode=lambda: self._advance_mode,
            online_check=lambda: self._online_check,
            online_mode=lambda: self._online_enabled,
        )

    @property
    def db(self) -> ThreatDatabase:
        """The threat database used by this service."""
        return self._db

    @property
    def trust_marks(self) -> TrustMarkRepository:
        """The user's saved Safe / Suspicious / Dangerous marks."""
        return self._trust_marks

    @property
    def hybrid_engine(self) -> HybridEngine:
        """The engine that scores URLs."""
        return self._engine

    @property
    def advance_mode(self) -> bool:
        """True when the local ML score is used (default on)."""
        return self._advance_mode

    @advance_mode.setter
    def advance_mode(self, enabled: bool) -> None:
        self._advance_mode = bool(enabled)

    @property
    def online_check(self) -> bool:
        """True when Google Safe Browsing may be asked (default on, needs Online Mode)."""
        return self._online_check

    @online_check.setter
    def online_check(self, enabled: bool) -> None:
        self._online_check = bool(enabled)

    @property
    def has_web_verifier(self) -> bool:
        """True when an online verifier was supplied."""
        return self._web_verifier is not None

    @property
    def online_enabled(self) -> bool:
        """True when the online step may run (needs a verifier too)."""
        return self._online_enabled

    @online_enabled.setter
    def online_enabled(self, enabled: bool) -> None:
        self._online_enabled = bool(enabled)

    def set_online_enabled(self, enabled: bool) -> None:
        """Turn the online step on or off."""
        self._online_enabled = bool(enabled)

    def retrain_url_model(self, examples) -> bool:
        """Retrain the URL model on ``(url, is_scam)`` examples and save it.

        Returns True when the weights were saved. Does nothing (False) when the
        service was built with ``use_model=False``.
        """
        if self._model is None:
            return False
        return self._model.retrain(examples)

    def reload_advance_model(self, artifact_path: Path | None = None) -> bool:
        """Hot-reload the Advance Mode artifact (after a retrain).

        Returns True when the new artifact loaded; on failure the previous
        model stays in place. False when the engine has no reloadable predictor.
        """
        predictor = getattr(self._engine, "predictor", None)
        reload = getattr(predictor, "reload", None)
        if reload is None:
            return False
        return bool(reload(artifact_path))

    def scan_url(self, text: str) -> RiskReport:
        """Score a URL and save the scan."""
        try:
            assessment = self._engine.assess(text)
        except AuthentixError:
            raise
        except Exception as exc:  # noqa: BLE001 - the engine must never break a scan
            log_unexpected(exc, context="hybrid_engine")
            report = self._url.analyze(text)
            return self._record("url", text, self._online_step(text, report))
        report = self._report_from(assessment)
        if assessment.from_trust_mark:
            # The user's own mark decides the score; no online step may change it.
            return self._record("url", text, report)
        return self._record("url", text, self._online_step(text, report))

    @staticmethod
    def _report_from(assessment: URLAssessment) -> RiskReport:
        """Build the report; reasons and impacts mirror the signals one to one."""
        signals = assessment.signals
        report = RiskReport(
            assessment.score,
            [s.detail for s in signals],
            impacts=[s.points for s in signals],
        )
        return report.with_signals(
            signals, assessment.scan_ms, assessment.engine_mode, assessment.offline_reason
        )

    def scan_message(self, text: str) -> RiskReport:
        """Score a message and save the scan."""
        report = self._message.analyze(text)
        # Only the extracted link URLs can go online, never the message text.
        links = list(self._message.extract_links(text)) if self._web_verifier else []
        return self._record("message", text, self._online_urls(links, report))

    def scan_call(self, text: str) -> RiskReport:
        """Score a call script and save the scan."""
        return self._record("call", text, self._call.analyze(text))

    def scan_qr(self, path_or_bytes: str | Path | bytes) -> RiskReport:
        """Decode and score a QR image and save the scan."""
        report, urls = self._qr.analyze_detailed(path_or_bytes)
        # Only decoded URL payloads can go online, never the image or text payloads.
        report = self._online_urls(
            self._riskiest_first(urls)[:MAX_ONLINE_QR_URLS], report
        )
        return self._record("qr", _image_label(path_or_bytes), report)

    def _riskiest_first(self, urls: list[str]) -> list[str]:
        """Order URLs by Step A score, highest first (the riskiest is verified)."""
        if self._web_verifier is None or len(urls) < 2:
            return urls
        def score(url: str) -> int:
            try:
                return self._url.analyze(url).score
            except AuthentixError:
                return -1
        return sorted(urls, key=score, reverse=True)

    def scan_screenshot(self, path_or_bytes: str | Path | bytes) -> RiskReport:
        """Score a screenshot and save the scan."""
        report = self._screenshot.analyze(path_or_bytes)
        return self._record("screenshot", _image_label(path_or_bytes), report)

    def history(self) -> list[dict]:
        """Return the most recent scans, newest first."""
        return self._db.fetch_recent(HISTORY_LIMIT)

    def clear_history(self) -> None:
        """Delete all saved scans. Saved trust marks are kept."""
        self._db.clear_history()

    def close(self) -> None:
        """Close the database if this service created it."""
        if self._owns_db:
            self._db.close()

    def __enter__(self) -> "ScanService":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _verify_url(self, url: str):
        """Run the verifier on one URL.

        Returns ``(verdict, failed)``. ``verdict`` is None when the URL is not
        eligible (official host, raw IP) or the step failed; ``failed`` is True
        only for the failure case.

        Never raises. Only the URL is passed on; the verifier strips query and
        fragment before anything leaves the machine.
        """
        try:
            facts = self._url.describe(url.strip())
            if facts.status is not OfficialStatus.NOT_OFFICIAL or facts.is_ip:
                return None, False
            verdict = self._web_verifier.verify(facts, url.strip())
            int(verdict.points)
            verdict.mode, verdict.reasons, verdict.impacts, verdict.flagged_host
            return verdict, False
        except (AuthentixError, AttributeError, TypeError, ValueError) as exc:
            log_unexpected(exc, context="online_step")
            return None, True

    def _learn(self, verdicts) -> None:
        """Save hosts flagged by Safe Browsing so offline rescans catch them."""
        for verdict in verdicts:
            if not verdict.flagged_host:
                continue
            try:
                self._db.add_learned_host(verdict.flagged_host, SAFE_BROWSING_SOURCE)
            except AuthentixError as exc:
                log_unexpected(exc, context="save_flagged_host")

    def _online_step(self, url: str, report: RiskReport) -> RiskReport:
        """Step B. Returns ``report`` unchanged (mode None) when not applicable.

        Never raises: any failure leaves the Step A score with the offline mode.
        Official hosts and raw IPs are never sent.
        """
        return self._online_urls([url], report)

    def _online_urls(self, urls: list[str], report: RiskReport) -> RiskReport:
        """Verify up to ``MAX_ONLINE_LINKS`` URLs, one after another.

        The verdict with the most points is added once (so the extra points
        are bounded by one verdict); the mode is Online Verified when any
        check completed. With no verifier the report is returned unchanged.
        """
        if self._web_verifier is None:
            return report
        if not self._online_enabled:
            return report.with_mode(MODE_OFFLINE).with_checks(_all_checks(STATUS_SKIPPED))
        verdicts = []
        failed = False
        for url in urls[:MAX_ONLINE_LINKS]:
            verdict, url_failed = self._verify_url(url)
            failed = failed or url_failed
            if verdict is not None:
                verdicts.append(verdict)
        if not verdicts:
            status = STATUS_NOT_REACHED if failed else STATUS_SKIPPED
            return report.with_mode(MODE_OFFLINE).with_checks(_all_checks(status))
        try:
            # max() keeps the first verdict on equal points.
            best = max(verdicts, key=lambda v: int(v.points))
            extra = report.with_extra(
                max(0, int(best.points)), list(best.reasons), list(best.impacts)
            )
            mode = MODE_ONLINE if any(v.mode == MODE_ONLINE for v in verdicts) else MODE_OFFLINE
            checks = tuple(getattr(best, "checks", ()) or ()) or None
        except (AttributeError, TypeError, ValueError) as exc:
            log_unexpected(exc, context="online_step")
            return report.with_mode(MODE_OFFLINE).with_checks(
                _all_checks(STATUS_NOT_REACHED)
            )
        self._learn(verdicts)
        return extra.with_mode(mode).with_checks(checks)

    def _record(self, input_type: str, label: str, report: RiskReport) -> RiskReport:
        """Save the scan; a failed save is logged and never hides the report."""
        try:
            self._db.save_scan(input_type, label, report.score, report.level)
        except AuthentixError as exc:
            log_unexpected(exc, context="save_scan")
        return report
