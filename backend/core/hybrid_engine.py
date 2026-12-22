"""Hybrid threat engine: signals, lookalike detection, ML predictor and scoring.

No Qt imports. The only network access is through the injected GSB client.
"""
from __future__ import annotations

import ipaddress
import math
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from backend.core import patterns
from backend.core.report import level_for
from backend.core.url import URLAnalyzer
from backend.core.url_model import UrlModel
from backend.storage.trust_marks import TrustMarkRepository, data_dir
from backend.logging_setup import log_unexpected
from backend.services.gsb_client import STATUS_MATCH, STATUS_UNREACHABLE, GoogleSafeBrowsingClient

MODELS_DIR_ENV = "AUTHENTIX_MODELS_DIR"
MODEL_FILENAME = "authentix_advance_url.joblib"
MISSING_HTTPS_POINTS = 20
LEGACY_HTTPS_POINTS = 15  # URLAnalyzer's own "no HTTPS" rule, already in its score
TRUST_SAFE_SCORE = 5
TRUST_DANGEROUS_SCORE = 95
TRUST_SUSPICIOUS_MIN = 55
GSB_MIN_SCORE = 95

LOOKALIKE_POINTS = 85
LOOKALIKE_TITLE = "Lookalike match"
TOP_DOMAINS_FILENAME = "top_domains.txt"

# Core brands (Requirement 4 glossary), compared at distance <= 2.
CORE_BRANDS: tuple[str, ...] = (
    "jazzcash.com.pk", "easypaisa.com.pk", "sadapay.pk", "nayapay.com",
    "hbl.com", "meezanbank.com", "ubldigital.com", "bop.com.pk", "daraz.pk",
    "nadra.gov.pk", "fbr.gov.pk", "ptcl.com.pk", "google.com", "whatsapp.com",
)
# Small built-in list used when backend/data/top_domains.txt is missing (distance <= 1).
BUILTIN_BRANDS: tuple[str, ...] = (
    "facebook.com", "instagram.com", "netflix.com", "paypal.com", "amazon.com",
    "microsoft.com", "apple.com", "youtube.com", "twitter.com", "linkedin.com",
    "binance.com", "daraz.com.pk", "ubl.com.pk", "bisp.gov.pk", "meezanbank.com.pk",
)
# Distance 2 is only safe for longer names; short names allow a single edit.
_MIN_LEN_FOR_DISTANCE_2 = 10
_MIN_LEN_FOR_TOP_DISTANCE_1 = 8
_MIN_TOP_SPOOF_LABEL = 7
_MIN_BRAND_TOKEN = 5


@dataclass(frozen=True)
class SignalFactor:
    """One contribution to a URL score, shown in the explainable breakdown."""
    title: str
    points: int
    detail: str


@dataclass(frozen=True)
class URLAssessment:
    """Result of one hybrid URL assessment."""
    score: int
    level: str  # "Safe" | "Suspicious" | "Dangerous"
    signals: tuple[SignalFactor, ...]
    scan_ms: float
    engine_mode: str  # "online" | "offline"
    offline_reason: str | None = None  # None | "no_verifier" | "disabled" | "gsb_unreachable"
    from_trust_mark: bool = False  # True when a saved user mark decided the score


def normalise_homoglyphs(text: str) -> str:
    """Casefold and map look-alike characters (0 to o, 1 to l, rn to m)."""
    return text.casefold().replace("rn", "m").replace("0", "o").replace("1", "l")


def levenshtein(a: str, b: str, limit: int | None = None) -> int:
    """Edit distance of ``a`` and ``b``; returns ``limit + 1`` once it must exceed ``limit``."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if limit is not None and len(a) - len(b) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        if limit is not None and min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _split_labels(domain: str) -> tuple[str, str]:
    """Return (brand label, public suffix) of a registrable domain."""
    parts = patterns.EXTRACTOR(domain)
    return parts.domain, parts.suffix


class _Bucket:
    """Brand domains grouped by normalised length, compared within a distance."""

    def __init__(self, domains: list[str], distance_for) -> None:
        self._by_len: dict[int, list[tuple[str, str]]] = {}
        self._distance_for = distance_for
        for domain in domains:
            norm = normalise_homoglyphs(domain)
            self._by_len.setdefault(len(norm), []).append((norm, domain))

    def nearest(self, text: str) -> str | None:
        """Return a brand domain within its allowed distance of ``text``."""
        norm = normalise_homoglyphs(text)
        for length in range(len(norm) - 2, len(norm) + 3):
            for brand_norm, brand in self._by_len.get(length, ()):
                allowed = self._distance_for(len(brand_norm))
                if allowed and abs(length - len(norm)) <= allowed \
                        and levenshtein(norm, brand_norm, allowed) <= allowed:
                    return brand
        return None


def _core_distance(length: int) -> int:
    if length >= _MIN_LEN_FOR_DISTANCE_2:
        return 2
    return 1 if length >= _MIN_LEN_FOR_TOP_DISTANCE_1 else 0


def _top_distance(length: int) -> int:
    return 1 if length >= _MIN_LEN_FOR_TOP_DISTANCE_1 else 0


def _read_top_domains(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    return [d for d in (line.strip().casefold() for line in lines)
            if d and not d.startswith("#") and "." in d]


class LookalikeDetector:
    """Finds domains that imitate a known brand. Never raises, never uses the network."""

    def __init__(self, top_domains: list[str] | None = None,
                 core_brands: tuple[str, ...] | None = None,
                 top_domains_path: Path | None = None) -> None:
        if top_domains is None:
            path = top_domains_path or (data_dir() / TOP_DOMAINS_FILENAME)
            top_domains = _read_top_domains(path) or list(BUILTIN_BRANDS)
        self._core = tuple(d.casefold() for d in (core_brands or CORE_BRANDS))
        self._top = tuple(dict.fromkeys(d.casefold() for d in top_domains))
        self._known = frozenset(self._core) | frozenset(self._top)
        self._core_bucket = _Bucket(list(self._core), _core_distance)
        self._top_bucket = _Bucket([d for d in self._top if d not in self._core], _top_distance)
        # label -> brand domain, for TLD-swap and subdomain spoof checks
        self._core_labels = self._label_map(self._core, minimum=3)
        self._top_labels = self._label_map(
            [d for d in self._top if d not in self._core], minimum=_MIN_TOP_SPOOF_LABEL)

    @staticmethod
    def _label_map(domains, minimum: int) -> dict[str, str]:
        labels: dict[str, str] = {}
        for domain in domains:
            label, _suffix = _split_labels(domain)
            if len(label) >= minimum:
                labels.setdefault(normalise_homoglyphs(label), domain)
        return labels

    def find_match_url(self, url: str) -> SignalFactor | None:
        """Analyse the host of ``url``."""
        host = URLAnalyzer.extract_host(url) if isinstance(url, str) else None
        return self.find_match(patterns.registered_domain(host), host) if host else None

    def find_match(self, registrable_domain: str, host: str | None = None) -> SignalFactor | None:
        """Return a +85 factor naming the imitated domain, or None.

        ``host`` is the full host. It is checked as well as the registrable domain
        because ``jazcash.cm.pk`` has the registrable domain ``cm.pk``.
        """
        registrable = (registrable_domain or "").strip().rstrip(".").casefold()
        full = (host or registrable).strip().rstrip(".").casefold()
        if full.startswith("www."):
            full = full[4:]
        if not full or _is_ip(full):
            return None
        if registrable in self._known or full in self._known:
            return None
        if registrable and patterns.official_status(full) is not patterns.OfficialStatus.NOT_OFFICIAL:
            return None
        found = (self._near_domain(registrable, full) or self._tld_swap(registrable)
                 or self._subdomain_spoof(registrable, full))
        if found is None:
            return None
        brand, kind = found
        return SignalFactor(
            LOOKALIKE_TITLE, LOOKALIKE_POINTS,
            f"Impersonates {brand} ({kind}).")

    def _near_domain(self, registrable: str, full: str) -> tuple[str, str] | None:
        for candidate in dict.fromkeys(c for c in (full, registrable) if c):
            brand = self._core_bucket.nearest(candidate) or self._top_bucket.nearest(candidate)
            if brand:
                return brand, "near-identical spelling"
        return None

    def _tld_swap(self, registrable: str) -> tuple[str, str] | None:
        if not registrable:
            return None
        label, _suffix = _split_labels(registrable)
        brand = self._core_labels.get(normalise_homoglyphs(label))
        return (brand, "same name, different domain ending") if brand else None

    def _subdomain_spoof(self, registrable: str, full: str) -> tuple[str, str] | None:
        if not registrable or full == registrable:
            return None
        prefix = full[: -len(registrable)].rstrip(".")
        for label in prefix.split("."):
            for token in {label, *label.split("-")}:
                if len(token) < (3 if token == label else _MIN_BRAND_TOKEN):
                    continue
                norm = normalise_homoglyphs(token)
                brand = self._core_labels.get(norm) or self._top_labels.get(norm)
                if brand:
                    return brand, "brand name used as a subdomain of another site"
        return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def models_dir() -> Path:
    """``backend/models/`` directory, overridable with ``AUTHENTIX_MODELS_DIR``."""
    override = os.environ.get(MODELS_DIR_ENV)
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[1] / "models"


class AdvanceMLPredictor:
    """Scores a URL 0-100 with the trained pipeline, loaded lazily and hot-reloadable.

    When the artifact is missing or unreadable, ``predict`` falls back to the
    legacy ``UrlModel`` and ``is_available`` is False.
    """

    def __init__(self, artifact_path: Path | None = None, legacy: UrlModel | None = None) -> None:
        self._path = Path(artifact_path) if artifact_path is not None else None
        self._legacy = legacy
        self._lock = threading.RLock()
        self._pipeline = None
        self._positive = 1
        self._loaded = False  # a load has been attempted

    @property
    def artifact_path(self) -> Path:
        return self._path if self._path is not None else models_dir() / MODEL_FILENAME

    @property
    def is_available(self) -> bool:
        self._ensure_loaded()
        with self._lock:
            return self._pipeline is not None

    def reload(self, artifact_path: Path | None = None) -> bool:
        """Load the artifact again. On failure the previous model stays in place."""
        candidate = Path(artifact_path) if artifact_path is not None else self.artifact_path
        loaded = self._load(candidate)
        with self._lock:
            self._loaded = True
            if loaded is None:
                return False
            self._pipeline, self._positive = loaded
            if artifact_path is not None:
                self._path = candidate
            return True

    def predict(self, url: str) -> int:
        """Integer 0-100 from the class-1 probability (legacy model when unavailable)."""
        self._ensure_loaded()
        with self._lock:
            pipeline, positive = self._pipeline, self._positive
        if pipeline is not None:
            try:
                return self._score(pipeline, positive, url)
            except Exception as exc:  # noqa: BLE001 - a model must never break a scan
                log_unexpected(exc, "advance_ml_predict")
        return self._legacy_score(url)

    def _ensure_loaded(self) -> None:
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
            loaded = self._load(self.artifact_path)
            if loaded is not None:
                self._pipeline, self._positive = loaded

    @staticmethod
    def _load(path: Path):
        """Return ``(pipeline, class-1 column)`` or None; never raises."""
        try:
            import joblib  # imported lazily: slow and only needed with an artifact

            if not path.is_file():
                return None
            pipeline = joblib.load(path)
            positive = list(pipeline.classes_).index(1)
            _limit_threads(pipeline)
            return _fast_predictor(pipeline), positive
        except Exception as exc:  # noqa: BLE001 - corrupt artifacts raise many error types
            log_unexpected(exc, "advance_ml_load")
            return None

    @staticmethod
    def _score(predict_proba, positive: int, url: str) -> int:
        probability = float(predict_proba([url])[0][positive])
        if not math.isfinite(probability):
            raise ValueError("non-finite probability")
        return max(0, min(100, round(100 * probability)))

    def _legacy_score(self, url: str) -> int:
        if self._legacy is None:
            self._legacy = UrlModel.load()
        probability = float(self._legacy.probability(url))
        if not math.isfinite(probability):
            return 0
        return max(0, min(100, round(100 * probability)))


def _limit_threads(estimator, _depth: int = 0) -> None:
    """Set ``n_jobs = 1`` on the estimator and every fitted sub-estimator.

    Single-row predictions are about 50x faster without a worker pool per call.
    ``set_params`` alone is not enough: ``VotingClassifier`` predicts with the
    fitted clones in ``estimators_``, which keep the ``n_jobs`` used at training.
    """
    if estimator is None or _depth > 8:
        return
    if hasattr(estimator, "n_jobs"):
        try:
            estimator.n_jobs = 1
        except (AttributeError, TypeError):
            pass
    children = []
    for attr in ("steps", "transformer_list"):
        children.extend(step for _name, step in getattr(estimator, attr, None) or ())
    children.extend(getattr(estimator, "estimators_", None) or ())
    for child in children:
        if not isinstance(child, str):  # "drop" / "passthrough" placeholders
            _limit_threads(child, _depth + 1)


_SELF_CHECK_URLS = ("https://example.com/", "http://login-verify.example.xyz/a?b=1")
_SELF_CHECK_TOLERANCE = 1e-9


def _fast_predictor(pipeline) -> Callable[[list[str]], object]:
    """Return a ``predict_proba`` callable for ``pipeline``.

    For the trainer's layout (FeatureUnion -> soft VotingClassifier) this skips
    scikit-learn's per-tree joblib dispatch, which costs about 25 ms per URL,
    and computes the same probabilities directly (about 3 ms). The shortcut is
    only used if it matches ``pipeline.predict_proba`` on sample URLs; any other
    layout, or any mismatch, uses the pipeline unchanged.
    """
    try:
        fast = _build_fast_path(pipeline)
        if fast is None:
            return pipeline.predict_proba
        import numpy as np

        sample = list(_SELF_CHECK_URLS)
        if np.allclose(fast(sample), pipeline.predict_proba(sample),
                       rtol=0.0, atol=_SELF_CHECK_TOLERANCE):
            return fast
    except Exception as exc:  # noqa: BLE001 - the shortcut is optional; never block loading
        log_unexpected(exc, "advance_ml_fast_path")
    return pipeline.predict_proba


def _build_fast_path(pipeline):
    import numpy as np
    import scipy.sparse as sp
    from sklearn.ensemble import RandomForestClassifier, VotingClassifier
    from sklearn.pipeline import FeatureUnion, Pipeline

    if not isinstance(pipeline, Pipeline) or len(pipeline.steps) != 2:
        return None
    features, model = pipeline.steps[0][1], pipeline.steps[1][1]
    if not isinstance(features, FeatureUnion) or features.transformer_weights:
        return None
    if not isinstance(model, VotingClassifier) or model.voting != "soft" or model.weights:
        return None
    transformers = [t for _name, t in features.transformer_list]
    if any(isinstance(t, str) for t in transformers):
        return None
    estimators = list(model.estimators_)

    def transform(urls):
        blocks = [t.transform(urls) for t in transformers]
        if any(sp.issparse(b) for b in blocks):
            return sp.hstack([sp.csr_matrix(b) for b in blocks], format="csr")
        return np.hstack([np.asarray(b) for b in blocks])

    def forest_proba(forest, x):
        # Dense float32 rows walk the trees faster than CSR for one URL.
        dense = x.toarray() if sp.issparse(x) else x
        x32 = np.ascontiguousarray(dense, dtype=np.float32)
        total = sum(tree.tree_.predict(x32)[:, : forest.n_classes_] for tree in forest.estimators_)
        return total / len(forest.estimators_)

    def predict_proba(urls):
        x = transform(urls)
        probas = [forest_proba(est, x) if isinstance(est, RandomForestClassifier)
                  else est.predict_proba(x) for est in estimators]
        return np.mean(probas, axis=0)

    return predict_proba


class HybridEngine:
    """Combines trust marks, heuristics, lookalike, local ML and Safe Browsing."""

    def __init__(self, url_analyzer: URLAnalyzer, trust_marks: TrustMarkRepository,
                 lookalike: LookalikeDetector, predictor: AdvanceMLPredictor,
                 gsb_client: GoogleSafeBrowsingClient | None = None,
                 advance_mode: Callable[[], bool] = lambda: True,
                 online_check: Callable[[], bool] = lambda: True,
                 online_mode: Callable[[], bool] = lambda: True) -> None:
        self._analyzer = url_analyzer
        self._marks = trust_marks
        self._lookalike = lookalike
        self._predictor = predictor
        self._gsb = gsb_client
        self._advance_mode = advance_mode
        self._online_check = online_check
        self._online_mode = online_mode

    @property
    def trust_marks(self) -> TrustMarkRepository:
        """The repository this engine reads user marks from."""
        return self._marks

    @property
    def predictor(self) -> AdvanceMLPredictor:
        """The local ML predictor (hot-reloaded after a retrain)."""
        return self._predictor

    def assess(self, url: str) -> URLAssessment:
        """Score ``url``. Raises ``InvalidInputError`` for invalid URLs, like the analyzer."""
        started = time.perf_counter()
        text = url.strip() if isinstance(url, str) else url
        host = URLAnalyzer.extract_host(text) if isinstance(text, str) else None
        registrable = patterns.registered_domain(host) if host else ""
        mark = self._find_mark(host, registrable)
        if mark is not None:
            return self._from_mark(mark, started)
        report = self._analyzer.analyze(text)
        signals = [SignalFactor(reason, impact or 0, reason)
                   for reason, impact in zip(report.reasons, report.impacts)]
        score = self._add_lookalike(text, signals, report.score)
        if self._advance_mode() and self._predictor.is_available:
            score = self._add_https_top_up(text, signals, score)
            if not self._is_official(host, registrable):
                score = self._add_ml(text, signals, score)
        if self._is_official(host, registrable) or (host and _is_ip(host)):
            # Like the existing online step: official hosts and raw IPs are never sent.
            mode, reason = "offline", "not_eligible"
        else:
            score, mode, reason = self._online_step(text, signals, score)
        score = max(0, min(100, score))
        return URLAssessment(score, level_for(score), tuple(signals),
                             _elapsed_ms(started), mode, reason)

    def _find_mark(self, host: str | None, registrable: str):
        for key in dict.fromkeys(k for k in (host, registrable) if k):
            mark = self._marks.get(key)
            if mark is not None:
                return mark
        return None

    @staticmethod
    def _from_mark(mark, started: float) -> URLAssessment:
        if mark.status == "Safe":
            score = TRUST_SAFE_SCORE
        elif mark.status == "Dangerous":
            score = TRUST_DANGEROUS_SCORE
        else:
            score = TRUST_SUSPICIOUS_MIN
        signal = SignalFactor(f"Your saved mark: {mark.status}", score,
                              f"You marked {mark.domain} as {mark.status}.")
        return URLAssessment(score, level_for(score), (signal,), _elapsed_ms(started),
                             "offline", "disabled", from_trust_mark=True)

    def _add_lookalike(self, url: str, signals: list[SignalFactor], score: int) -> int:
        factor = self._lookalike.find_match_url(url)
        if factor is None:
            return score
        signals.append(factor)
        return min(100, score + factor.points)

    @staticmethod
    def _add_https_top_up(url: str, signals: list[SignalFactor], score: int) -> int:
        """Raise the legacy 15-point no-HTTPS rule to the full 20 points."""
        try:
            _host, explicit_http = URLAnalyzer._split_host(url)
        except ValueError:
            return score
        if not explicit_http:
            return score
        extra = MISSING_HTTPS_POINTS - LEGACY_HTTPS_POINTS
        signals.append(SignalFactor(
            "Missing HTTPS", extra,
            f"Adds {extra} more points so a link without HTTPS totals {MISSING_HTTPS_POINTS}."))
        return min(100, score + extra)

    def _add_ml(self, url: str, signals: list[SignalFactor], score: int) -> int:
        ml_score = self._predictor.predict(url)
        signals.append(SignalFactor(
            "Advance ML analysis", max(0, ml_score - score),
            f"The local model rates the address {ml_score}/100."))
        return max(score, ml_score)

    @staticmethod
    def _is_official(host: str | None, registrable: str) -> bool:
        if not host:
            return False
        if patterns.official_status(host) is not patterns.OfficialStatus.NOT_OFFICIAL:
            return True
        return registrable in CORE_BRANDS

    def _online_step(self, url: str, signals: list[SignalFactor],
                     score: int) -> tuple[int, str, str | None]:
        if self._gsb is None:
            return score, "offline", "no_verifier"
        if not (self._online_check() and self._online_mode()):
            return score, "offline", "disabled"
        result = self._gsb.check(url)
        if result.status == STATUS_UNREACHABLE:
            return score, "offline", "gsb_unreachable"
        if result.status == STATUS_MATCH:
            final = min(100, max(score, GSB_MIN_SCORE))
            signals.append(SignalFactor(
                "Google Safe Browsing match", final - score,
                "Google Safe Browsing lists this address as unsafe."))
            return final, "online", None
        return score, "online", None


def _elapsed_ms(started: float) -> float:
    return max(0.0, (time.perf_counter() - started) * 1000.0)
