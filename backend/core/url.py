"""URL analyzer: scores a URL string for phishing signals."""
from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from backend.core import patterns
from backend.core.base import Analyzer, Rule
from backend.core.hostname import is_valid_hostname
from backend.core.report import RiskReport
from backend.exceptions import AuthentixError, InvalidInputError
from backend.logging_setup import log_unexpected

MAX_URL_LENGTH = 2048
MAX_SUBDOMAIN_LABELS = 3

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
# A "scheme:" prefix without "://" (javascript:, mailto:, data:, http:host).
_SCHEME_PREFIX_RE = re.compile(r"^[a-z][a-z0-9+.\-]*:(.*)$", re.IGNORECASE | re.DOTALL)
# Text after the first ":" in a scheme-less host:port form such as example.com:8080/x.
_PORT_TAIL_RE = re.compile(r"^\d*(?:[/?#].*)?$", re.DOTALL)
_ALLOWED_SCHEMES = ("http", "https")
_INVALID_MESSAGE = "Enter a valid URL up to 2048 characters."

# Lowercase Cyrillic, Latin and Greek letters that look like Latin letters.
# Used only to build a skeleton of a Unicode host for the brand test.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "к": "k",
    "ɡ": "g",
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "ι": "i", "κ": "k", "ν": "v",
    "τ": "t", "υ": "u",
})

# Display names for brands whose capitalization is not plain title case.
_BRAND_DISPLAY = {
    "easypaisa": "Easypaisa", "jazzcash": "JazzCash", "hbl": "HBL",
    "nadra": "NADRA", "bisp": "BISP", "fbr": "FBR", "meezan": "Meezan",
    "ubl": "UBL", "nayapay": "NayaPay",
}


@dataclass(frozen=True)
class _ParsedUrl:
    """Pieces of a URL needed by the rules."""

    raw: str
    host: str
    explicit_http: bool
    is_ip: bool
    lookalike_brand: str | None
    known_bad: bool
    status: patterns.OfficialStatus = patterns.OfficialStatus.NOT_OFFICIAL
    trap: bool = False
    path: str = ""


@dataclass(frozen=True)
class UrlFacts:
    """Public facts about a URL, used by later pipeline steps."""

    host: str
    registered_domain: str
    status: patterns.OfficialStatus
    lookalike_brand: str | None
    step_a_score: int
    is_ip: bool


LURE_KEYWORDS = frozenset({
    "login", "verify", "verification", "claim", "reward", "prize",
    "8171", "cnic", "blocked", "update",
})
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _has_lure(parsed: "_ParsedUrl") -> bool:
    """True when a lure keyword is a whole token in the host or path.

    Only for hosts whose registered domain is not official. No leetspeak.
    For an IP host only the path is checked.
    """
    if parsed.status is not patterns.OfficialStatus.NOT_OFFICIAL:
        return False
    text = parsed.path if parsed.is_ip else parsed.host + "/" + parsed.path
    tokens = _TOKEN_SPLIT_RE.split(text.casefold())
    return any(t in LURE_KEYWORDS for t in tokens)


MODEL_REASON = "The address structure resembles known scam links."


def blend(rule_score: int, model_score: int | None,
          status: patterns.OfficialStatus, has_at: bool = False,
          lookalike_or_trap: bool = False) -> int:
    """Blend the rule score R with the model score M (both 0-100).

    * VERIFIED host: the model adds nothing; the rule score is returned, so a
      verified host stays Safe unless obfuscation such as "@" (or a known-bad
      entry) already raised it. The design's cap of 29 never lowers a score here.
    * OFFICIAL_UNLISTED host: the model adds nothing.
    * Otherwise: when M >= 70 and M > R, add round(0.5 * (M - R)) to R.
      The model never lowers R. A lookalike or trap is floored at 30.
    * The result is clamped to 0-100. With no model score, R is returned.
    """
    base = min(100, max(0, rule_score))
    if model_score is None or status is not patterns.OfficialStatus.NOT_OFFICIAL:
        return base
    delta = 0
    if model_score >= 70 and model_score > base:
        delta = round(0.5 * (model_score - base))
    final = base + delta
    if lookalike_or_trap:
        final = max(final, 30)
    return min(100, max(0, final))


def _is_under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _leet_variants(host: str) -> set[str]:
    """Host spellings after leetspeak normalization (brand test only).

    Substitutions: 0->o, 1->l or i, 3->e, 4->a, 5->s, 7->t, rn->m. The result
    is used only to look for a brand; no other rule ever sees it.
    """
    base = (host.replace("0", "o").replace("3", "e").replace("4", "a")
            .replace("5", "s").replace("7", "t").replace("rn", "m"))
    return {base.replace("1", "l"), base.replace("1", "i")}


def _is_subdomain_trap(host: str) -> bool:
    """True when an official registered domain appears as dotted text inside
    an unofficial host, as in ``bisp.gov.pk.reward-claim.top``."""
    if patterns.official_status(host) is not patterns.OfficialStatus.NOT_OFFICIAL:
        return False
    dotted = "." + host + "."
    return any("." + d + "." in dotted for d in patterns.OFFICIAL_DOMAINS)


def _brand_in_host(brand: str, host: str) -> bool:
    if brand in patterns.SHORT_BRANDS:
        tokens = [t for label in host.split(".") for t in label.split("-")]
        return brand in tokens
    return brand in host


def _find_lookalike(host: str, unicode_host: str | None = None) -> str | None:
    """Return the imitated brand when the host is not an official domain.

    ``host`` is the ASCII (IDNA) host and decides whether the domain is
    official. ``unicode_host``, when given, is folded with ``_CONFUSABLES``
    and adds candidate spellings for the brand test only.
    """
    # VERIFIED and OFFICIAL_UNLISTED hosts are never lookalikes.
    if patterns.official_status(host) is not patterns.OfficialStatus.NOT_OFFICIAL:
        return None
    candidates = {host} | _leet_variants(host)
    if unicode_host is not None:
        skeleton = unicode_host.translate(_CONFUSABLES)
        candidates |= {skeleton} | _leet_variants(skeleton)
    for brand in patterns.BRANDS:
        if any(_brand_in_host(brand, c) for c in candidates):
            return brand
    return None


class URLAnalyzer(Analyzer):
    """Scores a URL with additive rules, capped at 100."""

    def __init__(self, is_known_bad: Callable[[str], bool] | None = None,
                 model: object | None = None) -> None:
        self._is_known_bad = is_known_bad
        # Optional scorer with ``probability(url) -> float`` (a UrlModel).
        # None means rules only. Duck typed to avoid a circular import.
        self._model = model
        self._rules: tuple[Rule, ...] = (
            Rule(40, "", lambda p: p.lookalike_brand is not None or p.trap),
            Rule(30, "The address uses a raw IP number instead of a domain name.",
                 lambda p: p.is_ip),
            Rule(20, 'The URL contains an "@", which can hide the real destination.',
                 lambda p: "@" in p.raw),
            Rule(20, "The link uses a URL shortener, so its destination is hidden.",
                 lambda p: self._is_shortener(p.host)),
            Rule(20, "The domain ends in an extension often used by throwaway scam sites.",
                 lambda p: p.host.endswith(patterns.SUSPICIOUS_TLDS)),
            Rule(15, "The link does not use HTTPS, so the connection is not encrypted.",
                 lambda p: p.explicit_http),
            Rule(15, "The host has many subdomain parts, which may be used to mislead.",
                 lambda p: self._too_many_subdomains(p)),
            Rule(15, "The host uses punycode, which may disguise lookalike characters.",
                 lambda p: any(l.startswith("xn--") for l in p.host.split("."))),
            Rule(60, "The domain appears in the local list of known bad domains.",
                 lambda p: p.known_bad),
            Rule(20, "The address contains a word often used in scam links, "
                     "such as login, verify, claim or prize.",
                 _has_lure),
        )

    def _validate(self, data: object) -> None:
        if not isinstance(data, str):
            raise InvalidInputError(_INVALID_MESSAGE)
        if not data.strip() or len(data.strip()) > MAX_URL_LENGTH:
            raise InvalidInputError(_INVALID_MESSAGE)

    def analyze(self, data: str) -> RiskReport:
        """Validate and score a URL string."""
        self._validate(data)
        parsed = self._parse(data.strip())
        total = 0
        reasons: list[str] = []
        impacts: list[int | None] = []
        for points, reason, predicate in self._rules:
            if predicate(parsed):
                total += points
                reasons.append(reason or self._lookalike_reason(parsed))
                impacts.append(points)
        rule_score = min(100, total)
        final = blend(rule_score, self._model_score(data.strip()), parsed.status,
                      "@" in parsed.raw,
                      parsed.lookalike_brand is not None or parsed.trap)
        if final > rule_score:
            reasons.append(MODEL_REASON)
            impacts.append(final - rule_score)
        return RiskReport(final, reasons, impacts=impacts)

    def _model_score(self, url: str) -> int | None:
        """Model score scaled to 0-100, or None (no model or any failure)."""
        if self._model is None:
            return None
        try:
            p = float(self._model.probability(url))  # type: ignore[attr-defined]
            if not math.isfinite(p):
                return None
            return round(100 * min(1.0, max(0.0, p)))
        except Exception as exc:  # a model must never break a scan
            log_unexpected(exc, "url_model_probability")
            return None

    def describe(self, url: str) -> UrlFacts:
        """Return the facts of ``url`` (validates like ``analyze``)."""
        self._validate(url)
        parsed = self._parse(url.strip())
        return UrlFacts(
            host=parsed.host,
            registered_domain="" if parsed.is_ip else patterns.registered_domain(parsed.host),
            status=parsed.status,
            lookalike_brand=parsed.lookalike_brand,
            step_a_score=self.analyze(url).score,
            is_ip=parsed.is_ip,
        )

    def analyze_url(self, url: str) -> RiskReport:
        """Public alias of ``analyze`` for composing analyzers."""
        return self.analyze(url)

    @staticmethod
    def extract_host(url: str) -> str | None:
        """Return the lowercase host of ``url`` or None if it cannot be parsed."""
        try:
            return URLAnalyzer._split_host(url.strip())[0] or None
        except ValueError:
            return None

    @staticmethod
    def _split_host(text: str) -> tuple[str, bool]:
        explicit = _SCHEME_RE.match(text) is not None
        if explicit:
            scheme = text.split(":", 1)[0].lower()
            if scheme not in _ALLOWED_SCHEMES:
                raise ValueError("unsupported scheme")
        else:
            prefix = _SCHEME_PREFIX_RE.match(text)
            if prefix is not None and not _PORT_TAIL_RE.match(prefix.group(1)):
                raise ValueError("scheme form is not host:port")
        target = text if explicit else "//" + text
        parts = urlsplit(target)
        host = (parts.hostname or "").rstrip(".").lower()
        return host, explicit and parts.scheme.lower() == "http"

    def _parse(self, text: str) -> _ParsedUrl:
        try:
            host, explicit_http = self._split_host(text)
        except ValueError:
            raise InvalidInputError(_INVALID_MESSAGE) from None
        if not host:
            raise InvalidInputError(_INVALID_MESSAGE)
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        ascii_host = host
        unicode_host: str | None = None
        if not is_ip:
            if not host.isascii():
                try:
                    ascii_host = host.encode("idna").decode("ascii")
                except UnicodeError:
                    raise InvalidInputError(_INVALID_MESSAGE) from None
                unicode_host = host
            if not is_valid_hostname(ascii_host):
                raise InvalidInputError(_INVALID_MESSAGE)
        explicit = _SCHEME_RE.match(text) is not None
        path = urlsplit(text if explicit else "//" + text).path
        return _ParsedUrl(
            raw=text,
            path=path,
            host=ascii_host,
            explicit_http=explicit_http,
            is_ip=is_ip,
            lookalike_brand=None if is_ip else _find_lookalike(ascii_host, unicode_host),
            known_bad=self._check_known_bad(ascii_host),
            status=(patterns.OfficialStatus.NOT_OFFICIAL if is_ip
                    else patterns.official_status(ascii_host)),
            trap=False if is_ip else _is_subdomain_trap(ascii_host),
        )

    def _check_known_bad(self, host: str) -> bool:
        if self._is_known_bad is None:
            return False
        try:
            return bool(self._is_known_bad(host))
        except AuthentixError as exc:
            log_unexpected(exc, "url_known_bad_lookup")
            return False

    @staticmethod
    def _is_shortener(host: str) -> bool:
        return any(_is_under(host, s) for s in patterns.URL_SHORTENERS)

    @staticmethod
    def _too_many_subdomains(parsed: _ParsedUrl) -> bool:
        if parsed.is_ip:
            return False
        subdomain = patterns.EXTRACTOR(parsed.host).subdomain
        return len(subdomain.split(".")) > MAX_SUBDOMAIN_LABELS if subdomain else False

    @staticmethod
    def _lookalike_reason(parsed: _ParsedUrl) -> str:
        if parsed.trap:
            return "The address contains an official domain name inside a different domain."
        name = _BRAND_DISPLAY.get(parsed.lookalike_brand or "", "a known brand")
        return f"The domain imitates {name} but is not an official domain."
