"""Message analyzer: scores an SMS or chat message for scam signals."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from backend.core import patterns
from backend.core.base import Analyzer, Rule
from backend.core.report import RiskReport
from backend.core.url import URLAnalyzer
from backend.exceptions import DatabaseError, InvalidInputError
from backend.logging_setup import log_unexpected

MAX_MESSAGE_LENGTH = 5000
MAX_LINKS_ANALYZED = 10
LINK_RISK_THRESHOLD = 30
LINK_BONUS_POINTS = 10
LINK_BONUS_MAX_URLS = 3
MIN_URGENCY_MATCHES = 2

_INVALID_MESSAGE = "Enter a message up to 5000 characters."
_TRAILING_PUNCTUATION = ".,;:!?)]}>'\""

_BARE_TLDS = "|".join(
    re.escape(t.lstrip("."))
    for t in (*patterns.SUSPICIOUS_TLDS, ".com", ".net", ".org", ".info", ".link", ".pk")
)
_SHORTENERS = "|".join(re.escape(s) for s in patterns.URL_SHORTENERS)
# Explicit http(s):// or www. links, shortener links, or domains on common TLDs.
_LINK_RE = re.compile(
    r"(?:https?://[^\s<>\"']+"
    r"|www\.[^\s<>\"']+"
    rf"|(?<![\w@.\-])(?:{_SHORTENERS})(?:/[^\s<>\"']*)?"
    rf"|(?<![\w@.\-])(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:{_BARE_TLDS})(?![\w\-])(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)

# Approved-phrase category -> rule key.
_CATEGORY_KEYS = {
    "otp_request": "otp",
    "prize_bait": "prize",
    "urgency": "urgency",
    "authority": "authority",
}


def _normalize(text: str) -> str:
    return " ".join(text.casefold().split())


def _category_key(category: str) -> str:
    return re.sub(r"[\s\-]+", "_", category.strip().casefold())


@dataclass(frozen=True)
class _Context:
    """Facts about one message needed by the rules."""

    text: str
    links: tuple[str, ...]
    risky_links: int
    custom_hits: frozenset[str]


class MessageAnalyzer(Analyzer):
    """Scores a message with additive rules, capped at 100."""

    def __init__(
        self,
        url_analyzer: URLAnalyzer | None = None,
        is_known_bad: Callable[[str], bool] | None = None,
        approved_phrases: Callable[[], Mapping[str, Iterable[str]]] | None = None,
    ) -> None:
        self._urls = url_analyzer or URLAnalyzer(is_known_bad)
        self._approved_phrases = approved_phrases

    def _validate(self, data: object) -> None:
        if not isinstance(data, str):
            raise InvalidInputError(_INVALID_MESSAGE)
        if not data.strip() or len(data) > MAX_MESSAGE_LENGTH:
            raise InvalidInputError(_INVALID_MESSAGE)

    def analyze(self, data: str) -> RiskReport:
        """Validate and score a message."""
        self._validate(data)
        ctx = self._build_context(data)
        total = 0
        reasons: list[str] = []
        impacts: list[int | None] = []
        for points, reason, predicate in self._rules(ctx):
            if predicate(ctx):
                total += points
                if reason:
                    reasons.append(reason)
                    impacts.append(points)
                elif impacts:
                    # Extra risky links share the one link reason: sum their points.
                    impacts[-1] = (impacts[-1] or 0) + points
        return RiskReport(min(100, total), reasons, impacts=impacts)

    def _rules(self, ctx: _Context) -> tuple[Rule, ...]:
        risky = ctx.risky_links
        link_reason = (
            f"{risky} linked address{'es' if risky != 1 else ''} may look risky."
        )
        rules = [
            Rule(30, "The message may be asking you to share an OTP or PIN.",
                 lambda c: bool(patterns.OTP_REQUEST_RE.search(c.text)) or "otp" in c.custom_hits),
            Rule(25, "The message looks like prize or money bait.",
                 lambda c: bool(patterns.PRIZE_RE.search(c.text)) or "prize" in c.custom_hits),
            Rule(15, "The message uses pressure to make you act quickly.",
                 lambda c: self._is_urgent(c)),
            Rule(15, "The message may be pretending to come from a bank or authority.",
                 lambda c: bool(patterns.AUTHORITY_RE.search(c.text)) or "authority" in c.custom_hits),
            Rule(15, "The message contains a link.", lambda c: bool(c.links)),
        ]
        for n in range(1, LINK_BONUS_MAX_URLS + 1):
            rules.append(Rule(LINK_BONUS_POINTS, link_reason if n == 1 else "",
                              lambda c, n=n: c.risky_links >= n))
        return tuple(rules)

    @staticmethod
    def _is_urgent(ctx: _Context) -> bool:
        if "urgency" in ctx.custom_hits or patterns.URGENCY_ACTION_RE.search(ctx.text):
            return True
        words = {m.group(0).casefold() for m in patterns.URGENCY_WORDS_RE.finditer(ctx.text)}
        return len(words) >= MIN_URGENCY_MATCHES

    def _build_context(self, text: str) -> _Context:
        links = self._extract_links(text)
        return _Context(
            text=text,
            links=links,
            risky_links=self._count_risky(links),
            custom_hits=self._custom_hits(text),
        )

    @classmethod
    def extract_links(cls, text: str) -> tuple[str, ...]:
        """Return the distinct links found in ``text`` (public, no scoring)."""
        if not isinstance(text, str):
            return ()
        return cls._extract_links(text)

    @staticmethod
    def _extract_links(text: str) -> tuple[str, ...]:
        found: list[str] = []
        for match in _LINK_RE.finditer(text):
            link = match.group(0).rstrip(_TRAILING_PUNCTUATION)
            if link and link not in found:
                found.append(link)
        return tuple(found)

    def _count_risky(self, links: tuple[str, ...]) -> int:
        risky = 0
        for link in links[:MAX_LINKS_ANALYZED]:
            try:
                if self._urls.analyze_url(link).score >= LINK_RISK_THRESHOLD:
                    risky += 1
            except InvalidInputError:
                continue
        return risky

    def _custom_hits(self, text: str) -> frozenset[str]:
        if self._approved_phrases is None:
            return frozenset()
        haystack = _normalize(text)
        hits: set[str] = set()
        try:
            approved = self._approved_phrases()
        except DatabaseError as exc:
            log_unexpected(exc, context="approved_phrases")
            return frozenset()
        for category, phrases in approved.items():
            key = _CATEGORY_KEYS.get(_category_key(category))
            if key is None or key in hits:
                continue
            for phrase in phrases:
                needle = _normalize(phrase)
                if needle and needle in haystack:
                    hits.add(key)
                    break
        return frozenset(hits)
