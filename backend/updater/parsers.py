"""Advisory-page parsing for phrase suggestions. No Qt, no network."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from backend.core import patterns

MAX_INPUT_CHARS = 1_000_000
MAX_CANDIDATES = 200
MIN_PHRASE_CHARS = 10
MAX_PHRASE_CHARS = 80

# Words that make a sentence worth suggesting as a scam phrase.
TRIGGER_WORDS: tuple[str, ...] = (
    "otp", "pin", "blocked", "block", "prize", "lottery", "winner", "cnic",
    "nadra", "fia", "pta", "fbr", "sim", "bank", "account", "verify",
    "urgent", "password", "remote", "anydesk", "teamviewer", "8171", "bisp",
    "easypaisa", "jazzcash", "fee", "scam", "fraud", "phishing",
)
_TRIGGER_RE = patterns.build_regex(TRIGGER_WORDS)
_SENTENCE_SPLIT_RE = re.compile(r"[.!?\n]+")
_URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
_STRIP_CHARS = " \t\"'()[]{}<>:;,-\u2013\u2014\u2022*"
_IGNORED_TAGS = frozenset({"script", "style", "noscript", "template"})


class _TextExtractor(HTMLParser):
    """Collect visible text, skipping script/style/noscript/template."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._ignored_depth = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in _IGNORED_TAGS:
            self._ignored_depth += 1
        else:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _IGNORED_TAGS:
            self._ignored_depth = max(0, self._ignored_depth - 1)
        else:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._ignored_depth == 0:
            self.parts.append(data)


def normalize_phrase(text: str) -> str:
    """Casefold, collapse whitespace and strip surrounding punctuation."""
    if not isinstance(text, str):
        return ""
    return " ".join(text.casefold().split()).strip(_STRIP_CHARS)


def is_valid_phrase(text: str) -> bool:
    """True if the normalized text is 10 to 80 characters."""
    return MIN_PHRASE_CHARS <= len(normalize_phrase(text)) <= MAX_PHRASE_CHARS


def _looks_unsafe(phrase: str) -> bool:
    if "://" in phrase or "www." in phrase or "http" in phrase:
        return True
    return any(not ch.isprintable() for ch in phrase)


def extract_candidate_phrases(html_text: str) -> list[str]:
    """Return up to 200 normalized trigger-word sentences from an HTML page."""
    if not isinstance(html_text, str):
        return []
    extractor = _TextExtractor()
    try:
        extractor.feed(html_text[:MAX_INPUT_CHARS])
        extractor.close()
    except (AssertionError, ValueError):
        return []
    text = _URL_RE.sub(" ", "".join(extractor.parts))
    seen: set[str] = set()
    found: list[str] = []
    for sentence in _SENTENCE_SPLIT_RE.split(text):
        phrase = normalize_phrase(sentence)
        if not (MIN_PHRASE_CHARS <= len(phrase) <= MAX_PHRASE_CHARS):
            continue
        if _looks_unsafe(phrase) or not _TRIGGER_RE.search(phrase):
            continue
        if phrase in seen:
            continue
        seen.add(phrase)
        found.append(phrase)
        if len(found) >= MAX_CANDIDATES:
            break
    return found


def suggest_category(phrase: str) -> str:
    """Suggest a phrase category from pattern hints; defaults to "authority"."""
    text = normalize_phrase(phrase)
    if patterns.OTP_REQUEST_RE.search(text):
        return "otp_request"
    if patterns.PRIZE_RE.search(text):
        return "prize_bait"
    if (patterns.CALL_OTP_RE.search(text) or patterns.CALL_BLOCK_RE.search(text)
            or patterns.CALL_PAYMENT_RE.search(text) or patterns.REMOTE_ACCESS_RE.search(text)):
        return "call_script"
    if patterns.URGENCY_ACTION_RE.search(text) or patterns.URGENCY_WORDS_RE.search(text):
        return "urgency"
    return "authority"
