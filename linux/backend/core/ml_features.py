"""Lexical URL features shared by the trainer and the application.

The extractor is stateless and picklable. It uses the offline tldextract
instance from ``patterns`` so it never downloads a public-suffix list.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from backend.core import patterns

FEATURE_NAMES = (
    "url_length", "hostname_length", "path_length", "digit_ratio",
    "vowel_ratio", "host_entropy", "path_entropy", "subdomain_depth",
    "hyphen_count", "symbol_count", "is_ipv4", "is_punycode",
    "suspicious_tld", "is_https",
)

SUSPICIOUS_TLDS = (".cm", ".xyz", ".top", ".click", ".loan", ".buzz", ".tk",
                   ".ml", ".ga", ".cf", ".gq", ".work", ".vip", ".icu", ".cam")

_VOWELS = frozenset("aeiou")
_SYMBOLS = frozenset("@?=%")


def _entropy(text: str) -> float:
    """Shannon entropy in bits; 0.0 for an empty string."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total)
                for n in Counter(text).values())


def _is_ipv4(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        return False


def _extract_one(url: str) -> list[float]:
    """Return the 14 lexical features for one URL string."""
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    try:
        host = (parts.hostname or "").rstrip(".").casefold()
    except ValueError:
        host = ""
    path = parts.path or ""

    length = len(raw)
    letters = [c for c in raw.casefold() if c.isalpha()]
    digits = sum(c.isdigit() for c in raw)
    digit_ratio = digits / length if length else 0.0
    vowel_ratio = (sum(c in _VOWELS for c in letters) / len(letters)
                   if letters else 0.0)

    ext = patterns.EXTRACTOR(host) if host else None
    subdomain = ext.subdomain if ext else ""
    subdomain_depth = len(subdomain.split(".")) if subdomain else 0
    registrable = (ext.top_domain_under_public_suffix if ext else "") or host
    hyphens = registrable.count("-")

    symbols = sum(c in _SYMBOLS for c in raw)
    ipv4 = _is_ipv4(host)
    punycode = any(label.startswith("xn--") for label in host.split("."))
    suspicious = host.endswith(SUSPICIOUS_TLDS)

    row = [
        float(length), float(len(host)), float(len(path)),
        float(digit_ratio), float(vowel_ratio),
        _entropy(host), _entropy(path),
        float(subdomain_depth), float(hyphens), float(symbols),
        float(ipv4), float(punycode), float(suspicious),
        float(scheme == "https"),
    ]
    return [v if math.isfinite(v) else 0.0 for v in row]


class URLLexicalExtractor(BaseEstimator, TransformerMixin):
    """Turns a list of URL strings into a (n, 14) float64 matrix."""

    def fit(self, X, y=None):
        return self

    def transform(self, X) -> np.ndarray:
        rows = [self._row(u) for u in X]
        if not rows:
            return np.zeros((0, len(FEATURE_NAMES)), dtype=np.float64)
        return np.array(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.array(FEATURE_NAMES)

    @staticmethod
    def _row(url: object) -> list[float]:
        try:
            return _extract_one(str(url) if url is not None else "")
        except Exception:
            return [0.0] * len(FEATURE_NAMES)
