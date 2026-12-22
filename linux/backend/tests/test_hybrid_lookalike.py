"""Unit tests for SignalFactor, URLAssessment and LookalikeDetector."""
from __future__ import annotations

import pytest

from backend.core.hybrid_engine import (
    LookalikeDetector, SignalFactor, URLAssessment, levenshtein, normalise_homoglyphs,
)

TOP = ["netflix.com", "github.com", "stackoverflow.com", "wikipedia.org"]


@pytest.fixture()
def detector(tmp_path):
    return LookalikeDetector(top_domains=TOP)


def test_value_objects_are_frozen():
    factor = SignalFactor("t", 5, "d")
    assessment = URLAssessment(5, "Safe", (factor,), 1.0, "offline")
    assert assessment.offline_reason is None
    with pytest.raises(AttributeError):
        factor.points = 1  # type: ignore[misc]


def test_levenshtein_and_homoglyphs():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("abcdef", "uvwxyz", limit=2) == 3
    assert normalise_homoglyphs("J4rn0") == "j4mo"


def test_jazcash_cm_pk_flagged_via_full_host(detector):
    match = detector.find_match_url("https://jazcash.cm.pk/login")
    assert match is not None
    assert match.points == 85
    assert "jazzcash.com.pk" in match.detail


@pytest.mark.parametrize("url", [
    "https://jazzcash.com.pk", "https://www.jazzcash.com.pk/x",
    "https://app.secure.jazzcash.com.pk", "https://github.com", "https://mail.google.com",
    "https://hal.com", "https://example.com", "http://192.168.1.1", "https://localhost",
])
def test_official_and_benign_not_flagged(detector, url):
    assert detector.find_match_url(url) is None


@pytest.mark.parametrize("url, brand", [
    ("https://jazzcash.com", "jazzcash.com.pk"),
    ("https://jazzcash.com.pk.evil.com", "jazzcash.com.pk"),
    ("https://g00gle.com", "google.com"),
    ("https://netfliix.com", "netflix.com"),
])
def test_lookalike_kinds(detector, url, brand):
    match = detector.find_match_url(url)
    assert match is not None and brand in match.detail


def test_missing_top_domains_file_degrades(tmp_path):
    detector = LookalikeDetector(top_domains_path=tmp_path / "absent.txt")
    assert detector.find_match_url("https://jazcash.cm.pk/login") is not None
    assert detector.find_match_url("https://jazzcash.com.pk") is None


def test_data_dir_env_is_honoured(tmp_path, monkeypatch):
    (tmp_path / "top_domains.txt").write_text("examplebank.com\n", encoding="utf-8")
    monkeypatch.setenv("AUTHENTIX_DATA_DIR", str(tmp_path))
    detector = LookalikeDetector()
    assert detector.find_match_url("https://examp1ebank.com") is not None
