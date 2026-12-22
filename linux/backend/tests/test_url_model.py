"""Tests for the network-free URL feature extractor (task 1.8)."""
from __future__ import annotations

import math

from hypothesis import given, settings
from hypothesis import strategies as st

from backend.core.url_model import FEATURE_NAMES, extract_features
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)


def _vec(url: str) -> dict[str, float]:
    features = extract_features(url)
    assert features is not None
    return dict(zip(FEATURE_NAMES, features))


def test_feature_names_fixed_and_unique() -> None:
    assert len(FEATURE_NAMES) == 19
    assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)
    for name in ("official_verified", "official_unlisted", "brand_lookalike",
                 "subdomain_trap", "lure_token_ratio", "is_ip", "has_at",
                 "shortener", "suspicious_tld", "explicit_http", "https",
                 "subdomain_labels", "punycode", "digit_ratio",
                 "hyphen_count", "host_length", "path_depth", "has_query"):
        assert name in FEATURE_NAMES


def test_official_url_features() -> None:
    v = _vec("https://www.jazzcash.com.pk/")
    assert v["official_verified"] == 1.0
    assert v["https"] == 1.0
    assert v["brand_lookalike"] == 0.0


def test_scam_url_features() -> None:
    v = _vec("http://jazzcash-verify.xyz/login?a=1")
    assert v["brand_lookalike"] == 1.0
    assert v["explicit_http"] == 1.0
    assert v["lure_token_ratio"] > 0
    assert v["has_query"] == 1.0
    assert v["hyphen_count"] > 0


def test_trap_and_unlisted() -> None:
    assert _vec("https://bisp.gov.pk.reward-claim.top/8171")["subdomain_trap"] == 1.0
    assert _vec("https://app.secure.jazzcash.com.pk")["official_unlisted"] == 1.0


def test_invalid_urls_give_none() -> None:
    for bad in ("", "   ", "ftp://example.com", "javascript:alert(1)", "http://"):
        assert extract_features(bad) is None


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=200))
def test_property_7_total_bounded_offline(text: str) -> None:
    """Feature: authentix-upgrade, Property 7: Feature extraction is total, bounded and offline.

    **Validates: Requirements 6.1, 6.2, 6.3**
    """
    first = extract_features(text)
    assert first == extract_features(text)
    if first is not None:
        assert len(first) == len(FEATURE_NAMES)
        assert all(math.isfinite(x) and 0.0 <= x <= 1.0 for x in first)


# ---- Task 1.9: logistic model, seed data, bundled weights -----------------

from backend.core import url_model as um  # noqa: E402
from backend.storage.threat_db import SEED_DOMAINS  # noqa: E402

OFFICIAL_SAMPLES = (
    "https://www.jazzcash.com.pk/",
    "https://iris.fbr.gov.pk/",
    "https://www.hbl.com/",
)
SCAM_SAMPLES = (
    "http://jazzcash-verify.xyz/login",
    "https://j4zzcash.com.pk/claim",
    "https://bisp.gov.pk.reward-claim.top/8171",
)


def test_bundle_classifies_seed_set_at_95_percent() -> None:
    model = um.UrlModel()
    hits = 0
    for url, is_scam in um.SEED_EXAMPLES:
        assert um.extract_features(url) is not None
        if (model.probability(url) >= 0.5) == is_scam:
            hits += 1
    assert hits / len(um.SEED_EXAMPLES) >= 0.95


def test_official_low_and_lookalike_high() -> None:
    model = um.UrlModel()
    for url in OFFICIAL_SAMPLES:
        assert model.probability(url) < 0.2
    for url in SCAM_SAMPLES:
        assert model.probability(url) > 0.8
    assert model.probability("not a url ::") == 0.0


def test_train_reproduces_bundled_weights() -> None:
    trained = um.train()
    assert abs(trained.bias - um.BUNDLED_WEIGHTS.bias) < 1e-9
    assert set(trained.weights) == set(um.FEATURE_NAMES)
    for name in um.FEATURE_NAMES:
        assert abs(trained.weights[name] - um.BUNDLED_WEIGHTS.weights[name]) < 1e-9


def test_seed_hosts_not_in_threat_db_seed_domains() -> None:
    from urllib.parse import urlsplit
    bad = {d.lower() for d in SEED_DOMAINS}
    for url, _ in um.SEED_EXAMPLES:
        host = (urlsplit(url).hostname or "").lower()
        assert host not in bad


@settings(max_examples=100, deadline=None)
@given(st.integers(min_value=1, max_value=3))
def test_property_8_training_is_deterministic(runs: int) -> None:
    """Feature: authentix-upgrade, Property 8: Training is deterministic.

    **Validates: Requirements 7.1, 7.2**
    """
    first = um.train()
    for _ in range(runs):
        again = um.train()
        assert again.bias == first.bias
        assert again.weights == first.weights
