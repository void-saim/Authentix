"""Brand impersonation on unofficial domains (leetspeak, hyphens, traps)."""
from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from backend.core import patterns
from backend.core.url import URLAnalyzer
from backend.tests.netguard import block_network  # noqa: F401

ANALYZER = URLAnalyzer()
TRAP_REASON = "The address contains an official domain name inside a different domain."
BRAND_POINTS = 40


def _lookalike_reasons(url: str) -> list[str]:
    return [r for r in ANALYZER.analyze(url).reasons
            if r.startswith("The domain imitates") or r == TRAP_REASON]


@pytest.mark.parametrize(
    "url",
    [
        "http://jazzcash-verify.xyz",
        "https://bisp-8171-portal.com",
        "https://j4zzcash.com.pk/claim",
        "https://bisp.gov.pk.reward-claim.top/8171",
        "https://hb1.example.net",
        "https://ea5ypaisa.net",
        "https://nayapay-7.example.org",
    ],
)
def test_impersonation_adds_brand_points(url):
    report = ANALYZER.analyze(url)
    assert _lookalike_reasons(url)
    assert report.score >= BRAND_POINTS
    assert report.level != "Safe"


def test_j4zzcash_exact_brand_reason():
    assert _lookalike_reasons("https://j4zzcash.com.pk/claim") == [
        "The domain imitates JazzCash but is not an official domain."
    ]


def test_trap_reason_and_points():
    r = ANALYZER.analyze("https://bisp.gov.pk.reward-claim.top/8171")
    assert TRAP_REASON in r.reasons
    assert sum(1 for x in r.reasons if x == TRAP_REASON
               or x.startswith("The domain imitates")) == 1
    assert ANALYZER.describe("https://bisp.gov.pk.reward-claim.top/").registered_domain \
        == "reward-claim.top"


@pytest.mark.parametrize("url", ["https://www.jazzcash.com.pk/", "https://iris.fbr.gov.pk/",
                                 "https://app.secure.bisp.gov.pk/"])
def test_official_hosts_never_trap_or_lookalike(url):
    assert not _lookalike_reasons(url)


@pytest.mark.parametrize("host", ["hbll.com", "publication.com", "fbrics.com", "ubly.com"])
def test_short_brands_inside_larger_words_clean(host):
    assert not _lookalike_reasons("https://" + host)


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://192.168.4.5/", 30 + 15),     # digits in IP never reach brand test
        ("https://a5.b7.example.xyz/", 20),   # 5/7 do not touch TLD rule
        ("https://xn--45-5a.com/", 15),       # punycode untouched
        ("https://s5.t7.a4.b4.example.com/", 15),  # subdomain count only
    ],
)
def test_leetspeak_never_affects_other_rules(url, expected):
    assert ANALYZER.analyze(url).score == expected


_LEET = {"o": "0", "e": "3", "a": "4", "s": "5", "t": "7", "l": "1", "i": "1"}
_brand = st.sampled_from(patterns.BRANDS)
_evil = st.sampled_from(["reward-claim.top", "example.org", "foo-bar.net", "scam-site.xyz"])


@st.composite
def _leet_spelling(draw):
    brand = draw(_brand)
    chars = [(_LEET[c] if c in _LEET and draw(st.booleans()) else c) for c in brand]
    return brand, "".join(chars)


# Feature: authentix-upgrade, Property 3: Impersonation on unofficial domains is never Safe
@settings(max_examples=100, deadline=None)
@given(spec=_leet_spelling(), form=st.sampled_from(["{b}-verify.xyz", "{b}.example-site.net",
                                                    "login-{b}-portal.com"]))
def test_property_leet_and_hyphen_forms_flagged(spec, form):
    """**Validates: Requirements 3.1, 3.2, 3.4, 8.4**"""
    _brand_key, spelled = spec
    r = ANALYZER.analyze("https://" + form.format(b=spelled))
    assert r.score >= 30
    assert _lookalike_reasons("https://" + form.format(b=spelled))


# Feature: authentix-upgrade, Property 3: Impersonation on unofficial domains is never Safe
@settings(max_examples=100, deadline=None)
@given(domain=st.sampled_from(patterns.OFFICIAL_DOMAINS), evil=_evil,
       scheme=st.sampled_from(["http", "https"]))
def test_property_subdomain_trap_flagged(domain, evil, scheme):
    """**Validates: Requirements 3.1, 3.2, 3.4, 8.4**"""
    r = ANALYZER.analyze(f"{scheme}://{domain}.{evil}/x")
    assert r.score >= 40 and TRAP_REASON in r.reasons
