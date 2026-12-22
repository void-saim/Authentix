"""Lure-keyword rule and per-rule impacts of URLAnalyzer (task 1.5)."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.core import patterns
from backend.core.url import LURE_KEYWORDS, URLAnalyzer

KEYWORDS = sorted(LURE_KEYWORDS)
LISTED = {"www", "iris"}
ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"

analyzer = URLAnalyzer()


def _lure_reasons(report) -> list[str]:
    return [r for r in report.reasons if "scam links" in r]


@settings(max_examples=100, deadline=None)
@given(
    kws=st.lists(st.sampled_from(KEYWORDS), min_size=1, max_size=4),
    in_host=st.booleans(),
    scheme=st.sampled_from(["https", "http"]),
)
def test_lure_rule_adds_exactly_20_once(kws, in_host, scheme):
    """Feature: authentix-upgrade, Property 4: The lure rule adds exactly 20 points once

    **Validates: Requirements 4.1, 4.3**
    """
    base = analyzer.analyze(f"{scheme}://plainsite.com/page")
    if in_host:
        url = f"{scheme}://{'-'.join(kws)}.plainsite.com/page"
    else:
        url = f"{scheme}://plainsite.com/{'/'.join(kws)}/page"
    report = analyzer.analyze(url)
    assert len(_lure_reasons(report)) == 1
    assert report.score == base.score + 20


@settings(max_examples=100, deadline=None)
@given(
    domain=st.sampled_from(patterns.OFFICIAL_DOMAINS),
    label=st.text(alphabet=ALNUM, min_size=1, max_size=10).filter(
        lambda s: s[0].isalpha() and s not in LISTED),
    kws=st.lists(st.sampled_from(KEYWORDS), min_size=1, max_size=3),
)
def test_unlisted_official_host_no_lookalike_no_lure(domain, label, kws):
    """Feature: authentix-upgrade, Property 2: Unlisted official hosts get no lookalike and no lure points

    **Validates: Requirements 2.4, 4.2**
    """
    host = f"{label}.{domain}"
    lured = analyzer.analyze(f"https://{host}/{'/'.join(kws)}")
    neutral = analyzer.analyze(f"https://{host}/page")
    assert not any("imitates" in r or "inside a different" in r for r in lured.reasons)
    assert _lure_reasons(lured) == []
    assert lured.score == neutral.score


@pytest.mark.parametrize("url", [
    "https://plainsite.com/claimant",
    "https://plainsite.com/l0gin",
    "https://plainsite.com/updated",
    "https://claimant.plainsite.com/",
])
def test_non_whole_tokens_do_not_match(url):
    assert _lure_reasons(analyzer.analyze(url)) == []


def test_ip_host_checks_path():
    report = analyzer.analyze("https://192.168.1.1/login")
    assert len(_lure_reasons(report)) == 1
    assert report.score == 30 + 20
    assert _lure_reasons(analyzer.analyze("https://192.168.1.1/home")) == []


def test_lure_is_case_insensitive_and_scheme_less():
    assert len(_lure_reasons(analyzer.analyze("plainsite.com/LOGIN"))) == 1


def test_official_domain_never_lured():
    assert analyzer.analyze("https://www.jazzcash.com.pk/login").score == 0


def test_impacts_match_fired_rules():
    report = analyzer.analyze("http://jazzcash-verify.xyz/login")
    assert report.score == 95
    assert sorted(report.impacts) == [15, 20, 20, 40]
    assert len(report.impacts) == len(report.reasons)
    assert "impacts" in report.to_dict()
    assert report.impacts[0] == 40  # lookalike reason comes first


def test_clean_url_has_empty_impacts():
    report = analyzer.analyze("https://www.jazzcash.com.pk/")
    assert report.reasons == [] and report.impacts == []
