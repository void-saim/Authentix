"""Official-host verification in URLAnalyzer (offline)."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from backend.core import patterns
from backend.core.patterns import OfficialStatus
from backend.core.url import URLAnalyzer, UrlFacts
from backend.tests.netguard import block_network  # noqa: F401

ANALYZER = URLAnalyzer()


def test_www_jazzcash_is_safe_zero():
    r = ANALYZER.analyze("https://www.jazzcash.com.pk/")
    assert r.score == 0 and r.level == "Safe"


def test_iris_fbr_is_safe():
    assert ANALYZER.analyze("https://iris.fbr.gov.pk").level == "Safe"


def test_unlisted_official_subdomain_has_no_lookalike_reason():
    r = ANALYZER.analyze("https://app.secure.jazzcash.com.pk/login")
    assert r.score == 0
    assert not any("imitates" in x for x in r.reasons)
    facts = ANALYZER.describe("https://app.secure.jazzcash.com.pk/login")
    assert facts.status is OfficialStatus.OFFICIAL_UNLISTED
    assert facts.lookalike_brand is None


def test_describe_facts():
    f = ANALYZER.describe("http://jazzcash-verify.xyz/login")
    assert isinstance(f, UrlFacts)
    assert f.status is OfficialStatus.NOT_OFFICIAL
    assert f.lookalike_brand == "jazzcash"
    assert f.registered_domain == "jazzcash-verify.xyz"
    assert f.step_a_score == ANALYZER.analyze("http://jazzcash-verify.xyz/login").score
    assert ANALYZER.describe("http://1.2.3.4/x").is_ip


_verified = st.sampled_from(sorted(patterns.VERIFIED_HOSTS))
_path = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789/-_", max_size=30)


# Feature: authentix-upgrade, Property 1: Verified official hosts are Safe offline
@settings(max_examples=100, deadline=None)
@given(host=_verified, scheme=st.sampled_from(["http", "https"]), path=_path)
def test_property_verified_hosts_safe(host, scheme, path):
    """**Validates: Requirements 1.3, 2.1, 2.2, 2.3, 2.4**"""
    url = f"{scheme}://{host}/{path}"
    r = ANALYZER.analyze(url)
    assert r.level == "Safe" and r.score <= 29
    assert ANALYZER.describe(url).status is OfficialStatus.VERIFIED
