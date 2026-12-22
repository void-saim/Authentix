"""Tests for the model blend in URLAnalyzer (task 1.12)."""
import pytest
from hypothesis import given, settings, strategies as st

from backend.core import patterns
from backend.core.url import MODEL_REASON, URLAnalyzer, blend
from backend.core.url_model import UrlModel

OS = patterns.OfficialStatus
MODEL = UrlModel()


class FakeModel:
    def __init__(self, p):
        self.p = p

    def probability(self, url):
        return self.p


class BrokenModel:
    def probability(self, url):
        raise RuntimeError("boom")


SAFE = ["https://www.jazzcash.com.pk/", "https://iris.fbr.gov.pk/"]
BAD = ["http://jazzcash-verify.xyz/login", "https://j4zzcash.com.pk/claim",
       "https://bisp.gov.pk.reward-claim.top/8171"]


@pytest.mark.parametrize("url", SAFE)
def test_official_urls_stay_safe_with_model(url):
    assert URLAnalyzer(model=MODEL).analyze(url).level == "Safe"


@pytest.mark.parametrize("url", BAD)
def test_scam_urls_score_at_least_30_with_model(url):
    assert URLAnalyzer(model=MODEL).analyze(url).score >= 30


def test_trap_url_is_dangerous_with_model():
    r = URLAnalyzer(model=MODEL).analyze("https://bisp.gov.pk.reward-claim.top/8171")
    assert r.level == "Dangerous"


def test_fake_model_adds_reason_and_impact():
    base = URLAnalyzer().analyze("http://secure-pay-demo.xyz/x")
    r = URLAnalyzer(model=FakeModel(0.95)).analyze("http://secure-pay-demo.xyz/x")
    assert r.score > base.score
    assert r.reasons[-1] == MODEL_REASON
    assert len(r.impacts) == len(r.reasons)
    assert r.impacts[-1] == r.score - base.score


def test_no_model_matches_rules_only():
    url = "http://jazzcash-verify.xyz/login"
    assert URLAnalyzer().analyze(url).score == 95
    assert MODEL_REASON not in URLAnalyzer().analyze(url).reasons


def test_low_model_adds_nothing():
    url = "http://secure-pay-demo.xyz/x"
    assert (URLAnalyzer(model=FakeModel(0.6)).analyze(url).score
            == URLAnalyzer().analyze(url).score)


def test_broken_model_never_raises():
    url = "http://secure-pay-demo.xyz/x"
    assert (URLAnalyzer(model=BrokenModel()).analyze(url).score
            == URLAnalyzer().analyze(url).score)


@pytest.mark.parametrize("url", ["https://www.jazzcash.com.pk/",
                                 "https://app.secure.jazzcash.com.pk/"])
def test_official_hosts_get_no_model_points(url):
    r = URLAnalyzer(model=FakeModel(1.0)).analyze(url)
    assert r.score == URLAnalyzer().analyze(url).score
    assert MODEL_REASON not in r.reasons


def test_invalid_url_still_raises_with_model():
    from backend.exceptions import InvalidInputError
    with pytest.raises(InvalidInputError):
        URLAnalyzer(model=MODEL).analyze("")


@settings(max_examples=100, deadline=None)
@given(st.integers(0, 100), st.one_of(st.none(), st.integers(0, 100)),
       st.sampled_from(list(OS)), st.booleans(), st.booleans())
def test_blend_bounds_and_never_lowers(r, m, status, at, look):
    """Feature: authentix-upgrade, Property 11: blend never lowers a rule score."""
    out = blend(r, m, status, at, look)
    assert 0 <= out <= 100
    assert out >= r
    if status is not OS.NOT_OFFICIAL or m is None or m < 70 or m <= r:
        assert out == (max(r, 30) if look and status is OS.NOT_OFFICIAL and m is not None else r)


_URLS = st.sampled_from(SAFE + BAD + [
    "http://192.0.2.10/login", "http://bit.ly/x", "https://example.com/",
    "http://user@verify-demo.xyz/", "https://app.secure.jazzcash.com.pk/"])


@settings(max_examples=50, deadline=None)
@given(_URLS, st.floats(0, 1))
def test_model_never_lowers_score(url, p):
    assert (URLAnalyzer(model=FakeModel(p)).analyze(url).score
            >= URLAnalyzer().analyze(url).score)
