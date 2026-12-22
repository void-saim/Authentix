"""Tests for URLAnalyzer. Offline, headless, no real user data directory."""
from __future__ import annotations

import pytest

from backend.core import patterns
from backend.core.url import MAX_URL_LENGTH, URLAnalyzer
from backend.exceptions import DatabaseError, InvalidInputError


@pytest.fixture
def analyzer() -> URLAnalyzer:
    return URLAnalyzer()


def score(analyzer: URLAnalyzer, url: str) -> int:
    return analyzer.analyze(url).score


# ---------------------------------------------------------------- examples


def test_official_url_is_safe(analyzer):
    report = analyzer.analyze("https://www.jazzcash.com.pk")
    assert report.score == 0
    assert report.level == "Safe"
    assert report.reasons == []


def test_lookalike_url_is_dangerous(analyzer):
    report = analyzer.analyze("http://jazzcash-verify.xyz/login")
    assert report.score == 95  # brand 40 + TLD 20 + http 15 + lure 20
    assert report.level == "Dangerous"
    assert any("JazzCash" in r for r in report.reasons)


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        None,
        123,
        "a" * (MAX_URL_LENGTH + 1),
        "http://[::1",
    ],
)
def test_invalid_input_raises(analyzer, bad):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(bad)


def test_max_length_url_is_accepted(analyzer):
    url = "example.com/" + "a" * (MAX_URL_LENGTH - len("example.com/"))
    assert analyzer.analyze(url).score == 0


# ---------------------------------------------------------- individual rules


@pytest.mark.parametrize(
    "url, points",
    [
        ("jazzcash-verify.com", 60),  # brand 40 + lure 20
        ("192.168.1.1", 30),
        ("https://user@example.com", 20),
        ("bit.ly/abc", 20),
        ("http://example.com", 15),
        ("a.b.c.d.example.com", 15),
        ("xn--80ak6aa92e.com", 15),
    ],
)
def test_each_rule_exact_points(analyzer, url, points):
    assert score(analyzer, url) == points


@pytest.mark.parametrize("tld", patterns.SUSPICIOUS_TLDS)
def test_each_suspicious_tld_scores_20(analyzer, tld):
    assert score(analyzer, f"https://example{tld}") == 20


@pytest.mark.parametrize(
    "host, points",
    [("a.b.c.example.com", 0), ("a.b.example.com", 0), ("a.b.c.d.example.com", 15)],
)
def test_subdomain_boundary_three_vs_four(analyzer, host, points):
    assert score(analyzer, host) == points


def test_known_bad_receives_full_host_and_scores_60():
    seen: list[str] = []

    def is_bad(host: str) -> bool:
        seen.append(host)
        return host == "evil.sub.example"

    analyzer = URLAnalyzer(is_bad)
    assert analyzer.analyze("https://evil.sub.example/path?x=1").score == 60
    assert seen == ["evil.sub.example"]


def test_known_bad_false_adds_nothing():
    assert URLAnalyzer(lambda host: False).analyze("example.com").score == 0


def test_known_bad_database_error_is_treated_as_not_bad(monkeypatch):
    logged: list[str] = []
    monkeypatch.setattr(
        "backend.core.url.log_unexpected", lambda exc, ctx=None: logged.append(type(exc).__name__)
    )

    def broken(host: str) -> bool:
        raise DatabaseError()

    assert URLAnalyzer(broken).analyze("example.com").score == 0
    assert logged == ["DatabaseError"]


def test_score_is_capped_at_100():
    analyzer = URLAnalyzer(lambda host: True)
    report = analyzer.analyze("http://user@192.168.1.1/x")  # 30+20+15+60 = 125
    assert report.score == 100
    assert report.level == "Dangerous"


def test_userinfo_trick_uses_real_host(analyzer):
    report = analyzer.analyze("https://jazzcash.com.pk@evil.xyz")
    assert report.score == 40  # "@" 20 + TLD 20, no brand rule
    assert any('"@"' in r for r in report.reasons)
    assert not any("imitates" in r for r in report.reasons)
    assert URLAnalyzer.extract_host("https://jazzcash.com.pk@evil.xyz") == "evil.xyz"


# ------------------------------------------------------------------ brands


@pytest.mark.parametrize("official", patterns.OFFICIAL_DOMAINS)
@pytest.mark.parametrize("prefix", ["", "www.", "app.secure."])
def test_official_domains_and_subdomains_not_flagged(analyzer, official, prefix):
    assert len(patterns.OFFICIAL_DOMAINS) == 9
    assert score(analyzer, f"https://{prefix}{official}/login") == 0


@pytest.mark.parametrize(
    "host, brand",
    [
        ("m3ezan.com", "Meezan"),      # 3 -> e
        ("rneezan.com", "Meezan"),     # rn -> m
        ("b1sp.com", "BISP"),          # 1 -> i
        ("ub1-login.com", "UBL"),      # 1 -> l (short brand, hyphen token)
        ("hb1.com", "HBL"),            # 1 -> l (short brand, whole label)
        ("jazzcash0.com", "JazzCash"), # 0 -> o cannot create a brand; raw match
    ],
)
def test_leetspeak_substitutions_flag_brand(analyzer, host, brand):
    report = analyzer.analyze(host)
    # ub1-login.com also carries the lure token "login" (+20).
    assert report.score == (60 if host == "ub1-login.com" else 40)
    assert any(brand in r for r in report.reasons)


@pytest.mark.parametrize("host", ["hbl-login.com", "login-hbl.com", "www.hbl.example.com", "fbr-refund.net"])
def test_short_brand_as_label_or_token_is_flagged(analyzer, host):
    # hbl-login.com and login-hbl.com also carry the lure token "login" (+20).
    assert score(analyzer, host) == (60 if "login" in host else 40)


@pytest.mark.parametrize("host", ["hbll.com", "publication.com", "fbrics.com", "ubly.com"])
def test_short_brand_inside_larger_word_not_flagged(analyzer, host):
    assert score(analyzer, host) == 0


# --------------------------------------------------------------- properties


@pytest.mark.parametrize(
    "host, expected",
    [
        ("1e0.xyz", 20),                          # digits, only TLD rule
        ("a3.b1.c0.d-rn.example.tk", 35),         # 4 subdomain labels 15 + tk 20
        ("xn--rn3-0.com", 15),                    # punycode only
        ("192.168.0.1", 30),                      # IP: digits never reach brand test
        ("rn.example.com", 0),                    # "rn" alone changes nothing
    ],
)
def test_property_4_leetspeak_only_affects_brand_rule(analyzer, host, expected):
    """**Validates: Requirements 3.11**"""
    report = analyzer.analyze(host)
    assert report.score == expected
    assert not any("imitates" in r for r in report.reasons)


@pytest.mark.parametrize("official", patterns.OFFICIAL_DOMAINS)
def test_property_4_normalization_never_makes_official_a_lookalike(analyzer, official):
    """**Validates: Requirements 3.11**"""
    for variant in (official, "www." + official):
        assert not any("imitates" in r for r in analyzer.analyze(variant).reasons)


@pytest.mark.parametrize("host", ["m3ezan.com", "rneezan.com", "b1sp.com"])
def test_property_4_leetspeak_brand_adds_exactly_brand_points(analyzer, host):
    """**Validates: Requirements 3.11**"""
    assert score(analyzer, host) == 40
    assert score(analyzer, host + ".xyz") == 60  # other rules add independently


@pytest.mark.parametrize(
    "rest", ["example.com", "example.xyz", "jazzcash-verify.com", "www.example.com/a?b=1"]
)
def test_property_7_schemeless_not_penalized_for_http(analyzer, rest):
    """**Validates: Requirements 3.6, 3.7**"""
    bare = analyzer.analyze(rest)
    https = analyzer.analyze("https://" + rest)
    http = analyzer.analyze("http://" + rest)
    assert bare.score == https.score
    assert http.score == bare.score + 15
    assert not any("HTTPS" in r for r in bare.reasons)
    assert not any("HTTPS" in r for r in https.reasons)
    assert any("HTTPS" in r for r in http.reasons)


# ------------------------------------------- review fixes: bug conditions C1, C2
# Exploration tests for bugfix.md 1.1-1.3 (design.md Properties 1 and 2).

import random  # noqa: E402

FIXED_MESSAGE = "Enter a valid URL up to 2048 characters."
BRAND_JAZZCASH = "The domain imitates JazzCash but is not an official domain."
BRAND_EASYPAISA = "The domain imitates Easypaisa but is not an official domain."
NO_HTTPS = "The link does not use HTTPS, so the connection is not encrypted."
PUNYCODE = "The host uses punycode, which may disguise lookalike characters."
CYR_A = "\u0430"  # Cyrillic small a

# Confusable Cyrillic/Greek letters per Latin letter (test-side copy, design.md).
_TEST_CONFUSABLES = {
    "a": ["\u0430", "\u03b1"], "e": ["\u0435", "\u03b5"], "o": ["\u043e", "\u03bf"],
    "p": ["\u0440", "\u03c1"], "c": ["\u0441"], "y": ["\u0443"], "x": ["\u0445"],
    "i": ["\u0456", "\u03b9"], "j": ["\u0458"], "s": ["\u0455"], "d": ["\u0501"],
    "h": ["\u04bb"], "k": ["\u043a", "\u03ba"], "v": ["\u03bd"], "t": ["\u03c4"],
    "u": ["\u03c5"],
}


@pytest.mark.parametrize(
    "text",
    ["hello world", "just some text", "localhost", "localhost:8080", "exa mple.com",
     "-bad.com", "a..b.com", "example.123", "a" * 64 + ".com"],
)
def test_non_hostname_input_is_invalid(analyzer, text):
    with pytest.raises(InvalidInputError) as info:
        analyzer.analyze(text)
    assert info.value.user_message == FIXED_MESSAGE


@pytest.mark.parametrize(
    "text",
    ["javascript:alert(1)", "JavaScript:alert(1)", "ftp://example.com",
     "mailto:a@example.com", "data:text/html,hi", "http:example.com"],
)
def test_non_http_scheme_is_invalid(analyzer, text):
    URLAnalyzer.extract_host(text)  # must never raise
    with pytest.raises(InvalidInputError) as info:
        analyzer.analyze(text)
    assert info.value.user_message == FIXED_MESSAGE


def test_extract_host_none_for_javascript_scheme():
    assert URLAnalyzer.extract_host("javascript:alert(1)") is None


def _invalid_inputs(seed: int) -> list[str]:
    rng = random.Random(seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    bad_chars = "_!~*$ '()+,;="

    def word(n: int) -> str:
        return "".join(rng.choice(letters) for _ in range(n))

    w = word(rng.randint(2, 8))
    pos = rng.randint(0, len(w))
    with_bad = w[:pos] + rng.choice(bad_chars) + w[pos:]
    scheme = rng.choice(["ftp", "file", "ssh", "gopher", "ws", "irc"])
    return [
        f"{with_bad}.{word(3)}",                       # char outside [a-z0-9.-]
        word(rng.randint(1, 12)),                      # single label
        f"{word(rng.randint(64, 80))}.{word(3)}",      # over-long label
        f"{scheme}://{word(5)}.{word(3)}/",            # explicit non-http scheme
    ]


@pytest.mark.parametrize("seed", range(10))
def test_property_invalid_hosts_raise_fixed_message(analyzer, seed):
    """Property 1: non-website URL text is rejected.

    **Validates: Requirements 2.1, 2.2**
    """
    accepted = []
    for text in _invalid_inputs(seed):
        URLAnalyzer.extract_host(text)  # never raises
        try:
            analyzer.analyze(text)
        except InvalidInputError as exc:
            assert exc.user_message == FIXED_MESSAGE
        else:
            accepted.append(text)
    assert accepted == []


def test_cyrillic_lookalike_scores_70(analyzer):
    report = analyzer.analyze(f"http://j{CYR_A}zzcash.com")
    assert report.score == 70
    assert report.level == "Dangerous"
    assert BRAND_JAZZCASH in report.reasons
    assert NO_HTTPS in report.reasons
    assert PUNYCODE in report.reasons


def test_cyrillic_official_lookalike_scores_55(analyzer):
    report = analyzer.analyze(f"https://j{CYR_A}zzcash.com.pk")
    assert report.score == 55
    assert BRAND_JAZZCASH in report.reasons
    assert PUNYCODE in report.reasons


def test_greek_lookalike_easypaisa(analyzer):
    # "easypaisa" has no "o", so Greek alpha is used for the Greek variant.
    report = analyzer.analyze("https://e\u03b1syp\u03b1is\u03b1-login.com")
    assert BRAND_EASYPAISA in report.reasons
    assert PUNYCODE in report.reasons


def test_unencodable_unicode_host_is_invalid(analyzer):
    with pytest.raises(InvalidInputError) as info:
        analyzer.analyze("http://" + CYR_A * 64 + ".com")
    assert info.value.user_message == FIXED_MESSAGE


def _confusable_brand(rng: random.Random, brand: str) -> str:
    positions = [i for i, ch in enumerate(brand) if ch in _TEST_CONFUSABLES]
    chosen = rng.sample(positions, rng.randint(1, len(positions)))
    chars = list(brand)
    for i in chosen:
        chars[i] = rng.choice(_TEST_CONFUSABLES[chars[i]])
    return "".join(chars)


@pytest.mark.parametrize("seed", range(12))
def test_property_confusable_brands_flagged(analyzer, seed):
    """Property 2: Unicode hosts are punycode-scored and brand-tested.

    **Validates: Requirements 2.3**
    """
    rng = random.Random(seed)
    brands = [b for b in patterns.BRANDS if any(c in _TEST_CONFUSABLES for c in b)]
    brand = rng.choice(brands)
    host = _confusable_brand(rng, brand)
    url = rng.choice(["http://", "https://", ""]) + f"{host}-secure.com/login"
    report = analyzer.analyze(url)
    assert any(r.startswith("The domain imitates") for r in report.reasons), url
    assert PUNYCODE in report.reasons, url


# ------------------------------------------- review fixes: preservation (3.1-3.3)
# Observation-first preservation tests (design.md Property 9, URL part).
# The oracle below is a frozen copy of the UNFIXED _split_host/_parse logic and
# rule table, so later fixes are compared against the original behaviour.

import ipaddress as _ipaddress  # noqa: E402
import re as _re  # noqa: E402
from urllib.parse import urlsplit as _urlsplit  # noqa: E402

from backend.core.report import RiskReport  # noqa: E402

_FROZEN_SCHEME_RE = _re.compile(r"^[a-z][a-z0-9+.\-]*://", _re.IGNORECASE)
_FROZEN_BRAND_DISPLAY = {
    "easypaisa": "Easypaisa", "jazzcash": "JazzCash", "hbl": "HBL",
    "nadra": "NADRA", "bisp": "BISP", "fbr": "FBR", "meezan": "Meezan",
    "ubl": "UBL", "nayapay": "NayaPay",
}


def _frozen_under(host, domain):
    return host == domain or host.endswith("." + domain)


def _frozen_lookalike(host):
    if any(_frozen_under(host, o) for o in patterns.OFFICIAL_DOMAINS):
        return None
    base = host.replace("0", "o").replace("3", "e").replace("rn", "m")
    candidates = {host, base.replace("1", "l"), base.replace("1", "i")}
    for brand in patterns.BRANDS:
        for c in candidates:
            if brand in patterns.SHORT_BRANDS:
                tokens = [t for label in c.split(".") for t in label.split("-")]
                if brand in tokens:
                    return brand
            elif brand in c:
                return brand
    return None


def _frozen_oracle(text, is_known_bad):
    """Unfixed URLAnalyzer behaviour: (RiskReport, host passed to is_known_bad)."""
    text = text.strip()
    explicit = _FROZEN_SCHEME_RE.match(text) is not None
    parts = _urlsplit(text if explicit else "//" + text)
    host = (parts.hostname or "").rstrip(".").lower()
    explicit_http = explicit and parts.scheme.lower() == "http"
    assert host
    try:
        _ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    brand = None if is_ip else _frozen_lookalike(host)
    known_bad = bool(is_known_bad(host))
    subdomain = "" if is_ip else patterns.EXTRACTOR(host).subdomain
    rules = [
        (40, f"The domain imitates {_FROZEN_BRAND_DISPLAY.get(brand or '', 'a known brand')}"
             " but is not an official domain.", brand is not None),
        (30, "The address uses a raw IP number instead of a domain name.", is_ip),
        (20, 'The URL contains an "@", which can hide the real destination.', "@" in text),
        (20, "The link uses a URL shortener, so its destination is hidden.",
         any(_frozen_under(host, s) for s in patterns.URL_SHORTENERS)),
        (20, "The domain ends in an extension often used by throwaway scam sites.",
         host.endswith(patterns.SUSPICIOUS_TLDS)),
        (15, "The link does not use HTTPS, so the connection is not encrypted.", explicit_http),
        (15, "The host has many subdomain parts, which may be used to mislead.",
         bool(subdomain) and len(subdomain.split(".")) > 3),
        (15, "The host uses punycode, which may disguise lookalike characters.",
         any(label.startswith("xn--") for label in host.split("."))),
        (60, "The domain appears in the local list of known bad domains.", known_bad),
    ]
    total = sum(p for p, _r, hit in rules if hit)
    return RiskReport(min(100, total), [r for _p, r, hit in rules if hit]), host


_LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
_EDGE_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"
_TLDS = ["com", "pk", "net", "org", "io", "info", "xyz", "tk", "example", "co"]


def _valid_label(rng):
    n = rng.randint(1, 20)
    if n == 1:
        return rng.choice(_EDGE_CHARS)
    middle = "".join(rng.choice(_LABEL_CHARS) for _ in range(n - 2))
    return rng.choice(_EDGE_CHARS) + middle + rng.choice(_EDGE_CHARS)


def _valid_ascii_host(rng):
    labels = [_valid_label(rng) for _ in range(rng.randint(1, 4))]
    if rng.random() < 0.3:  # exercise the brand and leetspeak rules
        brand = rng.choice(list(patterns.BRANDS))
        labels[rng.randrange(len(labels))] = rng.choice(
            [brand, brand + "-login", "secure-" + brand, brand.replace("e", "3")]
        )
    if rng.random() < 0.15:  # exercise the official-domain path
        return ".".join(labels[:2]) + "." + rng.choice(patterns.OFFICIAL_DOMAINS)
    if rng.random() < 0.1:  # exercise the shortener rule
        return rng.choice(patterns.URL_SHORTENERS)
    return ".".join(labels) + "." + rng.choice(_TLDS)


def _valid_ascii_url(rng):
    host = _valid_ascii_host(rng)
    scheme = rng.choice(["", "http://", "https://"])
    userinfo = rng.choice(["", "", "user@", "a.b@"]) if scheme else ""
    port = rng.choice(["", "", f":{rng.randint(1, 65535)}"])
    path = rng.choice(["", "/", "/login", "/a/b?x=1", "/p#frag"])
    return f"{scheme}{userinfo}{host}{port}{path}"


_FIXED_VALID_URLS = [
    "192.168.1.1", "http://10.0.0.1:8080/x", "https://8.8.8.8/", "http://[::1]/",
    "https://[2001:db8::1]:443/a", "xn--80ak6aa92e.com", "xn--rn3-0.com",
    "https://xn--jzzcash-2fg.com/login", "example.com:8080/x", "https://user@example.com",
    "https://www.jazzcash.com.pk", "http://jazzcash-verify.xyz/login", "bit.ly/abc",
]


_ORACLE_LURE_TOKENS = frozenset(
    {"login", "verify", "verification", "claim", "reward", "prize",
     "8171", "cnic", "blocked", "update"}
)
_ORACLE_LURE_REASON = (
    "The address contains a word often used in scam links, "
    "such as login, verify, claim or prize."
)


def _oracle_has_lure(url, host):
    """Own copy of the lure check (task 1.5): whole token in host or path."""
    if any(host == d or host.endswith("." + d) for d in patterns.OFFICIAL_DOMAINS):
        return False
    text = url.strip()
    explicit = _FROZEN_SCHEME_RE.match(text) is not None
    path = _urlsplit(text if explicit else "//" + text).path
    try:
        _ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    tokens = _re.split(r"[^a-z0-9]+", (path if is_ip else host + "/" + path).casefold())
    return any(t in _ORACLE_LURE_TOKENS for t in tokens)


def _check_against_oracle(url):
    seen_new, seen_old = [], []
    new = URLAnalyzer(lambda h: seen_new.append(h) or h.endswith(".tk")).analyze(url)
    old, host = _frozen_oracle(url, lambda h: seen_old.append(h) or h.endswith(".tk"))
    if _oracle_has_lure(url, host):
        # Task 1.5: lure rule adds +20 (capped at 100) and one trailing reason.
        expected = (min(100, old.score + 20), old.reasons + [_ORACLE_LURE_REASON])
    else:
        expected = (old.score, old.reasons)
    assert (new.score, new.reasons) == expected, url
    assert new.level == RiskReport(expected[0], []).level, url
    assert seen_new == seen_old, url


@pytest.mark.parametrize("url", _FIXED_VALID_URLS)
def test_valid_fixed_urls_match_frozen_oracle(url):
    """**Validates: Requirements 3.1, 3.3**"""
    _check_against_oracle(url)


@pytest.mark.parametrize("seed", range(20))
def test_valid_ascii_urls_unchanged(seed):
    """Property 9 (URL part): valid ASCII/IP URLs keep score, level, reasons and host.

    **Validates: Requirements 3.1, 3.3**
    """
    rng = random.Random(seed)
    for _ in range(25):
        _check_against_oracle(_valid_ascii_url(rng))


@pytest.mark.parametrize(
    "url, expected",
    [
        ("192.168.1.1", 30), ("http://[::1]/", 45), ("xn--80ak6aa92e.com", 15),
        ("xn--rn3-0.com", 15), ("example.com:8080/x", 0), ("https://user@example.com", 20),
        ("http://jazzcash-verify.xyz/login", 95), ("https://www.jazzcash.com.pk", 0),
    ],
)
def test_observed_scores_pinned(analyzer, url, expected):
    """Observed on unfixed code. **Validates: Requirements 3.1**"""
    assert analyzer.analyze(url).score == expected


@pytest.mark.parametrize("bad", ["", "   ", "\t\n", "a" * (MAX_URL_LENGTH + 1), None, 5, b"x", ["a"]])
def test_input_errors_keep_existing_message(analyzer, bad):
    """**Validates: Requirements 3.2**"""
    with pytest.raises(InvalidInputError) as info:
        analyzer.analyze(bad)
    assert info.value.user_message == FIXED_MESSAGE


@pytest.mark.parametrize(
    "url, host",
    [("https://Example.COM/x", "example.com"), ("example.com.", "example.com"),
     ("http://[::1]/", "::1"), ("https://jazzcash.com.pk@evil.xyz", "evil.xyz"),
     ("example.com:8080/x", "example.com"), ("", None), ("http://[::1", None)],
)
def test_extract_host_unchanged_for_valid_forms(url, host):
    """**Validates: Requirements 3.1**"""
    assert URLAnalyzer.extract_host(url) == host
