"""Tests for feed host filtering (pure functions, no network)."""

from __future__ import annotations

import random
from urllib.parse import urlsplit

import pytest

from backend.core.patterns import OFFICIAL_DOMAINS
from backend.updater import filters
from backend.updater.filters import (
    MAX_LINE_CHARS,
    MAX_LINES,
    SHARED_HOSTS,
    extract_host,
    filter_feed,
    is_ip_host,
    is_official,
    is_pakistan_relevant,
    is_shared,
    is_valid_hostname,
)
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)


def hosts_of(*urls: str) -> list[str]:
    return filter_feed(list(urls)).hosts


def long_host(total: int) -> str:
    """Host of exactly ``total`` chars: three 63-char labels, a filler label, .com"""
    filler = total - (63 * 3 + 3) - len(".com")
    assert 1 <= filler <= 63
    return ".".join(["a" * 63] * 3 + ["b" * filler, "com"])


# -- parsing and normalization -------------------------------------------------
def test_constants():
    assert MAX_LINES == 200_000
    assert MAX_LINE_CHARS == 2048
    assert filters.MAX_PATHS_PER_HOST == 5


@pytest.mark.parametrize(
    "url, host",
    [
        ("https://Example.COM/x", "example.com"),
        ("http://example.com./x", "example.com"),
        ("  https://example.com/x  ", "example.com"),
        ("HTTPS://EXAMPLE.com", "example.com"),
        ("https://user:pw@example.com/x", "example.com"),
        ("https://example.com:8443/x", "example.com"),
    ],
)
def test_extract_host_normalizes(url, host):
    assert extract_host(url) == host


@pytest.mark.parametrize(
    "url", ["", "   ", "ftp://example.com/", "example.com/x", "javascript:alert(1)",
            "https:///x", "https://[::1", None, 5],
)
def test_extract_host_rejects_non_http(url):
    assert extract_host(url) is None


def test_unparsable_lines_are_counted():
    result = filter_feed(["ftp://a.example.com/", "not a url", "", "   ", 7])
    assert result.hosts == []
    assert result.skipped["unparsable"] == 3  # blank lines are ignored silently


@pytest.mark.parametrize("host", ["1.2.3.4", "255.255.255.255", "::1", "2001:db8::1"])
def test_ip_hosts_skipped(host):
    shown = f"[{host}]" if ":" in host else host
    result = filter_feed([f"http://{shown}/login", f"https://{shown}:8080/"])
    assert result.hosts == []
    assert result.skipped["ip"] == 2


def test_is_ip_host():
    assert is_ip_host("10.0.0.1") and is_ip_host("::1") and is_ip_host("[::1]")
    assert not is_ip_host("example.com") and not is_ip_host("1.2.3")


@pytest.mark.parametrize(
    "url",
    [
        "https://_bad.example.com/",
        "https://under_score.example.com/",
        "https://a b.example.com/",
        "https://-lead.example.com/",
        "https://trail-.example.com/",
        "https://a..example.com/",
        "https://.example.com/",
        "https://localhost/",
        "https://single/",
        "https://example.123/",
        "https://999.1.1.1/",
        "https://exa$mple.com/",
    ],
)
def test_invalid_hostnames_skipped(url):
    result = filter_feed([url])
    assert result.hosts == []
    assert result.skipped["invalid"] + result.skipped["unparsable"] == 1


def test_uppercase_and_trailing_dot_are_normalized_and_deduped():
    assert hosts_of("https://Evil-Site.EXAMPLE./a", "http://evil-site.example/b") == [
        "evil-site.example"
    ]


def test_punycode_and_digits_in_labels_are_valid():
    assert is_valid_hostname("xn--e1afmkfd.example")
    assert is_valid_hostname("a1.b2.example")


# -- length boundaries -----------------------------------------------------------
def test_label_63_ok_64_invalid():
    assert hosts_of(f"https://{'a' * 63}.example/") == [f"{'a' * 63}.example"]
    result = filter_feed([f"https://{'a' * 64}.example/"])
    assert result.hosts == [] and result.skipped["invalid"] == 1


def test_total_253_ok_254_invalid():
    ok_host, bad_host = long_host(253), long_host(254)
    assert len(ok_host) == 253 and len(bad_host) == 254
    assert hosts_of(f"https://{ok_host}/") == [ok_host]
    result = filter_feed([f"https://{bad_host}/"])
    assert result.hosts == [] and result.skipped["invalid"] == 1


# -- official and shared ---------------------------------------------------------
@pytest.mark.parametrize("domain", OFFICIAL_DOMAINS)
def test_official_domains_and_subdomains_skipped(domain):
    result = filter_feed(
        [f"https://{domain}/a", f"https://www.{domain}/b", f"https://x.y.{domain}/c"]
    )
    assert result.hosts == []
    assert result.skipped["official"] == 3
    assert is_official(domain) and is_official(f"login.{domain}")


@pytest.mark.parametrize(
    "host",
    ["evil-jazzcash.com.pk", "jazzcash.com.pk.evil.example", "xjazzcash.com.pk",
     "jazzcash-verify.xyz", "hbl.com.evil.example", "nayapay.com.evil.example"],
)
def test_lookalikes_of_official_domains_are_kept(host):
    assert not is_official(host)
    assert hosts_of(f"https://{host}/login") == [host]


@pytest.mark.parametrize(
    "host",
    ["google.com", "sites.google.com", "docs.google.com", "forms.gle", "bit.ly",
     "tinyurl.com", "ipfs.io", "dweb.link", "cloudflare-ipfs.com", "bafy.ipfs.dweb.link",
     "gateway.pinata.cloud", "t.co", "goo.gl", "is.gd"],
)
def test_shared_hosts_skipped(host):
    assert is_shared(host)
    result = filter_feed([f"https://{host}/x"])
    assert result.hosts == []
    assert result.skipped["shared"] == 1


@pytest.mark.parametrize(
    "host",
    ["notgoogle.com", "evilgoogle.com", "google.com.evil.example", "bit.ly.evil.example",
     "mybit.ly", "xipfs.io", "pages.dev", "x.pages.dev"],
)
def test_lookalikes_of_shared_hosts_are_kept(host):
    assert not is_shared(host)
    assert hosts_of(f"https://{host}/x") == [host]


def test_every_shared_entry_is_matched_by_is_shared():
    assert all(is_shared(h) for h in SHARED_HOSTS)


# -- path count --------------------------------------------------------------------
def test_four_distinct_paths_kept_five_dropped():
    four = [f"https://many.example/p{i}" for i in range(4)]
    five = [f"https://many.example/p{i}" for i in range(5)]
    assert hosts_of(*four) == ["many.example"]
    result = filter_feed(five)
    assert result.hosts == [] and result.skipped["too_many_paths"] == 1


def test_repeated_identical_path_counts_once():
    assert hosts_of(*["https://rep.example/same"] * 50) == ["rep.example"]


def test_query_differences_count_as_distinct_paths():
    same_path = [f"https://q.example/a?id={i}" for i in range(5)]
    assert hosts_of(*same_path) == []
    assert hosts_of(*same_path[:4]) == ["q.example"]


def test_path_count_is_per_host_and_does_not_hide_other_hosts():
    lines = [f"https://busy.example/p{i}" for i in range(6)] + ["https://calm.example/x"]
    result = filter_feed(lines)
    assert result.hosts == ["calm.example"]
    assert result.skipped["too_many_paths"] == 1


def test_official_host_with_many_paths_counts_as_official_not_paths():
    result = filter_feed([f"https://hbl.com/p{i}" for i in range(9)])
    assert result.skipped["official"] == 9
    assert result.skipped["too_many_paths"] == 0


# -- pakistan relevance -------------------------------------------------------------
@pytest.mark.parametrize(
    "host, expected",
    [
        ("shop.example.pk", True),
        ("jazzcash-login.xyz", True),
        ("myeasypaisaprize.top", True),
        ("hbl-login.xyz", True),
        ("login.ubl.example", True),
        ("fbr.refund.example", True),
        ("ahbl.example", False),
        ("hblx.example", False),
        ("ubling.example", False),
        ("example.com", False),
    ],
)
def test_is_pakistan_relevant(host, expected):
    assert is_pakistan_relevant(host) is expected


def test_pakistan_relevant_count():
    result = filter_feed(
        ["https://a.example.pk/x", "https://jazzcash-win.xyz/x", "https://plain.example/x",
         "https://ahbl.example/x"]
    )
    assert len(result.hosts) == 4
    assert result.pakistan_relevant == 2


# -- bounds ---------------------------------------------------------------------------
def test_line_length_bounds():
    prefix = "https://long.example/"
    at_limit = prefix + "p" * (MAX_LINE_CHARS - len(prefix))
    over = at_limit + "p"
    assert len(at_limit) == 2048 and len(over) == 2049
    assert hosts_of(at_limit) == ["long.example"]
    result = filter_feed([over])
    assert result.hosts == [] and result.skipped["unparsable"] == 1


def test_lines_beyond_the_cap_are_ignored(monkeypatch):
    monkeypatch.setattr(filters, "MAX_LINES", 3)
    lines = [f"https://h{i}.example/" for i in range(10)]
    assert filter_feed(lines).hosts == ["h0.example", "h1.example", "h2.example"]


def test_accepts_text_or_iterable_and_keeps_first_seen_order():
    text = "https://b.example/1\nhttps://a.example/1\nhttps://b.example/2\r\nhttps://c.example/"
    expected = ["b.example", "a.example", "c.example"]
    assert filter_feed(text).hosts == expected
    assert filter_feed(iter(text.splitlines())).hosts == expected
    assert filter_feed("").hosts == []


# -- Property 6: host filter invariants hold (Validates 13.1, 13.2, 13.3, 13.4, 13.5) -
def _random_feed(rng: random.Random) -> list[str]:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_ABCXYZ"
    tlds = ["com", "net", "xyz", "pk", "com.pk", "top", "example", "123", "x"]
    special = (
        list(OFFICIAL_DOMAINS)
        + sorted(SHARED_HOSTS)
        + ["1.2.3.4", "[::1]", "localhost", "evil-jazzcash.com.pk", "notgoogle.com"]
    )
    lines: list[str] = []
    pool: list[str] = []
    for _ in range(rng.randint(40, 120)):
        roll = rng.random()
        if roll < 0.25:
            host = rng.choice(special)
            if rng.random() < 0.5 and not host.startswith("[") and host[0].isalpha():
                host = rng.choice(["www", "a.b", "x"]) + "." + host
        elif roll < 0.5 and pool:
            host = rng.choice(pool)  # revisit an earlier host to build up path counts
        else:
            labels = [
                "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
                for _ in range(rng.randint(1, 3))
            ]
            if rng.random() < 0.1:
                labels[0] = "a" * rng.choice([63, 64])
            host = ".".join(labels + [rng.choice(tlds)])
            pool.append(host)
        scheme = rng.choice(["http", "https", "https", "ftp", ""])
        path = rng.choice(["", "/", f"/p{rng.randint(0, 7)}", f"/q?id={rng.randint(0, 7)}"])
        lines.append(f"{scheme}://{host}{path}" if scheme else f"{host}{path}")
    return lines


def _path_counts(lines: list[str]) -> dict[str, set[str]]:
    counts: dict[str, set[str]] = {}
    for line in lines:
        try:
            parts = urlsplit(line.strip())
        except ValueError:
            continue
        if parts.scheme.casefold() not in ("http", "https") or not parts.hostname:
            continue
        host = parts.hostname.casefold().rstrip(".")
        counts.setdefault(host, set()).add(f"{parts.path}?{parts.query}")
    return counts


@pytest.mark.parametrize("seed", range(25))
def test_property_6_filter_invariants(seed):
    lines = _random_feed(random.Random(seed))
    result = filter_feed(lines)
    counts = _path_counts(lines)
    assert len(result.hosts) == len(set(result.hosts))
    for host in result.hosts:
        assert host == host.casefold()
        assert not is_ip_host(host)
        assert not is_official(host)
        assert not is_shared(host)
        assert is_valid_hostname(host)
        assert len(host) <= 253 and all(len(label) <= 63 for label in host.split("."))
        assert len(counts[host]) < filters.MAX_PATHS_PER_HOST
    assert result.pakistan_relevant == sum(is_pakistan_relevant(h) for h in result.hosts)
    # idempotent: refiltering the stored hosts changes nothing
    again = filter_feed([f"https://{h}/" for h in result.hosts])
    assert again.hosts == result.hosts


def test_property_6_generator_actually_produces_hosts_and_skips():
    """Guard against a vacuous property: the random feeds exercise every outcome."""
    kept = 0
    skipped_reasons: set[str] = set()
    for seed in range(25):
        result = filter_feed(_random_feed(random.Random(seed)))
        kept += len(result.hosts)
        skipped_reasons |= {k for k, v in result.skipped.items() if v}
    assert kept > 50
    assert {"ip", "official", "shared", "invalid", "unparsable"} <= skipped_reasons
