"""Skeleton tests for backend.services.web_verifier."""

from __future__ import annotations

import logging

from hypothesis import given, settings, strategies as st

from backend.core.patterns import OFFICIAL_REGISTRY, OfficialStatus
from backend.core.url import URLAnalyzer
from backend.services import web_verifier as wv
from backend.services.web_verifier import (
    MODE_OFFLINE,
    MODE_ONLINE,
    OnlineVerdict,
    TransportError,
    WebVerifier,
    load_config,
)
from backend.tests.netguard import block_network  # noqa: F401
from backend.tests.web_fakes import FakeTransport

SECRET = "sk-TOPSECRET-123"
ENV = {
    wv.ENV_SAFE_BROWSING_KEY: SECRET,
    wv.ENV_SEARCH_KEY: SECRET + "b",
    wv.ENV_SEARCH_CX: SECRET + "c",
}


def test_constants():
    assert (wv.HTTP_TIMEOUT, wv.DNS_TLS_TIMEOUT, wv.TOTAL_BUDGET) == (4.0, 3.0, 8.0)
    assert MODE_ONLINE == "Online Verified"
    assert MODE_OFFLINE == "Offline Heuristic Fallback"


def test_load_config_reads_injected_env():
    cfg = load_config(ENV)
    assert cfg.has_safe_browsing and cfg.has_search
    assert cfg.safe_browsing_key == SECRET


def test_load_config_missing_or_blank():
    cfg = load_config({wv.ENV_SEARCH_KEY: "  ", wv.ENV_SEARCH_CX: "x"})
    assert not cfg.has_safe_browsing and not cfg.has_search


def test_load_config_defaults_to_os_environ(monkeypatch):
    monkeypatch.setenv(wv.ENV_SAFE_BROWSING_KEY, "abc")
    assert load_config().safe_browsing_key == "abc"


def test_key_never_in_repr_or_str():
    cfg = load_config(ENV)
    for text in (repr(cfg), str(cfg), f"{cfg}", f"{cfg!r}"):
        assert SECRET not in text
    verdict = OnlineVerdict(points=75, reasons=("r",), impacts=(75,))
    assert SECRET not in repr(verdict) and SECRET not in str(verdict)
    assert SECRET not in repr(WebVerifier(env=ENV))


def test_verifier_reads_env_per_call():
    env = dict(ENV)
    verifier = WebVerifier(env=env)
    assert verifier.config.has_safe_browsing
    env.clear()
    assert not verifier.config.has_safe_browsing


def test_transport_error_is_fixed_text():
    err = TransportError("timeout")
    assert err.kind == "timeout" and "timeout" in str(err)
    assert TransportError("weird").kind == "network"


def test_verdict_mode():
    assert OnlineVerdict().mode == MODE_OFFLINE
    assert OnlineVerdict(completed=1, attempted=2).mode == MODE_ONLINE


def test_fake_transport_records_and_raises():
    fake = FakeTransport(post={"a": 1}, resolve=TransportError("dns_nxdomain"))
    assert fake.post_json("u", {"b": 2}, 1.0) == {"a": 1}
    try:
        fake.resolve("h", 1.0)
    except TransportError as exc:
        assert exc.kind == "dns_nxdomain"
    assert [c[0] for c in fake.calls] == ["post_json", "resolve"]


def test_no_transport_returns_empty_verdict():
    facts = URLAnalyzer().describe("http://jazzcash-verify.xyz/login")
    assert WebVerifier().verify(facts, "http://jazzcash-verify.xyz/login") == OnlineVerdict()


def test_unexpected_error_is_swallowed_and_logged_by_type(caplog):
    class Boom(FakeTransport):
        pass

    verifier = WebVerifier(Boom())
    verifier.is_eligible = lambda facts: 1 / 0  # type: ignore[method-assign]
    facts = URLAnalyzer().describe("http://jazzcash-verify.xyz/login")
    with caplog.at_level(logging.WARNING):
        assert verifier.verify(facts, "http://secret.example/x") == OnlineVerdict()
    assert "ZeroDivisionError" in caplog.text and "secret.example" not in caplog.text


_HOSTS = [
    f"{sub}.{brand.registered_domains[0]}" for brand in OFFICIAL_REGISTRY for sub in brand.subdomains
] + [b.registered_domains[0] for b in OFFICIAL_REGISTRY]
_UNLISTED = [f"zz9.{b.registered_domains[0]}" for b in OFFICIAL_REGISTRY]


@settings(max_examples=100, deadline=None)
@given(
    host=st.sampled_from(_HOSTS + _UNLISTED),
    scheme=st.sampled_from(["http", "https"]),
    path=st.text(alphabet="abcdefghij/-", max_size=12),
)
def test_property_12_official_hosts_never_reach_transport(host, scheme, path):
    """Feature: authentix-upgrade, Property 12: Online checks run only when allowed"""
    fake = FakeTransport()
    url = f"{scheme}://{host}/{path}"
    facts = URLAnalyzer().describe(url)
    assert facts.status is not OfficialStatus.NOT_OFFICIAL
    verdict = WebVerifier(fake, env=ENV).verify(facts, url)
    assert fake.calls == []
    assert verdict.points == 0 and verdict.mode == MODE_OFFLINE


# --- Task 2.2: Safe Browsing -------------------------------------------------

from urllib.parse import parse_qs, urlsplit  # noqa: E402

from backend.storage.threat_db import ThreatDatabase  # noqa: E402

SB_URL = "https://user:pw@plain-test.example:8443/a/b?token=zzz#frag"
SB_MATCH = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}


def _verify(fake, url=SB_URL, env=ENV):
    facts = URLAnalyzer().describe(url)
    return WebVerifier(fake, env=env).verify(facts, url)


def test_safe_browsing_match_adds_75():
    verdict = _verify(FakeTransport(post=SB_MATCH))
    assert verdict.points == wv.SAFE_BROWSING_POINTS == 75
    assert verdict.impacts == (75,)
    assert verdict.reasons == (wv.SAFE_BROWSING_REASON,)
    assert "certain" not in verdict.reasons[0].lower()
    assert verdict.flagged_host == "plain-test.example"
    assert (verdict.completed, verdict.attempted) == (1, 1)
    assert verdict.mode == MODE_ONLINE


def test_safe_browsing_no_match_completes_without_points():
    for reply in ({}, {"matches": []}):
        verdict = _verify(FakeTransport(post=reply))
        assert verdict.points == 0 and verdict.flagged_host is None
        assert (verdict.completed, verdict.attempted) == (1, 1)


def test_safe_browsing_request_shape_and_stripping():
    fake = FakeTransport(post={})
    _verify(fake)
    (method, url, body), = fake.calls
    assert method == "post_json"
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == wv.SAFE_BROWSING_ENDPOINT
    assert parse_qs(parts.query) == {"key": [SECRET]}
    assert body["client"]["clientId"] == "authentix"
    info = body["threatInfo"]
    assert info["threatTypes"] == [
        "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
    ]
    assert info["platformTypes"] == ["ANY_PLATFORM"]
    assert info["threatEntryTypes"] == ["URL"]
    assert info["threatEntries"] == [{"url": "https://plain-test.example:8443/a/b"}]
    text = repr(body)
    for bad in ("token", "zzz", "frag", "user", "pw", "?", "#"):
        assert bad not in text


def test_missing_key_skips_silently():
    fake = FakeTransport(post=SB_MATCH)
    verdict = _verify(fake, env={})
    assert fake.calls == [] and verdict == OnlineVerdict()


def test_transport_errors_mean_not_completed(caplog):
    for kind in sorted(wv.ERROR_KINDS):
        with caplog.at_level(logging.DEBUG):
            verdict = _verify(FakeTransport(post=TransportError(kind)))
        assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 1
        assert verdict.mode == MODE_OFFLINE
    verdict = _verify(FakeTransport(post=RuntimeError(SECRET)))
    assert verdict.completed == 0 and verdict.points == 0
    assert SECRET not in caplog.text and "plain-test" not in caplog.text


def test_malformed_responses_not_completed():
    for reply in ([], "text", {"matches": "yes"}, {"matches": 5}):
        verdict = _verify(FakeTransport(post=reply))
        assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 1


def test_key_absent_from_verdict_and_logs(caplog):
    with caplog.at_level(logging.DEBUG):
        results = [
            _verify(FakeTransport(post=SB_MATCH)),
            _verify(FakeTransport(post=TransportError("http"))),
            _verify(FakeTransport(post=ValueError(SECRET))),
        ]
    for verdict in results:
        # The host is exposed on purpose (flagged_host); the URL and key are not.
        assert SECRET not in repr(verdict) and "https://" not in repr(verdict)
        assert "plain-test" not in " ".join(verdict.reasons)
    assert SECRET not in caplog.text and "plain-test" not in caplog.text


def test_official_host_never_sent_even_with_key():
    url = "https://www.jazzcash.com.pk/?a=1"
    fake = FakeTransport(post=SB_MATCH)
    assert _verify(fake, url) == OnlineVerdict()
    assert fake.calls == []


@settings(max_examples=100, deadline=None)
@given(
    userinfo=st.sampled_from(["", "u:p@", "bob@"]),
    path=st.text(alphabet="abc/-_", max_size=10),
    query=st.text(alphabet="abc=&", min_size=1, max_size=10),
    frag=st.text(alphabet="xyz", min_size=1, max_size=6),
)
def test_property_14_safe_browsing_entry_strips_extras(userinfo, path, query, frag):
    """Feature: authentix-upgrade, Property 14: Requests contain only the allowed data"""
    url = f"http://{userinfo}evil-test.example:81/{path}?{query}#{frag}"
    entry = wv.safe_browsing_entry_url(url)
    assert entry == f"http://evil-test.example:81/{path}"


def test_learned_host_makes_offline_rescan_flag(tmp_path):
    url = "https://plain-test.example/p"
    with ThreatDatabase(tmp_path / "t.db") as db:
        analyzer = URLAnalyzer(is_known_bad=db.is_known_bad)
        before = analyzer.analyze(url).score
        verdict = _verify(FakeTransport(post=SB_MATCH), url)
        assert verdict.flagged_host and not db.is_known_bad(verdict.flagged_host)
        assert db.add_learned_host(verdict.flagged_host, "safe-browsing")
        assert db.is_known_bad("plain-test.example")
        assert not db.is_known_bad("other.plain-test.example")
        assert analyzer.analyze(url).score - before == 60
        row = db._conn.execute(
            "SELECT source FROM bad_domains WHERE domain = ?", ("plain-test.example",)
        ).fetchone()
        assert row[0] == "safe-browsing"


def test_add_learned_host_rejects_bad_input(tmp_path):
    with ThreatDatabase(tmp_path / "t.db") as db:
        for bad in ("", "  ", "a b.example", "x.example/path", None, 5):
            assert db.add_learned_host(bad, "safe-browsing") is False  # type: ignore[arg-type]


# --- Task 2.3: Custom Search -------------------------------------------------

SEARCH_ONLY_ENV = {wv.ENV_SEARCH_KEY: "search-key-XYZ", wv.ENV_SEARCH_CX: "cx-ABC"}
BRAND_URL = "http://jazzcash-verify.xyz/login/step?otp=998877#frag"


def _items(*links):
    return {"items": [{"link": link} for link in links]}


def _search(fake, url=BRAND_URL, env=SEARCH_ONLY_ENV):
    # Isolate the Custom Search check from the DNS/TLS check added in task 2.4.
    verifier = WebVerifier(fake, env=env)
    facts = URLAnalyzer().describe(url)
    if not verifier.is_eligible(facts):
        return OnlineVerdict()
    return verifier._check_search(facts, verifier.config)
    return _verify(fake, url, env)


def test_search_mismatch_adds_25():
    fake = FakeTransport(get=_items("https://www.jazzcash.com.pk/", "https://news.com/a"))
    verdict = _search(fake)
    assert verdict.points == wv.SEARCH_POINTS == 25
    assert verdict.impacts == (25,)
    assert verdict.reasons == (wv.SEARCH_REASON,)
    assert "certain" not in verdict.reasons[0].lower() and "proof" not in verdict.reasons[0].lower()
    assert (verdict.completed, verdict.attempted) == (1, 1)
    assert verdict.mode == MODE_ONLINE


def test_search_match_adds_nothing():
    fake = FakeTransport(get=_items("https://other.com/", "https://www.JazzCash-Verify.xyz/page"))
    verdict = _search(fake)
    assert verdict.points == 0 and (verdict.completed, verdict.attempted) == (1, 1)


def test_search_query_has_only_brand_and_domain():
    fake = FakeTransport(get=_items("https://other.com/"))
    _search(fake)
    (method, url, _), = fake.calls
    assert method == "get_json"
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == wv.SEARCH_ENDPOINT
    query = parse_qs(parts.query)
    assert query["key"] == ["search-key-XYZ"] and query["cx"] == ["cx-ABC"]
    assert query["q"] == ["JazzCash jazzcash-verify.xyz"]
    for bad in ("login", "step", "otp", "998877", "frag", "http"):
        assert bad not in query["q"][0]


def test_search_subdomain_trap_uses_registered_domain_only():
    fake = FakeTransport(get=_items("https://other.com/"))
    verdict = _search(fake, "https://bisp.gov.pk.reward-claim.top/8171?id=5")
    assert verdict.points == 25
    q = parse_qs(urlsplit(fake.calls[0][1]).query)["q"][0]
    assert q == "BISP reward-claim.top"


def test_search_skipped_without_brand_or_for_official_hosts():
    for url in ("https://plain-test.example/login", "https://www.jazzcash.com.pk/x",
                "https://app.secure.jazzcash.com.pk/", "http://203.0.113.9/jazzcash"):
        fake = FakeTransport(get=_items("https://other.com/"))
        assert _search(fake, url) == OnlineVerdict()
        assert fake.calls == []


def test_search_without_keys_is_silent_and_not_a_failure():
    for env in ({}, {wv.ENV_SEARCH_KEY: "k"}, {wv.ENV_SEARCH_CX: "c"}):
        fake = FakeTransport(get=_items("https://other.com/"))
        verdict = _search(fake, env=env)
        assert fake.calls == [] and verdict == OnlineVerdict()
        assert verdict.attempted == 0 and verdict.mode == MODE_OFFLINE


def test_search_errors_mean_not_completed(caplog):
    outcomes = [TransportError(k) for k in sorted(wv.ERROR_KINDS)]
    outcomes.append(RuntimeError("search-key-XYZ cx-ABC"))
    for outcome in outcomes:
        with caplog.at_level(logging.DEBUG):
            verdict = _search(FakeTransport(get=outcome))
        assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 1
    assert "search-key-XYZ" not in caplog.text and "cx-ABC" not in caplog.text
    assert "jazzcash-verify" not in caplog.text


def test_search_quota_style_error_reply_not_completed():
    reply = {"error": {"code": 403, "message": "closed to new customers"}}
    verdict = _search(FakeTransport(get=reply))
    assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 1


def test_search_malformed_replies_not_completed():
    for reply in ([], "text", 5, {}, {"items": []}, {"items": "x"}, {"items": [1, None, {}]},
                  {"items": [{"link": 5}, {"link": None}]}):
        verdict = _search(FakeTransport(get=reply))
        assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 1


def test_search_tolerates_odd_items_among_good_ones():
    reply = {"items": [None, {"link": 3}, {"link": "http://[bad"}, {"link": "https://other.com/"}]}
    assert _search(FakeTransport(get=reply)).points == 25


def test_search_only_top_ten_results_count():
    links = [f"https://s{i}.com/" for i in range(10)] + ["https://jazzcash-verify.xyz/"]
    assert _search(FakeTransport(get=_items(*links))).points == 25


def test_search_keys_redacted_everywhere(caplog):
    with caplog.at_level(logging.DEBUG):
        verdict = _search(FakeTransport(get=_items("https://other.com/")))
    text = repr(verdict) + str(verdict) + repr(load_config(SEARCH_ONLY_ENV))
    assert "search-key-XYZ" not in text and "cx-ABC" not in text
    assert "search-key-XYZ" not in caplog.text and "cx-ABC" not in caplog.text


def test_search_and_safe_browsing_merge():
    fake = FakeTransport(post=SB_MATCH, get=_items("https://other.com/"))
    verdict = _verify(fake, BRAND_URL, ENV)
    assert verdict.points == 100 and verdict.impacts == (75, 25)
    # Safe Browsing, Search and (task 2.4) a DNS/TLS check that finds nothing.
    assert (verdict.completed, verdict.attempted) == (3, 3)


# --- Task 2.4: DNS and TLS ---------------------------------------------------

DNS_URL = "https://jazzcash-verify.xyz/login?a=secret#f"
DNS_HOST = "jazzcash-verify.xyz"


def _dns(fake, url=DNS_URL):
    return _verify(fake, url, env={})


def test_dns_nxdomain_adds_15():
    fake = FakeTransport(resolve=TransportError("dns_nxdomain"))
    verdict = _dns(fake)
    assert verdict.points == wv.DNS_TLS_POINTS == 15
    assert verdict.impacts == (15,) and len(verdict.reasons) == 1
    assert (verdict.completed, verdict.attempted) == (1, 1)
    assert verdict.mode == MODE_ONLINE
    assert "certain" not in verdict.reasons[0].lower()


def test_invalid_cert_adds_15():
    verdict = _dns(FakeTransport(tls=TransportError("cert")))
    assert verdict.points == 15 and verdict.completed == 1


def test_both_failing_adds_15_once():
    fake = FakeTransport(resolve=TransportError("dns_nxdomain"), tls=TransportError("cert"))
    verdict = _dns(fake)
    assert verdict.points == 15 and verdict.impacts == (15,) and len(verdict.reasons) == 1


def test_timeout_and_network_errors_add_nothing():
    for kind in ("timeout", "network", "http"):
        for fake in (
            FakeTransport(resolve=TransportError(kind)),
            FakeTransport(tls=TransportError(kind)),
            FakeTransport(tls=RuntimeError("boom")),
        ):
            verdict = _dns(fake)
            assert verdict.points == 0 and verdict.completed == 0
            assert verdict.attempted == 1 and verdict.mode == MODE_OFFLINE


def test_valid_host_completes_with_no_points():
    fake = FakeTransport()
    verdict = _dns(fake)
    assert (verdict.points, verdict.completed, verdict.attempted) == (0, 1, 1)


def test_dns_tls_only_receives_host_and_no_http():
    fake = FakeTransport()
    _dns(fake)
    assert fake.calls == [("resolve", DNS_HOST, None), ("check_tls", DNS_HOST, None)]


def test_dns_tls_skipped_for_official_ip_and_unsuspicious_hosts():
    for url in ("https://www.jazzcash.com.pk/", "https://app.secure.jazzcash.com.pk/",
                "http://203.0.113.9/login", "https://plain-test.example/"):
        fake = FakeTransport(resolve=TransportError("dns_nxdomain"))
        verdict = _dns(fake, url)
        assert fake.calls == [] and verdict.points == 0 and verdict.attempted == 0


def test_dns_tls_runs_for_high_step_a_score_without_brand():
    url = "http://plain-test.example@bit.ly/x"
    facts = URLAnalyzer().describe(url)
    fake = FakeTransport()
    WebVerifier(fake, env={}).verify(facts, url)
    assert bool(fake.calls) == (not facts.is_ip and facts.step_a_score >= 30
                                or bool(facts.lookalike_brand))


def test_dns_tls_never_logs_host(caplog):
    for outcome in (TransportError("timeout"), RuntimeError(DNS_HOST), TransportError("cert")):
        with caplog.at_level(logging.DEBUG):
            verdict = _dns(FakeTransport(tls=outcome))
        assert DNS_HOST not in caplog.text
        assert DNS_HOST not in repr(verdict) and "secret" not in caplog.text


# --- Task 2.5: concurrency, budget and mode ----------------------------------

import threading  # noqa: E402
import time  # noqa: E402


class _SlowSearchTransport(FakeTransport):
    """Search blocks until released; other calls answer at once."""

    def __init__(self, release: threading.Event, **kw) -> None:
        super().__init__(**kw)
        self.release = release

    def get_json(self, url, timeout):
        self.release.wait(5)
        return super().get_json(url, timeout)


def _stray_threads():
    return [t for t in threading.enumerate() if t.name.startswith("authentix-web") and t.is_alive()]


def test_merge_order_is_fixed_despite_completion_order():
    release = threading.Event()
    fake = _SlowSearchTransport(release, post=SB_MATCH, get=_items("https://other.com/"))

    def late_release():
        time.sleep(0.2)
        release.set()

    threading.Thread(target=late_release).start()
    verdict = _verify(fake, BRAND_URL, ENV)
    # Search finishes last, DNS/TLS first, yet order stays SB, Search, DNS.
    assert verdict.impacts == (75, 25)
    assert verdict.reasons == (wv.SAFE_BROWSING_REASON, wv.SEARCH_REASON)
    assert verdict.completed == 3


def test_slow_check_hits_budget_and_is_ignored():
    release = threading.Event()
    fake = _SlowSearchTransport(release, post=SB_MATCH, get=_items("https://other.com/"))
    facts = URLAnalyzer().describe(BRAND_URL)
    started = time.monotonic()
    verdict = WebVerifier(fake, env=ENV, budget=0.2).verify(facts, BRAND_URL)
    elapsed = time.monotonic() - started
    release.set()
    assert elapsed < 2
    # Search result ignored: 75 from Safe Browsing only; search counted as attempted.
    assert verdict.points == 75 and verdict.impacts == (75,)
    assert verdict.attempted == 3 and verdict.completed == 2
    assert verdict.mode == MODE_ONLINE
    deadline = time.monotonic() + 3
    while _stray_threads() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not _stray_threads()


def test_all_checks_failing_gives_offline_and_zero_points():
    fake = FakeTransport(
        post=TransportError("timeout"),
        get=TransportError("network"),
        resolve=TransportError("timeout"),
    )
    verdict = _verify(fake, BRAND_URL, ENV)
    assert verdict.points == 0 and verdict.completed == 0 and verdict.attempted == 3
    assert verdict.mode == MODE_OFFLINE


def test_one_success_gives_online_mode():
    fake = FakeTransport(
        get=TransportError("network"), resolve=TransportError("timeout")
    )
    verdict = _verify(fake, BRAND_URL, ENV)
    assert verdict.completed == 1 and verdict.points == 0
    assert verdict.mode == MODE_ONLINE


def test_missing_keys_only_is_offline_and_nothing_attempted():
    verdict = _verify(FakeTransport(), "https://plain-test.example/", env={})
    assert verdict.attempted == 0 and verdict.completed == 0
    assert verdict.mode == MODE_OFFLINE


def test_raising_check_does_not_break_others(monkeypatch):
    def boom(self, facts, config):
        raise RuntimeError("search exploded")

    monkeypatch.setattr(WebVerifier, "_check_search", boom)
    fake = FakeTransport(post=SB_MATCH)
    verdict = _verify(fake, BRAND_URL, ENV)
    assert verdict.points == 75 and verdict.mode == MODE_ONLINE
    assert verdict.attempted >= 2
