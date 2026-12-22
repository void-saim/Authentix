"""Per-check statuses (task 4.11, part 1): verifier, transport, service, export.

Fake transports and a mock opener only. No real network.
"""
from __future__ import annotations

import json
import threading
import urllib.error
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, strategies as st

from backend.core.report import RiskReport
from backend.core.url import URLAnalyzer
from backend.storage.threat_db import ThreatDatabase
from backend.services import web_verifier as wv
from backend.services.report_export import render_json, render_text
from backend.services.scan_service import ScanService
from backend.services.web_verifier import (
    CHECK_STATUSES,
    HttpTransport,
    OnlineVerdict,
    TransportError,
    WebVerifier,
)
from backend.tests.helpers import qr_png
from backend.tests.netguard import block_network  # noqa: F401
from backend.tests.web_fakes import FakeTransport

KEY = "sk-TOPSECRET-123"
ENV = {
    wv.ENV_SAFE_BROWSING_KEY: KEY,
    wv.ENV_SEARCH_KEY: KEY + "-s",
    wv.ENV_SEARCH_CX: KEY + "-cx",
}
SB_ONLY = {wv.ENV_SAFE_BROWSING_KEY: KEY}
MATCH = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
BRAND_URL = "http://jazzcash-verify.xyz/login/step?otp=998877#frag"
BRAND_HOST = "jazzcash-verify.xyz"
PLAIN_HOST = "plain-example-site.example"
PLAIN_URL = f"https://{PLAIN_HOST}/page?token=secret"
NAMES = ("Safe Browsing", "Web search", "DNS/TLS")


def _items(*links):
    return {"items": [{"link": link} for link in links]}


OTHER = _items("https://other.com/")
OWN = _items(f"https://{BRAND_HOST}/")


def verify(fake, url=BRAND_URL, env=ENV, **kwargs):
    facts = URLAnalyzer().describe(url)
    return WebVerifier(fake, env=env, **kwargs).verify(facts, url)


def statuses(verdict):
    assert tuple(name for name, _ in verdict.checks) == NAMES
    return tuple(status for _, status in verdict.checks)


# --- verifier statuses -------------------------------------------------------

def test_names_and_vocabulary_are_fixed():
    assert wv.CHECK_NAMES == NAMES
    assert CHECK_STATUSES == {
        "flagged", "no match", "verified", "not verified", "ok", "problem found",
        "no key", "skipped", "denied", "not reached",
    }


def test_flagged_not_verified_ok():
    verdict = verify(FakeTransport(post=MATCH, get=OTHER))
    assert statuses(verdict) == ("flagged", "not verified", "ok")
    assert verdict.points == 75 + 25


def test_no_match_verified_problem_found():
    verdict = verify(FakeTransport(post={}, get=OWN, resolve=TransportError("dns_nxdomain")))
    assert statuses(verdict) == ("no match", "verified", "problem found")
    assert verdict.points == wv.DNS_TLS_POINTS
    verdict = verify(FakeTransport(post={}, get=OWN, tls=TransportError("cert")))
    assert statuses(verdict) == ("no match", "verified", "problem found")


def test_denied_safe_browsing_with_dns_ok_is_visible_in_checks():
    """The motivating case: mode says online, but the bad key shows as denied."""
    verdict = verify(FakeTransport(post=TransportError("denied"), get=OWN))
    assert statuses(verdict) == ("denied", "verified", "ok")
    assert verdict.mode == wv.MODE_ONLINE
    assert verdict.points == 0


def test_denied_search():
    verdict = verify(FakeTransport(post={}, get=TransportError("denied")))
    assert statuses(verdict) == ("no match", "denied", "ok")


@pytest.mark.parametrize("kind", ["timeout", "network", "http", "cert", "dns_nxdomain"])
def test_other_transport_errors_are_not_reached(kind):
    verdict = verify(FakeTransport(post=TransportError(kind), get=TransportError(kind)))
    assert statuses(verdict)[:2] == ("not reached", "not reached")


def test_unexpected_errors_and_malformed_replies_are_not_reached():
    verdict = verify(FakeTransport(post=RuntimeError(KEY), get=RuntimeError(KEY)))
    assert statuses(verdict)[:2] == ("not reached", "not reached")
    verdict = verify(FakeTransport(post={"matches": 5}, get={"items": []}))
    assert statuses(verdict)[:2] == ("not reached", "not reached")


def test_dns_timeout_is_not_reached_and_other_checks_still_report():
    verdict = verify(FakeTransport(post={}, get=OWN, resolve=TransportError("timeout")))
    assert statuses(verdict) == ("no match", "verified", "not reached")


def test_missing_keys_are_no_key():
    fake = FakeTransport()
    verdict = verify(fake, env={})
    assert statuses(verdict) == ("no key", "no key", "ok")
    verdict = verify(FakeTransport(), env=SB_ONLY)
    assert statuses(verdict)[:2] == ("no match", "no key")


def test_not_applicable_checks_are_skipped():
    # Not a brand lookalike and a low Step A score: search and DNS/TLS do not apply.
    verdict = verify(FakeTransport(post={}), url=PLAIN_URL)
    assert statuses(verdict) == ("no match", "skipped", "skipped")


@pytest.mark.parametrize(
    "url",
    ["https://www.jazzcash.com.pk/?a=1", "https://app.secure.jazzcash.com.pk/x", "https://iris.fbr.gov.pk/"],
)
def test_official_hosts_are_all_skipped_and_never_sent(url):
    fake = FakeTransport(post=MATCH)
    verdict = verify(fake, url=url)
    assert statuses(verdict) == ("skipped",) * 3
    assert fake.calls == []


def test_no_transport_is_all_skipped():
    facts = URLAnalyzer().describe(BRAND_URL)
    assert statuses(WebVerifier(env=ENV).verify(facts, BRAND_URL)) == ("skipped",) * 3


def test_verify_failure_is_all_not_reached():
    verifier = WebVerifier(FakeTransport(), env=ENV)
    verifier.is_eligible = lambda facts: 1 / 0  # type: ignore[method-assign]
    facts = URLAnalyzer().describe(BRAND_URL)
    assert statuses(verifier.verify(facts, BRAND_URL)) == ("not reached",) * 3


def test_budget_exceeded_is_not_reached():
    release = threading.Event()

    class Blocking(FakeTransport):
        def get_json(self, url, timeout):
            release.wait(5)
            return super().get_json(url, timeout)

    try:
        verdict = verify(Blocking(post={}), budget=0.3)
    finally:
        release.set()
    assert statuses(verdict) == ("no match", "not reached", "ok")


def test_checks_do_not_change_equality_points_or_mode():
    assert OnlineVerdict(checks=(("Safe Browsing", "denied"),)) == OnlineVerdict()
    assert OnlineVerdict(checks=(("Safe Browsing", "denied"),)).mode == wv.MODE_OFFLINE


_OUTCOMES_POST = [None, MATCH, {"matches": 5}, TransportError("denied"),
                  TransportError("timeout"), TransportError("http"), RuntimeError(KEY)]
_OUTCOMES_GET = [None, OTHER, OWN, TransportError("denied"), TransportError("network"),
                 ValueError(KEY)]
_OUTCOMES_NET = [None, TransportError("dns_nxdomain"), TransportError("cert"),
                 TransportError("timeout")]


@settings(max_examples=60, deadline=None)
@given(
    post=st.sampled_from(_OUTCOMES_POST),
    get=st.sampled_from(_OUTCOMES_GET),
    resolve=st.sampled_from(_OUTCOMES_NET),
    key=st.text("ABCDEF0123456789", min_size=8, max_size=16).map(lambda s: "sk-" + s),
    with_keys=st.booleans(),
)
def test_statuses_stay_in_vocabulary_and_never_leak(post, get, resolve, key, with_keys):
    env = {wv.ENV_SAFE_BROWSING_KEY: key, wv.ENV_SEARCH_KEY: key + "s",
           wv.ENV_SEARCH_CX: key + "c"} if with_keys else {}
    verdict = verify(FakeTransport(post=post, get=get, resolve=resolve), env=env)
    assert tuple(n for n, _ in verdict.checks) == NAMES
    assert all(s in CHECK_STATUSES for _, s in verdict.checks)
    report = RiskReport(10, ["r"], checks=verdict.checks)
    blob = repr(verdict.checks) + repr(report.to_dict()) + render_json(report, "url") \
        + render_text(report, "url")
    for secret in (key, BRAND_HOST, "otp", "998877", "https://"):
        assert secret not in blob


# --- HttpTransport mapping ----------------------------------------------------

URL = f"https://{PLAIN_HOST}/path?key={KEY}"


class _Opener:
    def __init__(self, error):
        self.error = error

    def open(self, request, timeout=None):
        raise self.error


@pytest.mark.parametrize("code,kind", [(401, "denied"), (403, "denied"), (500, "http"),
                                       (404, "http"), (429, "http"), (503, "http")])
def test_http_status_maps_to_kind(code, kind):
    for call in (lambda t: t.get_json(URL, 1.0), lambda t: t.post_json(URL, {"u": URL}, 1.0)):
        error = urllib.error.HTTPError(URL, code, f"{KEY} {PLAIN_HOST}", {}, None)
        transport = HttpTransport(opener=_Opener(error))
        with pytest.raises(TransportError) as info:
            call(transport)
        assert info.value.kind == kind
        text = str(info.value) + repr(info.value)
        for secret in (KEY, PLAIN_HOST, "/path"):
            assert secret not in text
        assert info.value.__cause__ is None


def test_denied_is_a_known_kind_with_fixed_message():
    err = TransportError("denied")
    assert err.kind == "denied" and "denied" in str(err)
    assert "denied" in wv.ERROR_KINDS


# --- report plumbing ------------------------------------------------------------

def test_report_checks_default_and_to_dict():
    report = RiskReport(10, ["a"])
    assert report.checks is None
    assert set(report.to_dict()) == {"score", "level", "reasons"}
    with_checks = report.with_checks([("Safe Browsing", "denied")])
    assert with_checks.checks == (("Safe Browsing", "denied"),)
    assert with_checks.to_dict()["checks"] == [["Safe Browsing", "denied"]]
    assert report.checks is None


def test_report_keeps_checks_through_mode_and_extra():
    report = RiskReport(10, ["a"], impacts=[10]).with_checks([("DNS/TLS", "ok")])
    assert report.with_mode("Online Verified").checks == (("DNS/TLS", "ok"),)
    extra = report.with_extra(5, ["b"], [5])
    assert extra.checks == (("DNS/TLS", "ok"),) and extra.score == 15


# --- ScanService --------------------------------------------------------------

@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def service(db, transport=None, env=SB_ONLY, enabled=True, verifier=None):
    if verifier is None:
        verifier = WebVerifier(transport=transport, env=env)
    svc = ScanService(db=db, use_model=False, web_verifier=verifier)
    svc.online_enabled = enabled
    return svc


def test_url_scan_carries_checks(db):
    report = service(db, FakeTransport(post=TransportError("denied"))).scan_url(PLAIN_URL)
    assert report.checks == (
        ("Safe Browsing", "denied"), ("Web search", "skipped"), ("DNS/TLS", "skipped"),
    )
    assert report.to_dict()["checks"][0] == ["Safe Browsing", "denied"]
    assert report.mode == wv.MODE_OFFLINE


def test_url_scan_flagged_checks(db):
    report = service(db, FakeTransport(post=MATCH)).scan_url(PLAIN_URL)
    assert dict(report.checks)["Safe Browsing"] == "flagged"
    assert report.mode == wv.MODE_ONLINE


def test_qr_scan_carries_checks(db):
    report = service(db, FakeTransport(post={})).scan_qr(qr_png(PLAIN_URL))
    assert dict(report.checks)["Safe Browsing"] == "no match"
    assert [n for n, _ in report.checks] == list(NAMES)


def test_message_scan_carries_checks(db):
    report = service(db, FakeTransport(post=MATCH)).scan_message(f"see {PLAIN_URL} now")
    assert dict(report.checks)["Safe Browsing"] == "flagged"


@pytest.mark.parametrize("tool", ["url", "qr", "message"])
def test_no_verifier_means_no_checks(db, tool):
    svc = ScanService(db=db, use_model=False)
    if tool == "url":
        report = svc.scan_url(PLAIN_URL)
    elif tool == "qr":
        report = svc.scan_qr(qr_png(PLAIN_URL))
    else:
        report = svc.scan_message(f"see {PLAIN_URL}")
    assert report.checks is None
    assert "checks" not in report.to_dict()


def test_official_host_checks_all_skipped(db):
    transport = FakeTransport(post=MATCH)
    report = service(db, transport).scan_url("https://www.jazzcash.com.pk/")
    assert report.checks == tuple((n, "skipped") for n in NAMES)
    assert transport.calls == []


def test_online_off_and_no_links_are_skipped(db):
    transport = FakeTransport(post=MATCH)
    off = service(db, transport, enabled=False).scan_url(PLAIN_URL)
    assert off.checks == tuple((n, "skipped") for n in NAMES)
    none = service(db, transport).scan_message("no links here")
    assert none.checks == tuple((n, "skipped") for n in NAMES)
    assert transport.calls == []


def test_verifier_crash_is_not_reached(db):
    class Boom:
        def verify(self, facts, url):
            raise ValueError("bad")

    report = service(db, verifier=Boom()).scan_url(PLAIN_URL)
    assert report.checks == tuple((n, "not reached") for n in NAMES)


class _PerUrl:
    """Verifier whose verdict depends on the URL, to test best-verdict choice."""

    def __init__(self, points_by_host):
        self.points_by_host = points_by_host

    def verify(self, facts, url):
        points = self.points_by_host[facts.host]
        tag = facts.host.split(".")[0]  # marker only; real checks never hold hosts
        return SimpleNamespace(
            points=points, reasons=("r",) if points else (), impacts=(points,) if points else (),
            flagged_host=None, mode=wv.MODE_ONLINE,
            checks=(("Safe Browsing", "flagged" if points else "no match"),
                    ("Web search", f"s-{tag}"), ("DNS/TLS", "ok")),
        )


def test_message_keeps_checks_of_highest_points_verdict(db):
    verifier = _PerUrl({"first-example.example": 0, "second-example.example": 75})
    text = "https://first-example.example/a and https://second-example.example/b"
    report = service(db, verifier=verifier).scan_message(text)
    assert dict(report.checks)["Web search"] == "s-second-example"


def test_message_tie_keeps_first_verdict(db):
    verifier = _PerUrl({"first-example.example": 0, "second-example.example": 0})
    text = "https://first-example.example/a and https://second-example.example/b"
    report = service(db, verifier=verifier).scan_message(text)
    assert dict(report.checks)["Web search"] == "s-first-example"


def test_service_checks_never_hold_key_url_or_host(db):
    env = {wv.ENV_SAFE_BROWSING_KEY: KEY}
    for outcome in (MATCH, {}, TransportError("denied"), RuntimeError(KEY)):
        report = service(db, FakeTransport(post=outcome), env=env).scan_url(PLAIN_URL)
        blob = repr(report.checks) + json.dumps(report.to_dict()) + render_json(report, "url") \
            + render_text(report, "url")
        for secret in (KEY, PLAIN_HOST, "token=secret", "https://"):
            assert secret not in blob


# --- export ----------------------------------------------------------------------

def test_export_includes_checks_only_when_present():
    base = RiskReport(60, ["a"], mode="Online Verified", impacts=[40])
    assert "checks" not in json.loads(render_json(base, "url"))
    assert "Checks:" not in render_text(base, "url")
    with_checks = base.with_checks([("Safe Browsing", "denied"), ("DNS/TLS", "ok")])
    data = json.loads(render_json(with_checks, "url"))
    assert data["checks"] == [
        {"name": "Safe Browsing", "status": "denied"}, {"name": "DNS/TLS", "status": "ok"},
    ]
    text = render_text(with_checks, "url")
    assert "Checks:\n- Safe Browsing: denied\n- DNS/TLS: ok\n" in text
    assert text.index("Reasons:") < text.index("Checks:") < text.index("Scores are")
    # Everything else is the same as without checks.
    assert text.replace("Checks:\n- Safe Browsing: denied\n- DNS/TLS: ok\n", "") == \
        render_text(base, "url")
    stripped = {k: v for k, v in data.items() if k not in ("checks", "generated_at")}
    plain = json.loads(render_json(base, "url"))
    plain.pop("generated_at")
    assert stripped == plain
