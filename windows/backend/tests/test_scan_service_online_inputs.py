"""Online step for QR and message scans (task 2.8). Fake transport only."""
from __future__ import annotations

import pytest

from backend.storage.threat_db import ThreatDatabase
from backend.services.scan_service import ScanService
from backend.services.web_verifier import (
    ENV_SAFE_BROWSING_KEY,
    MODE_OFFLINE,
    MODE_ONLINE,
    SAFE_BROWSING_REASON,
    WebVerifier,
)
from backend.tests.helpers import qr_png, two_qr_png
from backend.tests.web_fakes import FakeTransport, fail

KEYS = {ENV_SAFE_BROWSING_KEY: "test-key"}
MATCH = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
HOST = "plain-example-site.example"
URL = f"https://{HOST}/page?token=secret"
MARKER = "UNIQUE-MESSAGE-MARKER-9137"


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def make(db, transport, enabled=True):
    verifier = WebVerifier(transport=transport, env=KEYS)
    service = ScanService(db=db, use_model=False, web_verifier=verifier)
    service.online_enabled = enabled
    return service


def offline(db):
    return ScanService(db=db, use_model=False)


# ---- QR -------------------------------------------------------------------

def test_qr_url_flagged_adds_75_and_learns_host(db):
    transport = FakeTransport(post=MATCH)
    png = qr_png(URL)
    base = offline(db).scan_qr(png)
    report = make(db, transport).scan_qr(png)
    assert report.score == min(100, base.score + 75)
    assert report.mode == MODE_ONLINE
    assert SAFE_BROWSING_REASON in report.reasons
    assert len(report.impacts) == len(report.reasons)
    assert db.is_known_bad(HOST)
    (call,) = [c for c in transport.calls if c[0] == "post_json"]
    sent = call[2]["threatInfo"]["threatEntries"][0]["url"]
    assert sent == f"https://{HOST}/page"


def test_qr_official_url_never_reaches_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_qr(qr_png("https://www.jazzcash.com.pk/"))
    assert transport.calls == []
    assert report.score == 0
    assert report.mode == MODE_OFFLINE


def test_qr_text_payload_never_reaches_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_qr(qr_png(f"hello {MARKER} nothing here"))
    assert transport.calls == []
    assert report.mode == MODE_OFFLINE


def test_qr_two_codes_verifies_only_riskiest(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_qr(
        two_qr_png("https://www.jazzcash.com.pk", "http://jazzcash-verify.xyz/login")
    )
    posts = [c for c in transport.calls if c[0] == "post_json"]
    assert len(posts) == 1
    assert "jazzcash-verify.xyz" in posts[0][2]["threatInfo"]["threatEntries"][0]["url"]
    assert report.score <= 100


def test_qr_transport_failure_keeps_step_a(db):
    png = qr_png(URL)
    base = offline(db).scan_qr(png)
    report = make(db, FakeTransport(post=fail("timeout"))).scan_qr(png)
    assert report.score == base.score
    assert report.mode == MODE_OFFLINE


def test_qr_without_verifier_unchanged(db):
    png = qr_png(URL)
    report = offline(db).scan_qr(png)
    assert report.mode is None
    assert "mode" not in report.to_dict()


# ---- Message ----------------------------------------------------------------

def test_message_flagged_link_adds_75_bounded_and_text_never_sent(db):
    transport = FakeTransport(post=MATCH)
    text = f"{MARKER} please see https://{HOST}/page?x=1 thanks"
    base = offline(db).scan_message(text)
    report = make(db, transport).scan_message(text)
    assert report.score == min(100, base.score + 75)
    assert report.mode == MODE_ONLINE
    assert db.is_known_bad(HOST)
    assert MARKER not in repr(transport.calls)
    assert "x=1" not in repr(transport.calls)


def test_message_two_links_adds_points_once(db):
    transport = FakeTransport(post=MATCH)
    text = f"Look https://{HOST}/a and https://other-example-site.example/b"
    base = offline(db).scan_message(text)
    report = make(db, transport).scan_message(text)
    assert report.score == min(100, base.score + 75)
    assert report.reasons.count(SAFE_BROWSING_REASON) == 1
    assert len([c for c in transport.calls if c[0] == "post_json"]) == 2


def test_message_verifies_at_most_three_links(db):
    transport = FakeTransport(post={})
    links = " ".join(f"https://site{i}-example.example/p" for i in range(6))
    make(db, transport).scan_message(f"see {links}")
    assert len([c for c in transport.calls if c[0] == "post_json"]) <= 3


def test_message_official_link_not_sent(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_message("Visit https://www.jazzcash.com.pk/ today")
    assert transport.calls == []
    assert report.mode == MODE_OFFLINE


def test_message_without_links_never_calls_transport(db):
    transport = FakeTransport(post=MATCH)
    report = make(db, transport).scan_message(f"{MARKER} hello there")
    assert transport.calls == []
    assert report.mode == MODE_OFFLINE


def test_message_transport_failure_keeps_step_a(db):
    text = f"see https://{HOST}/page"
    base = offline(db).scan_message(text)
    report = make(db, FakeTransport(post=fail("network"))).scan_message(text)
    assert report.score == base.score
    assert report.mode == MODE_OFFLINE


def test_message_without_verifier_unchanged(db):
    text = f"see https://{HOST}/page"
    report = offline(db).scan_message(text)
    assert report.mode is None
    assert "mode" not in report.to_dict()


def test_call_script_never_calls_transport(db):
    transport = FakeTransport(post=MATCH)
    make(db, transport).scan_call(f"Share your OTP {MARKER} https://{HOST}/x")
    assert transport.calls == []


def test_extract_links_public():
    from backend.core.message import MessageAnalyzer

    links = MessageAnalyzer().extract_links(f"go to https://{HOST}/a now")
    assert links == (f"https://{HOST}/a",)
    assert MessageAnalyzer().extract_links("no links here") == ()
