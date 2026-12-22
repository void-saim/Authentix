"""Feature: authentix-upgrade, Property 5: Report impacts stay aligned with reasons."""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from backend.core.call_script import CallScriptAnalyzer
from backend.core.message import MessageAnalyzer
from backend.core.qr import QRAnalyzer
from backend.core.url import URLAnalyzer
from backend.tests.helpers import qr_png, two_qr_png

_PIECES = [
    "send your OTP now", "you won a prize", "urgent act now immediately",
    "State Bank notice", "http://jazzcash-verify.xyz/login", "http://bisp-8171.top",
    "https://www.jazzcash.com.pk/", "hello", "AnyDesk", "pay the fee",
    "we will block your SIM", "from the police officer",
]


def _aligned(report) -> None:
    assert len(report.impacts) == len(report.reasons)
    assert report.to_dict().get("impacts") is None or len(report.to_dict()["impacts"]) == len(
        report.reasons
    )


@settings(max_examples=100, deadline=None)
@given(st.lists(st.sampled_from(_PIECES), min_size=1, max_size=5))
def test_property_message_and_call_impacts_aligned(pieces):
    text = " ".join(pieces)
    for report in (MessageAnalyzer().analyze(text), CallScriptAnalyzer().analyze(text)):
        _aligned(report)
        assert all(i is not None and i > 0 for i in report.impacts)


@settings(max_examples=50, deadline=None)
@given(st.sampled_from(_PIECES[4:7]))
def test_property_url_impacts_aligned(url):
    _aligned(URLAnalyzer().analyze(url))


def test_message_link_bonus_is_summed_once():
    report = MessageAnalyzer().analyze("http://jazzcash-verify.xyz http://bisp-8171.top")
    idx = [i for i, r in enumerate(report.reasons) if "linked address" in r]
    assert len(idx) == 1
    assert report.impacts[idx[0]] == 20


def test_call_impacts_match_rule_points():
    report = CallScriptAnalyzer().analyze("Read out the OTP code or your SIM will be blocked")
    assert report.impacts == [40, 30]


def test_qr_intro_has_no_impact():
    report = QRAnalyzer().analyze(qr_png("http://jazzcash-verify.tk/x"))
    _aligned(report)
    assert report.impacts[0] is None
    assert all(i is not None for i in report.impacts[1:])


def test_qr_text_payload_and_multiple_codes_aligned():
    text_report = QRAnalyzer().analyze(qr_png("Send your OTP to claim the prize"))
    _aligned(text_report)
    assert text_report.impacts[0] is None
    multi = QRAnalyzer().analyze(two_qr_png("http://jazzcash-verify.tk/x", "hello world"))
    _aligned(multi)
    assert multi.impacts[0] is None
