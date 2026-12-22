"""Audit tests for message and call scoring (task 3.5): only gaps not covered elsewhere."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.core.call_script import CallScriptAnalyzer
from backend.core.message import MessageAnalyzer

PRIZE = "The message looks like prize or money bait."


@pytest.mark.parametrize(
    "text",
    [
        "Your account balance is Rs. 500.",
        "You paid 2,000 rupees to Ali. Thank you.",
        "Payment of Rs. 1200 received.",
    ],
)
def test_plain_currency_words_are_not_prize_bait(text):
    assert PRIZE not in MessageAnalyzer().analyze(text).reasons


def test_currency_with_real_bait_still_fires():
    report = MessageAnalyzer().analyze("Congratulations! You won Rs. 25,000 BISP prize")
    assert PRIZE in report.reasons


@pytest.mark.parametrize(
    "text",
    ["Don't send your pin to anyone", "never share the OTP", "I will not share the code"],
)
def test_otp_warnings_do_not_fire_otp_rule(text):
    assert MessageAnalyzer().analyze(text).score == 0


def test_roman_urdu_scam_with_lookalike_link_is_dangerous():
    text = ("Aap ka JazzCash account block ho jayega. Apna pin batain "
            "jaldi http://jazzcash-verify.xyz/login")
    report = MessageAnalyzer().analyze(text)
    assert report.level == "Dangerous"
    assert any("OTP or PIN" in r for r in report.reasons)


@pytest.mark.parametrize(
    "script",
    ["this is a reminder about your dentist appointment", "I bank at HBL",
     "Please bring your cnic to the office tomorrow"],
)
def test_ordinary_calls_score_zero(script):
    assert CallScriptAnalyzer().analyze(script).score == 0


def test_roman_urdu_call_scam_is_dangerous():
    text = "Main NADRA se bol raha hun. Aap ka sim block ho jayega. Code batain aur paise bhejain."
    assert CallScriptAnalyzer().analyze(text).level == "Dangerous"


@settings(max_examples=100, deadline=None)
@given(
    flags=st.lists(st.booleans(), min_size=0, max_size=8),
)
def test_property_23_link_bonus_follows_cap(flags):
    """Feature: authentix-upgrade, Property 23: Message link bonus follows the documented cap

    **Validates: Requirements 19.1, 19.2**
    """
    links = [
        f"http://site{i}.xyz" if risky else f"https://example{i}.com/page"
        for i, risky in enumerate(flags)
    ]
    text = "see " + " ".join(links) if links else "see you soon"
    r = sum(flags)
    expected = (15 if links else 0) + 10 * min(r, 3)
    assert MessageAnalyzer().analyze(text).score == expected
