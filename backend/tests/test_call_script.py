"""Tests for CallScriptAnalyzer."""
from __future__ import annotations

import pytest

from backend.core.call_script import MAX_CALL_SCRIPT_LENGTH, CallScriptAnalyzer
from backend.exceptions import InvalidInputError

OTP = "Please tell me the OTP you just received."
BLOCK = "Your SIM will be blocked today."
AUTHORITY = "I am calling from NADRA."
PAYMENT = "You must pay the processing fee."
REMOTE = "Install AnyDesk on your phone."

RULE_POINTS = {OTP: 40, BLOCK: 30, AUTHORITY: 25, PAYMENT: 20, REMOTE: 20}


@pytest.fixture
def analyzer() -> CallScriptAnalyzer:
    return CallScriptAnalyzer()


@pytest.mark.parametrize(
    "script",
    [
        "Hello, this is your cousin. See you at dinner tonight.",
        "I deposited money at the bank yesterday",
    ],
)
def test_benign_call_scores_zero(analyzer, script):
    report = analyzer.analyze(script)
    assert report.score == 0
    assert report.level == "Safe"
    assert report.reasons == []


def test_full_scam_script_is_dangerous_and_capped(analyzer):
    script = (
        "I am calling from NADRA. Your CNIC will be blocked. Tell me the OTP, "
        "install AnyDesk and pay the processing fee."
    )
    report = analyzer.analyze(script)
    assert report.score == 100
    assert report.level == "Dangerous"
    assert len(report.reasons) == 5


@pytest.mark.parametrize("script,points", list(RULE_POINTS.items()))
def test_each_rule_adds_exact_points(analyzer, script, points):
    report = analyzer.analyze(script)
    assert report.score == points
    assert len(report.reasons) == 1


@pytest.mark.parametrize(
    "script",
    [
        "otp batain jaldi",
        "read out the otp please",
        "What is your OTP?",
        "code bhejain",
    ],
)
def test_otp_variants(analyzer, script):
    assert analyzer.analyze(script).score == 40


@pytest.mark.parametrize(
    "script,points",
    [
        ("Your account will be blocked", 30),
        ("aap ka sim band ho jayega", 30),
        ("It will be blocked", 0),  # block phrase without a target
        ("Your account is fine", 0),  # target without a block phrase
    ],
)
def test_block_needs_phrase_and_target(analyzer, script, points):
    assert analyzer.analyze(script).score == points


@pytest.mark.parametrize(
    "parts",
    [
        (OTP, BLOCK),
        (AUTHORITY, PAYMENT),
        (BLOCK, AUTHORITY, REMOTE),
        (OTP, PAYMENT, REMOTE),
    ],
)
def test_scores_sum_without_combination_bonus(analyzer, parts):
    """Property 3 applied to call scripts: score = min(100, sum of rule points)."""
    expected = min(100, sum(RULE_POINTS[p] for p in parts))
    report = analyzer.analyze(" ".join(parts))
    assert report.score == expected
    assert len(report.reasons) == len(parts)


@pytest.mark.parametrize(
    "data",
    ["", "   \n\t", None, 42, b"tell me the otp", ["tell me the otp"],
     "a" * (MAX_CALL_SCRIPT_LENGTH + 1)],
)
def test_invalid_input_raises(analyzer, data):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(data)


def test_max_length_is_accepted(analyzer):
    assert analyzer.analyze("a" * MAX_CALL_SCRIPT_LENGTH).score == 0
