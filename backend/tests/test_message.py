"""Tests for MessageAnalyzer. Offline, headless, no real user data directory."""
from __future__ import annotations

import pytest

from backend.core.message import MAX_MESSAGE_LENGTH, MessageAnalyzer
from backend.exceptions import InvalidInputError


@pytest.fixture
def analyzer() -> MessageAnalyzer:
    return MessageAnalyzer()


def score(analyzer: MessageAnalyzer, text: str) -> int:
    return analyzer.analyze(text).score


# ---------------------------------------------------------------- examples


def test_genuine_otp_notice_is_safe(analyzer):
    report = analyzer.analyze("Your OTP is 4821, do not share it")
    assert report.score == 0
    assert report.level == "Safe"
    assert not any("OTP" in r for r in report.reasons)


@pytest.mark.parametrize("text", ["abhi mil kar baat karte hain", "jaldi aana yaar", "abhi abhi"])
def test_lone_urgency_word_is_safe(analyzer, text):
    assert score(analyzer, text) == 0


def test_roman_urdu_prize_sms_with_bad_link_is_dangerous(analyzer):
    text = "Mubarak! BISP 8171 inam jeeta. NADRA verification ke liye abhi click karein http://bisp-claim.xyz"
    report = analyzer.analyze(text)
    # prize 25 + urgency 15 + authority 15 + link 15 + risky link 10
    assert report.score == 80
    assert report.level == "Dangerous"


def test_english_otp_request_with_link_is_dangerous(analyzer):
    report = analyzer.analyze("Please send the OTP to verify your bank account http://bank-verify.xyz")
    # OTP 30 + authority 15 + link 15 + risky link 10
    assert report.score == 70
    assert report.level == "Dangerous"


@pytest.mark.parametrize("bad", ["", "   \n", None, 42, b"abc", "a" * (MAX_MESSAGE_LENGTH + 1)])
def test_invalid_input_raises(analyzer, bad):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(bad)


def test_max_length_message_accepted(analyzer):
    assert score(analyzer, "a" * MAX_MESSAGE_LENGTH) == 0


# ------------------------------------------------------------ rule points


@pytest.mark.parametrize(
    "text",
    ["Please send the OTP now please", "OTP batain", "code bhejain", "pin batain"],
)
def test_otp_request_scores_30(analyzer, text):
    assert score(analyzer, text) == 30


@pytest.mark.parametrize("text", ["You have won a prize", "inam jeeta hai aapne", "lucky draw winner"])
def test_prize_scores_25_once(analyzer, text):
    assert score(analyzer, text) == 25


@pytest.mark.parametrize("text", ["abhi click karein", "abhi jaldi", "act now, hurry", "click now"])
def test_urgency_scores_15(analyzer, text):
    assert score(analyzer, text) == 15


@pytest.mark.parametrize("text", ["Contact NADRA office", "message from your bank"])
def test_authority_scores_15(analyzer, text):
    assert score(analyzer, text) == 15


@pytest.mark.parametrize("text", ["visit https://example.com/page", "see www.example.com", "go to example.com"])
def test_clean_link_scores_15(analyzer, text):
    assert score(analyzer, text) == 15


# ------------------------------------------------------------ link bonus


def _links(n: int) -> str:
    return "see " + " ".join(f"http://site{i}.xyz" for i in range(n))


@pytest.mark.parametrize("n, expected", [(1, 25), (2, 35), (3, 45), (4, 45), (6, 45)])
def test_property_8_linked_url_bonus_capped_at_30(analyzer, n, expected):
    """**Validates: Requirements 4.6**"""
    report = analyzer.analyze(_links(n))
    assert report.score == expected  # link 15 + min(n, 3) * 10
    assert any("linked address" in r for r in report.reasons)


def test_property_8_bonus_reason_listed_once(analyzer):
    """**Validates: Requirements 4.6**"""
    reasons = analyzer.analyze(_links(4)).reasons
    assert sum("linked address" in r for r in reasons) == 1


def test_low_score_links_give_no_bonus(analyzer):
    # https + suspicious TLD = 20, below the 30 threshold
    report = analyzer.analyze("see https://a.xyz and https://b.xyz")
    assert report.score == 15
    assert not any("linked address" in r for r in report.reasons)


def test_unparseable_link_is_skipped(analyzer):
    report = analyzer.analyze("see http://[::1 for details")
    assert report.score == 15


def test_known_bad_in_composed_url_analyzer_raises_bonus():
    seen: list[str] = []

    def is_bad(host: str) -> bool:
        seen.append(host)
        return host == "plain-looking.example"

    text = "visit https://plain-looking.example"
    assert MessageAnalyzer(is_known_bad=is_bad).analyze(text).score == 25
    assert seen == ["plain-looking.example"]
    assert MessageAnalyzer().analyze(text).score == 15


# ----------------------------------------------------- approved phrases


def _with(mapping):
    return MessageAnalyzer(approved_phrases=lambda: mapping)


def test_property_5_regex_metacharacters_are_literal():
    """**Validates: Requirements 4.9, 14.4**"""
    analyzer = _with({"OTP request": ["a+b (c)*"]})
    assert analyzer.analyze("hello a+b (c)* there").score == 30
    assert analyzer.analyze("hello aab c there").score == 0


def test_property_5_dot_is_not_a_wildcard():
    """**Validates: Requirements 4.9, 14.4**"""
    analyzer = _with({"prize bait": ["x.z"]})
    assert analyzer.analyze("see xyz").score == 0
    assert analyzer.analyze("see x.z").score == 25


def test_property_5_case_and_whitespace_normalized():
    """**Validates: Requirements 4.9, 14.4**"""
    analyzer = _with({"Prize Bait": ["Send  Cash   Now"]})
    assert analyzer.analyze("please SEND cash\nnow").score == 25


@pytest.mark.parametrize(
    "category, points",
    [("OTP request", 30), ("prize bait", 25), ("urgency", 15), ("authority", 15), ("otp-request", 30)],
)
def test_property_5_category_points_are_fixed(category, points):
    """**Validates: Requirements 4.9, 14.4**"""
    assert _with({category: ["magic words"]}).analyze("some magic words here").score == points


@pytest.mark.parametrize("category", ["call-script", "unknown"])
def test_property_5_unscored_categories_add_nothing(category):
    """**Validates: Requirements 4.9, 14.4**"""
    assert _with({category: ["magic words"]}).analyze("some magic words here").score == 0


def test_property_5_phrase_does_not_double_count_rule():
    """**Validates: Requirements 4.9, 14.4**"""
    analyzer = _with({"OTP request": ["send the otp"]})
    assert analyzer.analyze("please send the OTP").score == 30


def test_property_5_empty_and_blank_phrases_ignored():
    """**Validates: Requirements 4.9, 14.4**"""
    assert _with({"prize bait": ["", "   "]}).analyze("hello there").score == 0


def test_property_5_multiple_categories_add_independently():
    """**Validates: Requirements 4.9, 14.4**"""
    analyzer = _with({"OTP request": ["alpha beta"], "prize bait": ["gamma delta"]})
    assert analyzer.analyze("alpha beta and gamma delta").score == 55


# ------------------------------------------- review fixes: preservation (3.1, 3.12)
# Scores observed on the unfixed code for messages whose links are valid http(s) URLs.


@pytest.mark.parametrize(
    "text, expected",
    [
        ("visit https://example.com/page", 15),
        ("see http://example.com", 15),
        ("login at http://jazzcash-verify.xyz/login now", 40),
        ("check https://bit.ly/abc", 15),
        ("go to http://192.168.1.1/admin", 25),
        ("pay at https://www.jazzcash.com.pk today", 30),
        ("see https://user@evil.example.com/x", 15),
        ("visit http://a.b.c.d.example.com", 25),
    ],
)
def test_valid_link_message_scores_unchanged(analyzer, text, expected):
    """**Validates: Requirements 3.1**"""
    assert score(analyzer, text) == expected
