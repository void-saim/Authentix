"""Tests for advisory-page phrase extraction (no Qt, no network)."""

from __future__ import annotations

import pytest

from backend.updater import parsers
from backend.updater.parsers import (
    MAX_CANDIDATES,
    MAX_INPUT_CHARS,
    extract_candidate_phrases,
    is_valid_phrase,
    normalize_phrase,
    suggest_category,
)
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)


def sentence_of(length: int) -> str:
    """A trigger sentence of exactly ``length`` characters."""
    return "otp " + "x" * (length - 4)


# -- HTML handling ---------------------------------------------------------------
def test_trigger_sentences_kept_and_others_dropped():
    html = (
        "<p>Never share your OTP with anyone.</p>"
        "<p>The weather is nice today in Lahore.</p>"
        "<p>You have won a PRIZE, claim it now!</p>"
    )
    assert extract_candidate_phrases(html) == [
        "never share your otp with anyone",
        "you have won a prize, claim it now",
    ]


def test_trigger_words_need_word_boundaries():
    assert extract_candidate_phrases("<p>The spinning wheel is turning around.</p>") == []


@pytest.mark.parametrize("tag", ["script", "style", "noscript", "template"])
def test_ignored_tags_are_not_read(tag):
    html = f"<p>ok text</p><{tag}>never send the otp to anyone here</{tag}><p>tail</p>"
    assert extract_candidate_phrases(html) == []


def test_text_after_an_ignored_tag_is_read_again():
    html = "<script>var a = 1;</script><p>Your account is blocked today</p>"
    assert extract_candidate_phrases(html) == ["your account is blocked today"]


@pytest.mark.parametrize(
    "html",
    [
        "<div><p>unclosed <b>otp request here</div></span><<>>&bad; &#xZZ;",
        "<script>never closed otp request here",
        "</p></div><p",
        "<!-- otp request here",
        "\x00\x01<p>otp request here</p>",
        "",
    ],
)
def test_malformed_html_does_not_raise(html):
    result = extract_candidate_phrases(html)
    assert isinstance(result, list)


@pytest.mark.parametrize("value", [None, 5, b"otp request here", ["otp"]])
def test_non_string_input_gives_empty_list(value):
    assert extract_candidate_phrases(value) == []


def test_inline_tags_split_sentences():
    assert extract_candidate_phrases("<p>Never share <b>your otp</b> today please</p>") == []


# -- normalization ----------------------------------------------------------------
@pytest.mark.parametrize(
    "raw, expected",
    [
        ("  Send   THE\tOTP\nnow  ", "send the otp now"),
        ("\u2022 Your PIN is blocked: ", "your pin is blocked"),
        ('"(Verify your account)"', "verify your account"),
        ("ALREADY clean", "already clean"),
        (None, ""),
        (5, ""),
    ],
)
def test_normalize_phrase(raw, expected):
    assert normalize_phrase(raw) == expected


# -- Property 5 (length): phrases are 10..80 characters ------------------------------
@pytest.mark.parametrize("length, kept", [(9, False), (10, True), (80, True), (81, False)])
def test_candidate_length_bounds(length, kept):
    found = extract_candidate_phrases(f"<p>{sentence_of(length)}</p>")
    assert (found == [sentence_of(length)]) is kept
    assert found == ([sentence_of(length)] if kept else [])


@pytest.mark.parametrize("length, valid", [(9, False), (10, True), (80, True), (81, False)])
def test_is_valid_phrase_bounds(length, valid):
    assert is_valid_phrase("a" * length) is valid


def test_is_valid_phrase_measures_the_normalized_text():
    assert not is_valid_phrase("   short   ")
    assert is_valid_phrase("  " + "a" * 10 + "  ")
    assert not is_valid_phrase("a" * 8 + " ;,  ")  # punctuation stripped -> 8
    assert not is_valid_phrase(None)


# -- unsafe sentences ----------------------------------------------------------------
def test_urls_are_removed_before_sentence_splitting():
    html = "<p>Visit http://evil.example/login?x=1 to verify your account today</p>"
    found = extract_candidate_phrases(html)
    assert found == ["visit to verify your account today"]
    assert all("http" not in p and "evil" not in p for p in found)


def test_www_links_are_removed():
    found = extract_candidate_phrases("<p>Go to www.evil.example now to verify your bank</p>")
    assert found == ["go to now to verify your bank"]


@pytest.mark.parametrize(
    "text",
    [
        "the http protocol is used to verify the bank",
        "see ftp://x://y to verify your account",
        "never share otp\x07 request please",
    ],
)
def test_unsafe_sentences_dropped(text):
    assert extract_candidate_phrases(f"<p>{text}</p>") == []


# -- dedupe and caps -------------------------------------------------------------------
def test_duplicates_are_removed_case_insensitively():
    html = "<p>Verify your account now</p><p>VERIFY   your account NOW!</p><p>verify your account now</p>"
    assert extract_candidate_phrases(html) == ["verify your account now"]


def test_candidate_cap_is_200():
    html = "".join(f"<p>otp number {i:04d} please</p>" for i in range(MAX_CANDIDATES + 50))
    found = extract_candidate_phrases(html)
    assert len(found) == MAX_CANDIDATES == 200
    assert found[0] == "otp number 0000 please"


def test_input_is_capped_at_one_million_chars():
    assert MAX_INPUT_CHARS == 1_000_000
    sentence = "<p>verify your account now</p>"
    pad = " " * (MAX_INPUT_CHARS - len(sentence))
    assert extract_candidate_phrases(sentence + pad + sentence.replace("verify", "confirm")) == [
        "verify your account now"
    ]
    beyond = pad + " " * len(sentence) + sentence
    assert extract_candidate_phrases(beyond) == []


# -- suggest_category ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "phrase, category",
    [
        ("send the otp to us now", "otp_request"),
        ("otp batain abhi", "otp_request"),
        ("you have won a prize today", "prize_bait"),
        ("bisp 8171 inam jeeta", "prize_bait"),
        ("your account will be blocked", "call_script"),
        ("install anydesk on your phone", "call_script"),
        ("reply immediately to this message", "urgency"),
        ("act now before it is late", "urgency"),
        ("visit your nearest branch today", "authority"),
        ("nadra officer will contact you", "authority"),
    ],
)
def test_suggest_category(phrase, category):
    assert suggest_category(phrase) == category


def test_suggest_category_defaults_to_authority_for_other_text():
    assert suggest_category("") == "authority"
    assert suggest_category(None) == "authority"
    assert suggest_category("completely unrelated words") == "authority"


def test_module_limits():
    assert (parsers.MIN_PHRASE_CHARS, parsers.MAX_PHRASE_CHARS) == (10, 80)
