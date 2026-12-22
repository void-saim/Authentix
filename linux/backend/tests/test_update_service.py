"""Tests for UpdateService with a fake fetcher (no network, in-memory database)."""

from __future__ import annotations

import inspect

import pytest

from backend.storage.threat_db import ThreatDatabase
from backend.exceptions import InvalidInputError, UpdateError
from backend.services.scan_service import ScanService
from backend.updater import update_service as update_module
from backend.updater.sources import KIND_ADVISORY, KIND_FEED, SOURCES, Source
from backend.updater.update_service import NO_SOURCE_MESSAGE, UpdateService
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)

FEED_SRC = Source("TestFeed", "https://feed.test/feed.txt", KIND_FEED)
ADV_SRC = Source("TestAdvisory", "https://advisory.test/page", KIND_ADVISORY)
FEED_TEXT = "\n".join(
    [
        "https://jazzcash-login.xyz/a",
        "https://plain-scam.example/b",
        "https://x.pages.dev/c",
        "https://hbl.com/official",
        "http://1.2.3.4/ip",
        "https://bit.ly/short",
    ]
)
ADVISORY_TEXT = (
    "<p>Never share your OTP with anyone.</p>"
    "<p>You have won a prize today!</p>"
    "<script>send the otp to this script now</script>"
)


class FakeFetcher:
    """Serves canned text per URL and records every requested URL."""

    def __init__(self, pages: dict[str, object]):
        self.pages = pages
        self.requested: list[str] = []

    def fetch_text(self, url: str) -> str:
        self.requested.append(url)
        page = self.pages[url]
        if isinstance(page, BaseException):
            raise page
        return page


@pytest.fixture(autouse=True)
def logged(monkeypatch):
    """Capture log_unexpected calls instead of writing to the user data dir."""
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        update_module,
        "log_unexpected",
        lambda exc, context=None: calls.append((type(exc).__name__, context)),
    )
    return calls


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def make_service(db, pages, sources=(FEED_SRC, ADV_SRC)):
    fetcher = FakeFetcher(pages)
    return UpdateService(db, fetcher=fetcher, sources=sources), fetcher


FULL_PAGES = {FEED_SRC.url: FEED_TEXT, ADV_SRC.url: ADVISORY_TEXT}


# -- counts and logging -----------------------------------------------------------
def test_successful_run_counts_and_records_log(db):
    svc, _ = make_service(db, FULL_PAGES)
    assert db.last_update() is None
    result = svc.check_for_updates()
    assert result.hosts_added == 3  # jazzcash-login.xyz, plain-scam.example, x.pages.dev
    assert result.pakistan_hosts == 1
    assert result.candidate_phrases == 2
    assert result.failed_sources == []
    assert result.messages == []
    assert [c.phrase for c in result.candidates] == [
        "never share your otp with anyone",
        "you have won a prize today",
    ]
    assert {c.source_name for c in result.candidates} == {"TestAdvisory"}
    assert [c.category for c in result.candidates] == ["call_script", "prize_bait"]
    assert db.last_update() is not None
    row = db._conn.execute("SELECT * FROM update_log").fetchall()
    assert len(row) == 1
    assert (row[0]["hosts_added"], row[0]["pakistan_hosts"],
            row[0]["candidate_phrases"], row[0]["failed_sources"]) == (3, 1, 2, 0)


def test_progress_callback_gets_source_names(db):
    svc, _ = make_service(db, FULL_PAGES)
    seen: list[str] = []
    svc.check_for_updates(progress=seen.append)
    assert seen == ["Checking TestFeed...", "Checking TestAdvisory..."]


def test_running_twice_adds_no_new_hosts_the_second_time(db):
    svc, _ = make_service(db, FULL_PAGES)
    assert svc.check_for_updates().hosts_added == 3
    assert svc.check_for_updates().hosts_added == 0
    assert db._conn.execute("SELECT COUNT(*) FROM update_log").fetchone()[0] == 2


# -- failures ------------------------------------------------------------------------
def test_one_failing_source_does_not_stop_the_others(db, logged):
    pages = {FEED_SRC.url: UpdateError("The update source sent too much data."),
             ADV_SRC.url: ADVISORY_TEXT}
    svc, fetcher = make_service(db, pages)
    result = svc.check_for_updates()
    assert fetcher.requested == [FEED_SRC.url, ADV_SRC.url]
    assert result.failed_sources == ["TestFeed"]
    assert result.messages == ["TestFeed: The update source sent too much data."]
    assert result.hosts_added == 0 and result.candidate_phrases == 2
    assert logged == [("UpdateError", "update_source")]
    row = db._conn.execute("SELECT failed_sources FROM update_log").fetchone()
    assert row[0] == 1


def test_failing_advisory_keeps_feed_results(db):
    pages = {FEED_SRC.url: FEED_TEXT, ADV_SRC.url: UpdateError("Could not reach advisory.test.")}
    svc, _ = make_service(db, pages)
    result = svc.check_for_updates()
    assert result.hosts_added == 3 and result.candidate_phrases == 0
    assert result.failed_sources == ["TestAdvisory"]


def test_all_sources_failing_raises_and_records_nothing(db):
    pages = {FEED_SRC.url: UpdateError("a"), ADV_SRC.url: UpdateError("b")}
    svc, _ = make_service(db, pages)
    svc.last_candidates = ["keep"]
    with pytest.raises(UpdateError) as info:
        svc.check_for_updates()
    assert info.value.user_message == NO_SOURCE_MESSAGE
    assert db.last_update() is None
    assert svc.last_candidates == ["keep"]
    assert db.is_known_bad("plain-scam.example") is False


def test_unsupported_source_kind_counts_as_failed(db):
    odd = Source("Odd", "https://odd.test/x", "mystery")
    svc, _ = make_service(db, {FEED_SRC.url: FEED_TEXT}, sources=(FEED_SRC, odd))
    result = svc.check_for_updates()
    assert result.failed_sources == ["Odd"]


# -- stored hosts ------------------------------------------------------------------------
def test_hosts_are_stored_as_full_hostnames_matched_exactly(db):
    svc, _ = make_service(db, FULL_PAGES)
    svc.check_for_updates()
    assert db.is_known_bad("x.pages.dev")
    assert not db.is_known_bad("y.pages.dev")
    assert not db.is_known_bad("pages.dev")
    assert not db.is_known_bad("deeper.x.pages.dev")
    assert db.is_known_bad("plain-scam.example") and db.is_known_bad("jazzcash-login.xyz")
    assert not db.is_known_bad("jazzcash.xyz")


def test_filtered_hosts_are_not_stored(db):
    svc, _ = make_service(db, FULL_PAGES)
    svc.check_for_updates()
    stored = {r[0] for r in db._conn.execute("SELECT domain FROM bad_domains WHERE kind='host'")}
    assert stored == {"jazzcash-login.xyz", "plain-scam.example", "x.pages.dev"}


# -- phrase candidates -----------------------------------------------------------------------
def test_candidates_are_not_persisted_until_approved(db):
    svc, _ = make_service(db, FULL_PAGES)
    result = svc.check_for_updates()
    assert db.list_custom_phrases() == []
    assert svc.last_candidates == result.candidates
    assert svc.approve_phrase(result.candidates[0].phrase, "otp_request") is True
    stored = db.list_custom_phrases()
    assert [r["phrase"] for r in stored] == [result.candidates[0].phrase]


def test_approved_phrases_are_not_suggested_again(db):
    svc, _ = make_service(db, FULL_PAGES)
    first = svc.check_for_updates()
    svc.approve_phrase(first.candidates[0].phrase, "otp_request")
    second = svc.check_for_updates()
    assert [c.phrase for c in second.candidates] == [first.candidates[1].phrase]
    assert svc.last_candidates == second.candidates


def test_duplicate_phrases_across_sources_are_suggested_once(db):
    other = Source("Other", "https://other.test/p", KIND_ADVISORY)
    pages = {ADV_SRC.url: ADVISORY_TEXT, other.url: ADVISORY_TEXT}
    svc, _ = make_service(db, pages, sources=(ADV_SRC, other))
    assert svc.check_for_updates().candidate_phrases == 2


@pytest.mark.parametrize("phrase", ["too short", "x" * 81, "", None])
def test_approve_rejects_bad_length(db, phrase):
    svc, _ = make_service(db, {})
    with pytest.raises(InvalidInputError):
        svc.approve_phrase(phrase, "urgency")


def test_approve_accepts_boundaries_rejects_bad_category_and_duplicates(db):
    svc, _ = make_service(db, {})
    assert svc.approve_phrase("a" * 10, "urgency") is True
    assert svc.approve_phrase("b" * 80, "authority") is True
    assert svc.approve_phrase("A" * 10, "urgency") is False  # same after casefolding
    with pytest.raises(InvalidInputError):
        svc.approve_phrase("valid phrase here", "nonsense")


# -- download only: no scan data in any request ---------------------------------------------
def test_update_api_takes_no_scan_input():
    assert list(inspect.signature(UpdateService.__init__).parameters) == [
        "self", "db", "fetcher", "sources",
    ]
    assert list(inspect.signature(UpdateService.check_for_updates).parameters) == [
        "self", "progress",
    ]


def test_requests_are_exactly_the_fixed_source_urls_even_after_scans(db):
    sentinel = "SENTINEL-scan-text-91f2"
    scans = ScanService(db)
    scans.scan_message(f"hello {sentinel} send the otp now")
    scans.scan_url(f"https://{sentinel}.example/")
    fetcher = FakeFetcher({s.url: "" for s in SOURCES})
    UpdateService(db, fetcher=fetcher).check_for_updates()
    assert fetcher.requested == [s.url for s in SOURCES]
    assert all(sentinel not in url for url in fetcher.requested)


# -- Property 5: approved phrases match as literal substrings (Validates 4.9, 14.4) --------
META_PHRASE = "zz.* qq(1)+[x]"


def _score(svc: ScanService, text: str) -> int:
    return svc.scan_message(text).score


@pytest.mark.parametrize(
    "category, points",
    [("otp_request", 30), ("prize_bait", 25), ("urgency", 15), ("authority", 15),
     ("call_script", 0)],
)
def test_property_5_regex_metacharacters_match_literally(db, category, points):
    scans = ScanService(db)
    updater = UpdateService(db, fetcher=FakeFetcher({}), sources=())
    literal = "hello ZZ.*   QQ(1)+[x] there"
    regex_lookalike = "hello zzabc qq1x there"
    assert _score(scans, literal) == 0
    assert updater.approve_phrase(META_PHRASE, category) is True
    assert _score(scans, literal) == points  # case and whitespace normalized
    assert _score(scans, regex_lookalike) == 0  # would match if used as a regex
    assert _score(scans, "hello zz.*qq(1)+[x] there") == 0  # whitespace is literal too
    (stored,) = db.list_custom_phrases()
    db.delete_custom_phrase(stored["id"])
    assert _score(scans, literal) == 0


def test_property_5_phrase_never_adds_more_than_its_category_points(db):
    scans = ScanService(db)
    db.add_custom_phrase(META_PHRASE, "prize_bait", "test")
    db.add_custom_phrase("another.* odd(phrase)", "prize_bait", "test")
    text = f"{META_PHRASE} and another.* odd(phrase)"
    assert _score(scans, text) == 25
