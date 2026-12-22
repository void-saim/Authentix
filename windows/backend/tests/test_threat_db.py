"""Tests for ThreatDatabase. Every database uses :memory: or tmp_path."""
import threading
from datetime import datetime, timedelta, timezone

import pytest

from backend.storage.threat_db import FEED_CAP, SEED_DOMAINS, ThreatDatabase
from backend.exceptions import DatabaseError


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


def _count(database, kind):
    return database._conn.execute(
        "SELECT COUNT(*) FROM bad_domains WHERE kind = ?", (kind,)
    ).fetchone()[0]


def test_insert_fetch_clear(db):
    db.save_scan("url", "http://a.example", 40, "Suspicious")
    db.save_scan("message", "hello", 0, "Safe")
    rows = db.fetch_recent()
    assert [r["input_type"] for r in rows] == ["message", "url"]
    assert rows[1]["score"] == 40 and rows[1]["level"] == "Suspicious"
    assert rows[0]["timestamp"]
    db.clear_history()
    assert db.fetch_recent() == []


def test_clear_history_keeps_bad_domains(db):
    db.save_scan("url", "x", 0, "Safe")
    db.clear_history()
    assert db.is_known_bad(SEED_DOMAINS[0])


@pytest.mark.parametrize("length, stored", [(99, 99), (100, 100), (101, 100), (500, 100)])
def test_input_truncated_to_100(db, length, stored):
    db.save_scan("message", "a" * length, 0, "Safe")
    assert len(db.fetch_recent()[0]["input_text"]) == stored


def test_fetch_recent_default_limit_50_newest_first(db):
    for i in range(60):
        db.save_scan("url", f"item{i}", 0, "Safe")
    rows = db.fetch_recent()
    assert len(rows) == 50
    assert rows[0]["input_text"] == "item59"
    assert rows[-1]["input_text"] == "item10"
    assert len(db.fetch_recent(5)) == 5


def test_file_database_persists(tmp_path):
    path = tmp_path / "t.db"
    with ThreatDatabase(path) as first:
        first.save_scan("url", "x", 1, "Safe")
    with ThreatDatabase(str(path)) as second:
        assert len(second.fetch_recent()) == 1
        assert second.is_known_bad(SEED_DOMAINS[0])  # seeding is idempotent


def test_seed_domains_are_fictional():
    assert SEED_DOMAINS
    assert all(d.endswith(".example") for d in SEED_DOMAINS)


def test_seed_matches_registered_domain_and_subdomains(db):
    seed = SEED_DOMAINS[0]
    assert db.is_known_bad(seed)
    assert db.is_known_bad("login." + seed)
    assert db.is_known_bad("a.b.c." + seed)
    assert not db.is_known_bad("x" + seed)
    assert not db.is_known_bad("example")


def test_feed_host_matches_exactly_only(db):
    db.bulk_insert_hosts(["evil.test"], "feed")
    assert db.is_known_bad("evil.test")
    assert not db.is_known_bad("sub.evil.test")
    assert not db.is_known_bad("test")


@pytest.mark.parametrize("probe", ["EVIL.Test", "evil.test.", "  Evil.TEST.  "])
def test_normalization_on_lookup(db, probe):
    db.bulk_insert_hosts(["evil.test"], "feed")
    assert db.is_known_bad(probe)


def test_normalization_on_insert(db):
    assert db.bulk_insert_hosts(["Evil.Test.", "evil.test", " ", ""], "feed") == 1
    assert db.is_known_bad("evil.test")


@pytest.mark.parametrize("value", ["", "   ", ".", None, 5])
def test_is_known_bad_rejects_empty_or_non_string(db, value):
    assert db.is_known_bad(value) is False


def test_bulk_insert_counts_only_new(db):
    assert db.bulk_insert_hosts(["a.test", "b.test"], "feed") == 2
    assert db.bulk_insert_hosts(["b.test", "c.test"], "feed") == 1
    assert db.bulk_insert_hosts([], "feed") == 0


def test_feed_cap_20000_and_seeds_not_counted(db):
    seeds_before = _count(db, "seed")
    hosts = [f"h{i}.test" for i in range(FEED_CAP + 5)]
    assert db.bulk_insert_hosts(hosts, "feed") == FEED_CAP
    assert _count(db, "host") == FEED_CAP
    assert _count(db, "seed") == seeds_before
    assert db.is_known_bad(SEED_DOMAINS[0])


def test_feed_cap_keeps_newest(db):
    db.bulk_insert_hosts(["old.test"], "feed")
    old = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    db._conn.execute("UPDATE bad_domains SET added_at = ? WHERE domain = 'old.test'", (old,))
    db.bulk_insert_hosts([f"h{i}.test" for i in range(FEED_CAP)], "feed")
    assert _count(db, "host") == FEED_CAP
    assert not db.is_known_bad("old.test")


@pytest.mark.parametrize("age_days, survives", [(29, True), (31, False), (365, False)])
def test_feed_expiry_after_30_days(db, age_days, survives):
    db.bulk_insert_hosts(["stale.test"], "feed")
    stamp = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()
    db._conn.execute("UPDATE bad_domains SET added_at = ? WHERE domain = 'stale.test'", (stamp,))
    db.bulk_insert_hosts(["fresh.test"], "feed")  # expiry runs on insert
    assert db.is_known_bad("stale.test") is survives
    assert db.is_known_bad("fresh.test")


def test_seeds_never_expire(db):
    db._conn.execute("UPDATE bad_domains SET added_at = '2000-01-01T00:00:00+00:00'")
    db.bulk_insert_hosts(["x.test"], "feed")
    assert db.is_known_bad(SEED_DOMAINS[0])


def test_reinserting_expired_host_refreshes_it(db):
    db.bulk_insert_hosts(["stale.test"], "feed")
    db._conn.execute(
        "UPDATE bad_domains SET added_at = '2000-01-01T00:00:00+00:00' "
        "WHERE domain = 'stale.test'"
    )
    db.bulk_insert_hosts(["stale.test"], "feed")
    assert db.is_known_bad("stale.test")


def test_two_thread_concurrent_saves(db):
    per_thread = 100

    def work(tag):
        for i in range(per_thread):
            db.save_scan("url", f"{tag}{i}", 0, "Safe")

    threads = [threading.Thread(target=work, args=(t,)) for t in "ab"]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(db.fetch_recent(1000)) == 2 * per_thread


def _assert_generic(exc):
    text = exc.value.user_message.upper()
    assert exc.value.user_message
    for word in ("SELECT", "INSERT", "DELETE", "SQL", "TABLE"):
        assert word not in text


def test_dropped_table_raises_database_error(db):
    db._conn.execute("DROP TABLE scans")
    for call in (
        lambda: db.save_scan("url", "x", 0, "Safe"),
        lambda: db.fetch_recent(),
        lambda: db.clear_history(),
    ):
        with pytest.raises(DatabaseError) as exc:
            call()
        _assert_generic(exc)


def test_dropped_bad_domains_raises_database_error(db):
    db._conn.execute("DROP TABLE bad_domains")
    with pytest.raises(DatabaseError) as exc:
        db.is_known_bad("a.test")
    _assert_generic(exc)
    with pytest.raises(DatabaseError):
        db.bulk_insert_hosts(["a.test"], "feed")


def test_bad_argument_type_raises_database_error(db):
    with pytest.raises(DatabaseError):
        db.save_scan("url", None, 0, "Safe")
    with pytest.raises(DatabaseError):
        db.bulk_insert_hosts(None, "feed")


def test_closed_connection_raises_database_error():
    database = ThreatDatabase(":memory:")
    database.close()
    database.close()  # safe to repeat
    with pytest.raises(DatabaseError) as exc:
        database.fetch_recent()
    _assert_generic(exc)


def test_unopenable_path_raises_database_error(tmp_path):
    with pytest.raises(DatabaseError):
        ThreatDatabase(tmp_path / "missing_dir" / "t.db")


def test_context_manager_closes_connection():
    with ThreatDatabase(":memory:") as database:
        database.save_scan("url", "x", 0, "Safe")
        assert len(database.fetch_recent()) == 1
    with pytest.raises(DatabaseError):
        database.fetch_recent()


def test_corrupt_database_file_raises_database_error(tmp_path):
    path = tmp_path / "bad.db"
    path.write_bytes(b"this is not a sqlite database file" * 200)
    with pytest.raises(DatabaseError):
        ThreatDatabase(path)


def test_default_path_uses_user_data_folder(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.storage.threat_db.user_data_dir", lambda _name: str(tmp_path / "data"))
    with ThreatDatabase() as database:
        assert database.is_known_bad(SEED_DOMAINS[0])
    assert (tmp_path / "data" / "authentix.db").is_file()


def test_phrase_and_update_log_round_trip(db):
    assert db.add_custom_phrase("send your otp now", "otp_request", "test") is True
    assert db.add_custom_phrase("send your otp now", "otp_request") is False
    assert db.approved_phrases() == {"otp_request": ["send your otp now"]}
    db.record_update(3, 1, 2, 0)
    assert db.last_update()
    db.delete_custom_phrase(db.list_custom_phrases()[0]["id"])
    assert db.list_custom_phrases() == []


def test_dropped_phrase_and_log_tables_raise_database_error(db):
    db._conn.execute("DROP TABLE custom_phrases")
    db._conn.execute("DROP TABLE update_log")
    calls = (
        lambda: db.add_custom_phrase("send your otp now", "otp_request"),
        lambda: db.list_custom_phrases(),
        lambda: db.delete_custom_phrase(1),
        lambda: db.record_update(1, 1, 1, 1),
        lambda: db.last_update(),
    )
    for call in calls:
        with pytest.raises(DatabaseError) as exc:
            call()
        _assert_generic(exc)


# ------------------------------------------- review fixes: bug condition C5
# Exploration test for bugfix.md 1.6 (design.md Property 5).


def test_default_db_path_oserror_is_database_error(tmp_path, monkeypatch):
    from backend.storage import threat_db
    from backend.services.scan_service import ScanService

    blocker = tmp_path / "file.txt"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(
        threat_db, "user_data_dir", lambda *args, **kwargs: str(blocker / "data")
    )
    with pytest.raises(DatabaseError):
        ThreatDatabase()
    with pytest.raises(DatabaseError):
        ScanService()
