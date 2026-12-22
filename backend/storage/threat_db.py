"""SQLite store for scan history and known-bad domains (no Qt imports)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from platformdirs import user_data_dir

from backend.exceptions import DatabaseError, InvalidInputError

MAX_INPUT_CHARS = 100
HISTORY_LIMIT = 50
FEED_EXPIRY_DAYS = 30
FEED_CAP = 20_000

# Fictional seed domains only; none of these are real sites.
SEED_DOMAINS = (
    "jazzcash-verify-login.example",
    "easypaisa-prize-claim.example",
    "nadra-cnic-unblock.example",
    "bisp-8171-inam.example",
    "hbl-secure-update.example",
)

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        input_type TEXT NOT NULL,
        input_text TEXT NOT NULL,
        score INTEGER NOT NULL,
        level TEXT NOT NULL,
        timestamp TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS bad_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('seed', 'host')),
        source TEXT NOT NULL,
        added_at TEXT NOT NULL,
        UNIQUE (domain, kind)
    )""",
    """CREATE TABLE IF NOT EXISTS custom_phrases (
        id INTEGER PRIMARY KEY,
        phrase TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN
            ('otp_request', 'prize_bait', 'urgency', 'authority', 'call_script')),
        source TEXT,
        added_at TEXT NOT NULL,
        UNIQUE (phrase, category)
    )""",
    """CREATE TABLE IF NOT EXISTS update_log (
        id INTEGER PRIMARY KEY,
        ran_at TEXT NOT NULL,
        hosts_added INTEGER NOT NULL,
        pakistan_hosts INTEGER NOT NULL,
        candidate_phrases INTEGER NOT NULL,
        failed_sources INTEGER NOT NULL
    )""",
)

PHRASE_CATEGORIES = ("otp_request", "prize_bait", "urgency", "authority", "call_script")
PHRASE_MIN_CHARS = 10
PHRASE_MAX_CHARS = 80


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _normalize(domain: str) -> str:
    return domain.strip().casefold().rstrip(".")


def default_db_path() -> Path:
    """Return the default database file path, creating its folder.

    Raises DatabaseError when the folder cannot be created.
    """
    folder = Path(user_data_dir("authentix"))
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise DatabaseError() from None
    return folder / "authentix.db"


class ThreatDatabase:
    """Thread-safe wrapper around one shared SQLite connection."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        path = default_db_path() if db_path is None else db_path
        try:
            self._conn = sqlite3.connect(str(path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        except sqlite3.Error:
            raise DatabaseError() from None
        try:
            with self._lock, self._conn:
                for statement in _SCHEMA:
                    self._conn.execute(statement)
                self._seed()
        except sqlite3.Error:
            self._conn.close()
            raise DatabaseError() from None

    def _seed(self) -> None:
        stamp = _now().isoformat()
        self._conn.executemany(
            "INSERT OR IGNORE INTO bad_domains (domain, kind, source, added_at) "
            "VALUES (?, 'seed', 'seed', ?)",
            [(d, stamp) for d in SEED_DOMAINS],
        )

    def __enter__(self) -> "ThreatDatabase":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        """Close the connection; safe to call more than once."""
        try:
            with self._lock:
                self._conn.close()
        except sqlite3.Error:
            raise DatabaseError() from None

    def save_scan(self, input_type: str, input_text: str, score: int, level: str) -> None:
        """Store one scan, truncating the input to 100 characters."""
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    "INSERT INTO scans (input_type, input_text, score, level, timestamp) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (input_type, input_text[:MAX_INPUT_CHARS], score, level,
                     _now().isoformat()),
                )
        except (sqlite3.Error, TypeError):
            raise DatabaseError() from None

    def fetch_recent(self, limit: int = HISTORY_LIMIT) -> list[dict]:
        """Return up to ``limit`` most recent scans, newest first."""
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT id, input_type, input_text, score, level, timestamp "
                    "FROM scans ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        except sqlite3.Error:
            raise DatabaseError() from None
        return [dict(row) for row in rows]

    def clear_history(self) -> None:
        """Delete all stored scans."""
        try:
            with self._lock, self._conn:
                self._conn.execute("DELETE FROM scans")
        except sqlite3.Error:
            raise DatabaseError() from None

    def is_known_bad(self, domain: str) -> bool:
        """True if the host is an exact feed host or is/under a seed domain."""
        if not isinstance(domain, str):
            return False
        host = _normalize(domain)
        if not host:
            return False
        labels = host.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels))]
        marks = ",".join("?" for _ in candidates)
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT 1 FROM bad_domains WHERE "
                    "(kind = 'host' AND domain = ?) OR "
                    f"(kind = 'seed' AND domain IN ({marks})) LIMIT 1",
                    (host, *candidates),
                ).fetchone()
        except sqlite3.Error:
            raise DatabaseError() from None
        return row is not None

    def bulk_insert_hosts(self, hosts: list[str], source: str) -> int:
        """Insert feed hosts, expire old ones, enforce the cap; return new count."""
        stamp = _now()
        cutoff = (stamp - timedelta(days=FEED_EXPIRY_DAYS)).isoformat()
        try:
            cleaned = {h for h in (_normalize(x) for x in hosts) if h}
            with self._lock, self._conn:
                conn = self._conn
                conn.execute(
                    "DELETE FROM bad_domains WHERE kind = 'host' AND added_at < ?",
                    (cutoff,),
                )
                before = conn.execute(
                    "SELECT COUNT(*) FROM bad_domains WHERE kind = 'host'"
                ).fetchone()[0]
                conn.executemany(
                    "INSERT INTO bad_domains (domain, kind, source, added_at) "
                    "VALUES (?, 'host', ?, ?) "
                    "ON CONFLICT (domain, kind) DO UPDATE SET "
                    "added_at = excluded.added_at, source = excluded.source",
                    [(h, source, stamp.isoformat()) for h in sorted(cleaned)],
                )
                conn.execute(
                    "DELETE FROM bad_domains WHERE kind = 'host' AND id NOT IN ("
                    "SELECT id FROM bad_domains WHERE kind = 'host' "
                    "ORDER BY added_at DESC, id DESC LIMIT ?)",
                    (FEED_CAP,),
                )
                after = conn.execute(
                    "SELECT COUNT(*) FROM bad_domains WHERE kind = 'host'"
                ).fetchone()[0]
        except (sqlite3.Error, TypeError):
            raise DatabaseError() from None
        return max(0, after - before)

    def add_learned_host(self, host: str, source: str) -> bool:
        """Store one exact host learned online (e.g. source "safe-browsing").

        Returns False for an empty or malformed host. Only the exact host is
        stored, never a parent domain.
        """
        if not isinstance(host, str) or not isinstance(source, str):
            return False
        clean = _normalize(host)
        if not clean or any(c in clean for c in " /\\?#@:"):
            return False
        self.bulk_insert_hosts([clean], source)
        return True

    def add_custom_phrase(self, phrase: str, category: str, source: str | None = None) -> bool:
        """Store an approved phrase; return False if it already exists."""
        if category not in PHRASE_CATEGORIES:
            raise InvalidInputError("Choose a valid phrase category.")
        if not isinstance(phrase, str):
            raise InvalidInputError("Enter a phrase of 10 to 80 characters.")
        text = " ".join(phrase.casefold().split())
        if not PHRASE_MIN_CHARS <= len(text) <= PHRASE_MAX_CHARS:
            raise InvalidInputError("Enter a phrase of 10 to 80 characters.")
        try:
            with self._lock, self._conn:
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO custom_phrases "
                    "(phrase, category, source, added_at) VALUES (?, ?, ?, ?)",
                    (text, category, source, _now().isoformat()),
                )
                return cur.rowcount > 0
        except sqlite3.Error:
            raise DatabaseError() from None

    def list_custom_phrases(self) -> list[dict]:
        """Return all approved phrases, oldest first."""
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT id, phrase, category, source, added_at "
                    "FROM custom_phrases ORDER BY id"
                ).fetchall()
        except sqlite3.Error:
            raise DatabaseError() from None
        return [dict(row) for row in rows]

    def delete_custom_phrase(self, phrase_id: int) -> None:
        """Delete one approved phrase by id."""
        try:
            with self._lock, self._conn:
                self._conn.execute("DELETE FROM custom_phrases WHERE id = ?", (phrase_id,))
        except (sqlite3.Error, TypeError, OverflowError):
            raise DatabaseError() from None

    def approved_phrases(self) -> dict[str, list[str]]:
        """Return approved phrases grouped by category."""
        grouped: dict[str, list[str]] = {}
        for row in self.list_custom_phrases():
            grouped.setdefault(row["category"], []).append(row["phrase"])
        return grouped

    def record_update(
        self,
        hosts_added: int,
        pakistan_hosts: int,
        candidate_phrases: int,
        failed_sources: int,
    ) -> None:
        """Record one completed update run."""
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    "INSERT INTO update_log (ran_at, hosts_added, pakistan_hosts, "
                    "candidate_phrases, failed_sources) VALUES (?, ?, ?, ?, ?)",
                    (_now().isoformat(), hosts_added, pakistan_hosts,
                     candidate_phrases, failed_sources),
                )
        except (sqlite3.Error, TypeError, OverflowError):
            raise DatabaseError() from None

    def last_update(self) -> str | None:
        """Return the ISO timestamp of the latest update run, or None."""
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT ran_at FROM update_log ORDER BY id DESC LIMIT 1"
                ).fetchone()
        except sqlite3.Error:
            raise DatabaseError() from None
        return None if row is None else row["ran_at"]
