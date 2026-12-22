"""Threat-data updater service. No Qt imports.

Download only: the service issues GET requests to the fixed ``SOURCES`` list
through ``HttpsFetcher`` and never receives scan text, files, or history, so
nothing of the user's can be sent anywhere.

Phrase suggestions are kept in memory (``last_candidates``) and are NOT
written to the database until the user approves them. Advisory pages are
untrusted text; storing them first would let unreviewed content sit in the
same table that the message analyzer reads, so only an explicit approval
(``approve_phrase``) persists a phrase. Rejecting a suggestion just discards
it.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, NamedTuple

from backend.storage.threat_db import ThreatDatabase
from backend.exceptions import AuthentixError, UpdateError
from backend.logging_setup import log_unexpected
from backend.updater import filters, parsers
from backend.updater.fetcher import HttpsFetcher
from backend.updater.sources import KIND_ADVISORY, KIND_FEED, SOURCES, Source

NO_SOURCE_MESSAGE = "No update source could be reached."


class Candidate(NamedTuple):
    """One suggested phrase awaiting review."""

    phrase: str
    category: str
    source_name: str


@dataclass(frozen=True)
class UpdateResult:
    """Outcome of one update run."""

    hosts_added: int
    pakistan_hosts: int
    candidate_phrases: int
    failed_sources: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    ran_at: str = ""


class UpdateService:
    """Downloads threat data on request and stores filtered hosts."""

    def __init__(
        self,
        db: ThreatDatabase,
        fetcher: Any | None = None,
        sources: tuple[Source, ...] = SOURCES,
    ) -> None:
        self._db = db
        self._fetcher = HttpsFetcher() if fetcher is None else fetcher
        self._sources = tuple(sources)
        self.last_candidates: list[Candidate] = []

    @property
    def db(self) -> ThreatDatabase:
        """The threat database this service writes to."""
        return self._db

    @property
    def sources(self) -> tuple[Source, ...]:
        """The fixed sources this service contacts."""
        return self._sources

    def check_for_updates(
        self, progress: Callable[[str], None] | None = None
    ) -> UpdateResult:
        """Fetch every source; skip failures; return counts and suggestions."""
        notify = progress if progress is not None else (lambda _text: None)
        approved = {row["phrase"] for row in self._db.list_custom_phrases()}
        hosts_added = 0
        pakistan_hosts = 0
        succeeded = 0
        failed: list[str] = []
        messages: list[str] = []
        candidates: list[Candidate] = []
        seen: set[str] = set()

        for source in self._sources:
            notify(f"Checking {source.name}...")
            try:
                if source.kind == KIND_FEED:
                    text = self._fetcher.fetch_text(source.url)
                    result = filters.filter_feed(text)
                    hosts_added += self._db.bulk_insert_hosts(result.hosts, source.name)
                    pakistan_hosts += result.pakistan_relevant
                elif source.kind == KIND_ADVISORY:
                    text = self._fetcher.fetch_text(source.url)
                    for phrase in parsers.extract_candidate_phrases(text):
                        if phrase in approved or phrase in seen:
                            continue
                        seen.add(phrase)
                        candidates.append(
                            Candidate(phrase, parsers.suggest_category(phrase), source.name)
                        )
                else:
                    raise UpdateError("The update source type is not supported.")
            except AuthentixError as exc:
                # Context is a constant label; the URL and body are never logged.
                log_unexpected(exc, context="update_source")
                failed.append(source.name)
                messages.append(f"{source.name}: {exc.user_message}")
                notify(messages[-1])
                continue
            succeeded += 1

        if succeeded == 0:
            raise UpdateError(NO_SOURCE_MESSAGE)

        self._db.record_update(hosts_added, pakistan_hosts, len(candidates), len(failed))
        self.last_candidates = list(candidates)
        return UpdateResult(
            hosts_added=hosts_added,
            pakistan_hosts=pakistan_hosts,
            candidate_phrases=len(candidates),
            failed_sources=failed,
            messages=messages,
            candidates=candidates,
            ran_at=datetime.now(timezone.utc).isoformat(),
        )

    def approve_phrase(self, phrase: str, category: str, source: str = "update") -> bool:
        """Persist an approved phrase; False if it already exists.

        Raises InvalidInputError for a bad phrase length or category.
        """
        return self._db.add_custom_phrase(phrase, category, source)
