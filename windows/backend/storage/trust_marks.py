"""User trust marks stored as JSON, separate from the scan history database."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from backend.logging_setup import log_unexpected

STATUSES = ("Safe", "Suspicious", "Dangerous")
DATA_DIR_ENV = "AUTHENTIX_DATA_DIR"
MARKS_FILENAME = "user_trust_marks.json"


def data_dir() -> Path:
    """``backend/data/`` directory, overridable with ``AUTHENTIX_DATA_DIR``."""
    override = os.environ.get(DATA_DIR_ENV)
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[1] / "data"


@dataclass(frozen=True)
class TrustMark:
    domain: str
    status: str  # one of STATUSES
    date_added: str  # ISO 8601 UTC


def _clean_domain(domain: str) -> str:
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain must be a non-empty string")
    return domain.strip().lower()


def _clean_status(status: str) -> str:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    return status


class TrustMarkRepository:
    def __init__(self, path: Path | None = None) -> None:
        self._path = Path(path) if path is not None else data_dir() / MARKS_FILENAME
        self._lock = threading.Lock()
        self._marks: dict[str, TrustMark] = self._load()

    @property
    def path(self) -> Path:
        return self._path

    def _load(self) -> dict[str, TrustMark]:
        try:
            raw = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except (OSError, UnicodeDecodeError) as exc:
            log_unexpected(exc, "trust_marks_read")
            self._quarantine()
            return {}
        try:
            items = json.loads(raw)
            if not isinstance(items, list):
                raise ValueError("trust marks file must hold a list")
            marks: dict[str, TrustMark] = {}
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("trust mark entry must be an object")
                date_added = item["date_added"]
                if not isinstance(date_added, str):
                    raise ValueError("date_added must be a string")
                domain = _clean_domain(item["domain"])
                status = _clean_status(item["status"])
                marks[domain] = TrustMark(domain, status, date_added)
            return marks
        except (ValueError, KeyError, TypeError) as exc:
            log_unexpected(exc, "trust_marks_load")
            self._quarantine()
            return {}

    def _quarantine(self) -> None:
        backup = self._path.with_name(f"{self._path.name}.bad-{time.strftime('%Y%m%d-%H%M%S')}")
        counter = 0
        while backup.exists():
            counter += 1
            backup = self._path.with_name(
                f"{self._path.name}.bad-{time.strftime('%Y%m%d-%H%M%S')}-{counter}"
            )
        try:
            self._path.replace(backup)
        except OSError as exc:
            log_unexpected(exc, "trust_marks_backup")

    def _write(self, marks: dict[str, TrustMark]) -> None:
        payload = [
            {"domain": m.domain, "status": m.status, "date_added": m.date_added}
            for m in marks.values()
        ]
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(self._path.name + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._path)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def add_or_update(self, domain: str, status: str) -> TrustMark:
        domain = _clean_domain(domain)
        status = _clean_status(status)
        with self._lock:
            existing = self._marks.get(domain)
            date_added = (
                existing.date_added
                if existing is not None
                else datetime.now(timezone.utc).isoformat(timespec="seconds")
            )
            mark = TrustMark(domain, status, date_added)
            updated = {**self._marks, domain: mark}
            self._write(updated)
            self._marks = updated
            return mark

    def change_status(self, domain: str, status: str) -> TrustMark:
        domain = _clean_domain(domain)
        status = _clean_status(status)
        with self._lock:
            existing = self._marks.get(domain)
            if existing is None:
                raise KeyError(domain)
            mark = TrustMark(domain, status, existing.date_added)
            updated = {**self._marks, domain: mark}
            self._write(updated)
            self._marks = updated
            return mark

    def delete(self, domain: str) -> None:
        domain = _clean_domain(domain)
        with self._lock:
            if domain not in self._marks:
                return
            updated = {k: v for k, v in self._marks.items() if k != domain}
            self._write(updated)
            self._marks = updated

    def list(self) -> list[TrustMark]:
        with self._lock:
            return list(self._marks.values())

    def get(self, domain: str) -> TrustMark | None:
        try:
            key = _clean_domain(domain)
        except ValueError:
            return None
        with self._lock:
            return self._marks.get(key)
