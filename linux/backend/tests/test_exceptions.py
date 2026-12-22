"""Tests for the exception hierarchy and privacy-safe logging."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from backend.exceptions import (
    AnalysisError,
    AuthentixError,
    DatabaseError,
    InvalidInputError,
    UnsupportedFileError,
    UpdateError,
)
from backend.logging_setup import (
    LOG_FILE_NAME,
    LOGGER_NAME,
    configure_logging,
    log_unexpected,
    shutdown_logging,
)

SENTINEL = "SENTINEL-SECRET-9f3a7c"

ERROR_CLASSES = [
    InvalidInputError,
    UnsupportedFileError,
    AnalysisError,
    DatabaseError,
    UpdateError,
]


@pytest.fixture
def log_path(tmp_path: Path):
    """Configure logging into tmp_path and always detach the handler after."""
    path = configure_logging(tmp_path)
    try:
        yield path
    finally:
        shutdown_logging()


@pytest.mark.parametrize("cls", ERROR_CLASSES)
def test_subclasses_authentix_error_with_default_message(cls):
    assert issubclass(cls, AuthentixError)
    err = cls()
    assert isinstance(err.user_message, str) and err.user_message
    assert err.user_message == cls.default_message


@pytest.mark.parametrize("cls", [AuthentixError, *ERROR_CLASSES])
def test_custom_user_message_overrides_default(cls):
    err = cls("custom text")
    assert err.user_message == "custom text"
    assert str(err) == "custom text"


def _raise_with_literal_secret():
    raise AnalysisError("SENTINEL-SECRET-9f3a7c")  # SENTINEL-SECRET-9f3a7c


def _raise_with_variable_secret(secret: str):
    raise DatabaseError(secret)


def test_sentinel_in_source_line_not_logged(log_path):
    try:
        _raise_with_literal_secret()
    except AuthentixError as exc:
        log_unexpected(exc, "literal_case")
    shutdown_logging()

    text = log_path.read_text(encoding="utf-8")
    assert SENTINEL not in text
    assert "AnalysisError" in text
    assert "_raise_with_literal_secret" in text
    assert "[literal_case]" in text


def test_sentinel_in_message_not_logged(log_path):
    try:
        _raise_with_variable_secret(SENTINEL)
    except AuthentixError as exc:
        log_unexpected(exc)
    shutdown_logging()

    text = log_path.read_text(encoding="utf-8")
    assert SENTINEL not in text
    assert "DatabaseError" in text
    assert "_raise_with_variable_secret" in text


def test_log_file_created_in_given_dir(tmp_path):
    try:
        path = configure_logging(tmp_path)
        assert path == tmp_path / LOG_FILE_NAME
        assert path.exists()
    finally:
        shutdown_logging()


def test_configure_twice_does_not_duplicate_handlers(tmp_path):
    logger = logging.getLogger(LOGGER_NAME)
    try:
        configure_logging(tmp_path)
        configure_logging(tmp_path)
        # pytest attaches its own capture handlers, so count only ours.
        ours = [h for h in logger.handlers if isinstance(h, RotatingFileHandler)]
        assert len(ours) == 1
    finally:
        shutdown_logging()
    assert not [h for h in logger.handlers if isinstance(h, RotatingFileHandler)]


# ------------------------------------------- review fixes: bug condition C5
# Exploration test for bugfix.md 1.6 (design.md Property 5).


def test_configure_logging_unwritable_dir_returns_none(tmp_path, capsys):
    blocker = tmp_path / "file.txt"
    blocker.write_text("not a directory", encoding="utf-8")
    try:
        result = configure_logging(blocker / "logs")
        assert result is None
        handlers = [
            h for h in logging.getLogger(LOGGER_NAME).handlers
            if getattr(h, "_authentix_handler", False)
        ]
        assert len(handlers) == 1
        assert isinstance(handlers[0], logging.NullHandler)
        try:
            raise ValueError(SENTINEL)
        except ValueError as exc:
            log_unexpected(exc, "exploration")
        assert capsys.readouterr().err == ""
    finally:
        shutdown_logging()


# ------------------------------------------- review fixes: task 3.4 unit tests


def _marked_handlers() -> list[logging.Handler]:
    return [
        h for h in logging.getLogger(LOGGER_NAME).handlers
        if getattr(h, "_authentix_handler", False)
    ]


def _blocked_dir(tmp_path: Path) -> Path:
    blocker = tmp_path / "file.txt"
    blocker.write_text("not a directory", encoding="utf-8")
    return blocker / "logs"


def test_shutdown_logging_removes_null_handler(tmp_path):
    try:
        assert configure_logging(_blocked_dir(tmp_path)) is None
        assert len(_marked_handlers()) == 1
    finally:
        shutdown_logging()
    assert _marked_handlers() == []


def test_configure_after_failure_with_writable_dir_returns_path(tmp_path):
    try:
        assert configure_logging(_blocked_dir(tmp_path)) is None
        good = tmp_path / "good"
        path = configure_logging(good)
        assert path == good / LOG_FILE_NAME
        assert path.exists()
        ours = _marked_handlers()
        assert len(ours) == 1
        assert isinstance(ours[0], RotatingFileHandler)
    finally:
        shutdown_logging()
    assert _marked_handlers() == []
