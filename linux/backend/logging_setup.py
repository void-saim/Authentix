"""Privacy-safe error logging for Authentix.

Errors are written to ``authentix.log`` in the user data folder. Only the
exception type name and the traceback frames (file, line number, function, in
the ``traceback.format_tb`` frame format) are recorded. The exception message (``str(exc)``), scanned text, and file
contents are never written, so ``logger.exception`` and ``exc_info`` are not
used anywhere in this module.

This module does not import Qt.
"""

from __future__ import annotations

import logging
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

import platformdirs

LOGGER_NAME = "authentix"
LOG_FILE_NAME = "authentix.log"
MAX_LOG_BYTES = 1_000_000
BACKUP_COUNT = 3

_HANDLER_MARKER = "_authentix_handler"


def default_log_dir() -> Path:
    """Return the user data folder used for the log file."""
    return Path(platformdirs.user_data_dir("authentix"))


def configure_logging(log_dir: Path | str | None = None) -> Path | None:
    """Attach a rotating file handler for ``authentix.log`` and return its path.

    ``log_dir`` overrides the user data folder (used by tests). Calling this
    again replaces the previous Authentix handler instead of adding a
    duplicate, so repeated setup is safe.

    If the folder or the log file cannot be created (``OSError``), a marked
    ``NullHandler`` is attached instead and None is returned. The app then runs
    without a log file, and nothing is printed to stderr.
    """
    logger = logging.getLogger(LOGGER_NAME)
    shutdown_logging()

    handler: logging.Handler
    log_path: Path | None
    try:
        directory = Path(log_dir) if log_dir is not None else default_log_dir()
        directory.mkdir(parents=True, exist_ok=True)
        log_path = directory / LOG_FILE_NAME
        handler = RotatingFileHandler(
            log_path,
            maxBytes=MAX_LOG_BYTES,
            backupCount=BACKUP_COUNT,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
    except OSError:
        handler = logging.NullHandler()
        log_path = None

    setattr(handler, _HANDLER_MARKER, True)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return log_path


def shutdown_logging() -> None:
    """Remove and close the Authentix handler (file or null), if one is attached."""
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        if getattr(handler, _HANDLER_MARKER, False):
            logger.removeHandler(handler)
            handler.close()


def format_frames(exc: BaseException) -> list[str]:
    """Return traceback frames in the ``traceback.format_tb`` header format.

    Each frame is ``  File "<path>", line N, in <function>``. The source-code
    line that ``format_tb`` would append is omitted, because a literal in the
    raising line (for example ``raise X("...")``) could repeat the message.
    """
    summary = traceback.StackSummary.extract(
        traceback.walk_tb(exc.__traceback__), lookup_lines=False
    )
    return [
        f'  File "{frame.filename}", line {frame.lineno}, in {frame.name}'
        for frame in summary
    ]


def format_safe(exc: BaseException) -> str:
    """Build a log entry from the exception type name and traceback frames only."""
    return "\n".join([type(exc).__name__, *format_frames(exc)])


def log_unexpected(exc: BaseException, context: str | None = None) -> None:
    """Log an exception without its message, input, or file contents.

    ``context`` is an optional fixed label chosen by the caller (for example
    ``"save_scan"``). It must be a constant string, never user data.
    """
    entry = format_safe(exc)
    if context is not None:
        entry = f"[{context}] {entry}"
    logging.getLogger(LOGGER_NAME).error(entry)
