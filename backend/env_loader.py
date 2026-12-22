"""Minimal ``.env`` loader. Never overrides variables already in ``os.environ``.

This module does not import Qt.
"""
from __future__ import annotations

import os
from collections.abc import Iterable, MutableMapping
from pathlib import Path

ALLOWED_KEYS: tuple[str, ...] = (
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "GOOGLE_CUSTOM_SEARCH_API_KEY",
    "GOOGLE_CUSTOM_SEARCH_CX",
)
DEFAULT_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def _parse_line(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        return None
    key, _, value = line.partition("=")
    key = key.strip()
    if key.startswith("export "):
        key = key[len("export "):].strip()
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return (key, value) if key else None


def load_env_file(
    path: Path | str | None = None,
    environ: MutableMapping[str, str] | None = None,
    keys: Iterable[str] = ALLOWED_KEYS,
) -> bool:
    """Copy allowed keys from ``path`` into ``environ`` when not already set.

    Returns True if the file was read. A missing or unreadable file is ignored.
    """
    target = os.environ if environ is None else environ
    env_path = Path(path) if path is not None else DEFAULT_ENV_PATH
    try:
        text = env_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    allowed = set(keys)
    for line in text.splitlines():
        parsed = _parse_line(line)
        if parsed is None:
            continue
        key, value = parsed
        if key in allowed and key not in target:
            target[key] = value
    return True
