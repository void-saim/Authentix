"""Google Safe Browsing adapter for the hybrid engine. Stdlib only, no Qt.

A thin layer over ``web_verifier``: it reuses its config loader, request
helpers and ``WebTransport`` protocol, so there is one HTTP stack and one
key-loading path. It has its own 2.5 s timeout and never raises.

The key is read per call, used only to build the request URL, and never
stored, logged or placed in a result.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import quote

from backend.services.web_verifier import (
    SAFE_BROWSING_ENDPOINT,
    WebTransport,
    load_config,
    safe_browsing_body,
    safe_browsing_entry_url,
)

GSB_TIMEOUT = 2.5

STATUS_MATCH = "match"
STATUS_CLEAN = "clean"
STATUS_UNREACHABLE = "unreachable"

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class GSBResult:
    """Outcome of one lookup: "match", "clean" or "unreachable"."""

    status: str


class GoogleSafeBrowsingClient:
    """Safe Browsing v4 ``threatMatches:find`` through a ``WebTransport``."""

    def __init__(
        self,
        transport: WebTransport | None,
        env: Mapping[str, str] | None = None,
        timeout: float = GSB_TIMEOUT,
    ) -> None:
        self._transport = transport
        self._env = env
        self._timeout = timeout

    def check(self, url: str) -> GSBResult:
        """Classify ``url``. Any failure yields ``GSBResult("unreachable")``."""
        try:
            return self._check(url)
        except Exception as exc:  # noqa: BLE001 - must never raise to the caller
            # Type name only: exception text could carry the request URL.
            _LOG.info("safe browsing lookup failed: %s", type(exc).__name__)
            return GSBResult(STATUS_UNREACHABLE)

    def _check(self, url: str) -> GSBResult:
        transport = self._transport
        config = load_config(self._env)
        if transport is None or not config.has_safe_browsing:
            return GSBResult(STATUS_UNREACHABLE)
        entry = safe_browsing_entry_url(url)
        if entry is None:
            return GSBResult(STATUS_UNREACHABLE)
        endpoint = f"{SAFE_BROWSING_ENDPOINT}?key={quote(config.safe_browsing_key, safe='')}"
        reply = transport.post_json(endpoint, safe_browsing_body(entry), self._timeout)
        if not isinstance(reply, dict):
            return GSBResult(STATUS_UNREACHABLE)
        matches = reply.get("matches")
        if matches is None:
            return GSBResult(STATUS_CLEAN)
        if not isinstance(matches, list):
            return GSBResult(STATUS_UNREACHABLE)
        return GSBResult(STATUS_MATCH if matches else STATUS_CLEAN)
