"""HTTPS-only downloader for the threat-data updater (stdlib urllib).

Download only: every request is a bodyless GET. Certificate verification uses
the default SSL context and is never disabled. Every redirect hop must be
https and on the host allowlist. Response size is enforced by counting bytes
read, never by trusting Content-Length. Fetched content and query strings are
never logged or placed in error messages.
"""
from __future__ import annotations

import http.client
import ssl
import urllib.error
import urllib.request
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from backend.exceptions import UpdateError
from backend.updater.sources import ALLOWED_REDIRECT_HOSTS

TIMEOUT_SECONDS = 10
MAX_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5
CHUNK_SIZE = 64 * 1024
USER_AGENT = "Authentix-Updater/1.0"

_UNTRUSTED_REDIRECT = "The update source redirected to an untrusted address."
_TOO_MUCH_DATA = "The update source sent too much data."


def _host_of(url: str) -> str:
    """Return the lowercase hostname of ``url`` or an empty string."""
    try:
        return (urlsplit(url).hostname or "").casefold()
    except ValueError:
        return ""


class _CheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any redirect that is not https to an allowlisted host."""

    def __init__(self, allowed_hosts: frozenset[str], max_redirects: int) -> None:
        self._allowed_hosts = allowed_hosts
        self._max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        self._hops += 1
        if self._hops > self._max_redirects:
            raise UpdateError(_UNTRUSTED_REDIRECT)
        try:
            parts = urlsplit(newurl)
            host = (parts.hostname or "").casefold()
        except ValueError:
            raise UpdateError(_UNTRUSTED_REDIRECT) from None
        if parts.scheme.casefold() != "https" or host not in self._allowed_hosts:
            raise UpdateError(_UNTRUSTED_REDIRECT)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpsFetcher:
    """Download small text/binary resources over verified HTTPS."""

    def __init__(
        self,
        allowed_hosts: Iterable[str] = ALLOWED_REDIRECT_HOSTS,
        opener: Any | None = None,
    ) -> None:
        self.allowed_hosts: frozenset[str] = frozenset(h.casefold() for h in allowed_hosts)
        self.ssl_context: ssl.SSLContext = ssl.create_default_context()
        self._opener = opener

    def _build_opener(self) -> urllib.request.OpenerDirector:
        # ProxyHandler({}) ignores proxy environment variables so traffic
        # cannot be silently routed through an intercepting proxy. No cookie
        # processor is installed.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _CheckedRedirectHandler(self.allowed_hosts, MAX_REDIRECTS),
        )
        opener.addheaders = [("User-Agent", USER_AGENT)]
        return opener

    def fetch_bytes(self, url: str) -> bytes:
        """Download ``url`` and return the body (at most 5 MB)."""
        host = _host_of(url) if isinstance(url, str) else ""
        if not isinstance(url, str) or urlsplit(url).scheme.casefold() != "https" or not host:
            raise UpdateError("Only secure (https) update sources are allowed.")
        if host not in self.allowed_hosts:
            raise UpdateError("The update source is not on the trusted list.")

        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            url, data=None, headers={"User-Agent": USER_AGENT}, method="GET"
        )
        opener = self._opener if self._opener is not None else self._build_opener()
        try:
            response = opener.open(request, timeout=TIMEOUT_SECONDS)
            try:
                return self._read_limited(response)
            finally:
                response.close()
        except UpdateError:
            raise
        except ssl.SSLCertVerificationError:
            raise UpdateError(f"The connection to {host} could not be verified.") from None
        except urllib.error.URLError as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()  # release the error response's connection
            if isinstance(exc.reason, ssl.SSLError):
                raise UpdateError(
                    f"The connection to {host} could not be verified."
                ) from None
            raise UpdateError(f"Could not reach {host}.") from None
        except (ssl.SSLError, TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError(f"Could not reach {host}.") from None

    def fetch_text(self, url: str) -> str:
        """Download ``url`` and decode it as UTF-8 (undecodable bytes replaced)."""
        return self.fetch_bytes(url).decode("utf-8", errors="replace")

    @staticmethod
    def _read_limited(response: Any) -> bytes:
        """Read in chunks; fail once more than MAX_BYTES have arrived."""
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_BYTES:
            chunk = response.read(min(CHUNK_SIZE, MAX_BYTES + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
        raise UpdateError(_TOO_MUCH_DATA)
