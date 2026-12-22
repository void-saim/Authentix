"""Optional online URL verification (Step B). Stdlib only, no Qt.

This is the skeleton: result types, the injectable transport protocol,
environment configuration and the eligibility gate. The individual checks
(Safe Browsing, Custom Search, DNS/TLS) are added by later tasks.

Secrets: API keys are read from the environment per call, kept in a config
object whose repr/str are redacted, and never put in errors, logs or results.
"""

from __future__ import annotations

import http.client
import json
import logging
import os
import socket
import ssl
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol
from urllib.parse import quote, urlencode, urlsplit

from backend.core.patterns import (
    OFFICIAL_REGISTRY,
    OfficialBrand,
    OfficialStatus,
    registered_domain,
)
from backend.core.url import UrlFacts

MODE_ONLINE = "Online Verified"
MODE_OFFLINE = "Offline Heuristic Fallback"

HTTP_TIMEOUT = 4.0
DNS_TLS_TIMEOUT = 3.0
TOTAL_BUDGET = 8.0

ENV_SAFE_BROWSING_KEY = "GOOGLE_SAFE_BROWSING_API_KEY"
ENV_SEARCH_KEY = "GOOGLE_CUSTOM_SEARCH_API_KEY"
ENV_SEARCH_CX = "GOOGLE_CUSTOM_SEARCH_CX"

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SAFE_BROWSING_CLIENT_ID = "authentix"
SAFE_BROWSING_THREAT_TYPES = (
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
)
SAFE_BROWSING_POINTS = 75
SAFE_BROWSING_REASON = "Google Safe Browsing lists this address as unsafe."

SEARCH_ENDPOINT = "https://www.googleapis.com/customsearch/v1"
SEARCH_RESULT_LIMIT = 10
SEARCH_POINTS = 25
SEARCH_REASON = (
    "A web search did not link this domain to the brand it names, "
    "so it may not be the real one."
)

DNS_TLS_POINTS = 15
DNS_TLS_MIN_STEP_A = 30
DNS_TLS_REASON = (
    "The domain does not resolve or its security certificate is not trusted, "
    "which can mean the site is fake or no longer maintained."
)

ERROR_KINDS = frozenset({"timeout", "http", "denied", "dns_nxdomain", "cert", "network"})
# HTTP statuses that mean the key or the API itself was refused.
DENIED_HTTP_CODES = frozenset({401, 403})

# Per-check names and statuses. The vocabulary is fixed: a status never holds a
# key, a URL or a host name.
CHECK_SAFE_BROWSING = "Safe Browsing"
CHECK_SEARCH = "Web search"
CHECK_DNS_TLS = "DNS/TLS"
CHECK_NAMES = (CHECK_SAFE_BROWSING, CHECK_SEARCH, CHECK_DNS_TLS)

STATUS_FLAGGED = "flagged"
STATUS_NO_MATCH = "no match"
STATUS_VERIFIED = "verified"
STATUS_NOT_VERIFIED = "not verified"
STATUS_OK = "ok"
STATUS_PROBLEM = "problem found"
STATUS_NO_KEY = "no key"
STATUS_SKIPPED = "skipped"
STATUS_DENIED = "denied"
STATUS_NOT_REACHED = "not reached"
CHECK_STATUSES = frozenset({
    STATUS_FLAGGED, STATUS_NO_MATCH, STATUS_VERIFIED, STATUS_NOT_VERIFIED,
    STATUS_OK, STATUS_PROBLEM, STATUS_NO_KEY, STATUS_SKIPPED, STATUS_DENIED,
    STATUS_NOT_REACHED,
})

_LOG = logging.getLogger(__name__)
_REDACTED = "<redacted>"


class TransportError(Exception):
    """Transport failure. Carries only a fixed kind and a fixed message."""

    def __init__(self, kind: str) -> None:
        if kind not in ERROR_KINDS:
            kind = "network"
        self.kind = kind
        super().__init__(f"transport error: {kind}")


class WebTransport(Protocol):
    """Network operations used by the verifier. Tests inject fakes."""

    def post_json(self, url: str, body: dict, timeout: float) -> dict: ...

    def get_json(self, url: str, timeout: float) -> dict: ...

    def resolve(self, host: str, timeout: float) -> None: ...

    def check_tls(self, host: str, timeout: float) -> None: ...


@dataclass(frozen=True)
class WebConfig:
    """API settings read from the environment. repr and str hide every value."""

    safe_browsing_key: str = field(default="", repr=False)
    search_key: str = field(default="", repr=False)
    search_cx: str = field(default="", repr=False)

    @property
    def has_safe_browsing(self) -> bool:
        return bool(self.safe_browsing_key)

    @property
    def has_search(self) -> bool:
        return bool(self.search_key and self.search_cx)

    def __repr__(self) -> str:
        return (
            "WebConfig(safe_browsing_key="
            f"{_REDACTED if self.safe_browsing_key else ''!r}, search_key="
            f"{_REDACTED if self.search_key else ''!r}, search_cx="
            f"{_REDACTED if self.search_cx else ''!r})"
        )

    __str__ = __repr__


def load_config(env: Mapping[str, str] | None = None) -> WebConfig:
    """Read the three variables from ``env`` (default ``os.environ``)."""
    source = os.environ if env is None else env

    def get(name: str) -> str:
        value = source.get(name, "")
        return value.strip() if isinstance(value, str) else ""

    return WebConfig(
        safe_browsing_key=get(ENV_SAFE_BROWSING_KEY),
        search_key=get(ENV_SEARCH_KEY),
        search_cx=get(ENV_SEARCH_CX),
    )


@dataclass(frozen=True)
class OnlineVerdict:
    """Result of the online step. Holds no URL and no key."""

    points: int = 0
    reasons: tuple[str, ...] = ()
    impacts: tuple[int, ...] = ()
    flagged_host: str | None = None
    completed: int = 0
    attempted: int = 0
    # Ordered (name, status) pairs, one per check. Display detail only, so it is
    # left out of equality: two verdicts with equal points, reasons and counts
    # are equal whatever their statuses.
    checks: tuple[tuple[str, str], ...] = field(default=(), compare=False)

    @property
    def mode(self) -> str:
        return MODE_ONLINE if self.completed > 0 else MODE_OFFLINE


EMPTY_VERDICT = OnlineVerdict()


def _single(name: str, status: str, **values: Any) -> OnlineVerdict:
    """Verdict for one check: ``values`` plus its one (name, status) entry."""
    return OnlineVerdict(checks=((name, status),), **values)


def _all_checks(status: str) -> tuple[tuple[str, str], ...]:
    return tuple((name, status) for name in CHECK_NAMES)


def _failure_status(error: BaseException) -> str:
    """Status for a check that did not complete (decided by kind only)."""
    if isinstance(error, TransportError) and error.kind == "denied":
        return STATUS_DENIED
    return STATUS_NOT_REACHED


SKIPPED_VERDICT = OnlineVerdict(checks=_all_checks(STATUS_SKIPPED))
NOT_REACHED_VERDICT = OnlineVerdict(checks=_all_checks(STATUS_NOT_REACHED))


class WebVerifier:
    """Runs the optional online checks. ``verify`` never raises."""

    def __init__(
        self,
        transport: WebTransport | None = None,
        env: Mapping[str, str] | None = None,
        budget: float = TOTAL_BUDGET,
    ) -> None:
        self._transport = transport
        self._env = env
        self._budget = budget

    @property
    def transport(self) -> WebTransport | None:
        """The transport used for online checks (shared with the GSB adapter)."""
        return self._transport

    @property
    def env(self) -> Mapping[str, str] | None:
        """The environment mapping used for key loading, or None for ``os.environ``."""
        return self._env

    @property
    def config(self) -> WebConfig:
        """Fresh config, read per call so keys are never cached."""
        return load_config(self._env)

    @staticmethod
    def is_eligible(facts: UrlFacts) -> bool:
        """Only hosts outside the official registry may leave the machine."""
        return facts.status is OfficialStatus.NOT_OFFICIAL

    def verify(self, facts: UrlFacts, url: str) -> OnlineVerdict:
        try:
            if not self.is_eligible(facts) or self._transport is None:
                return SKIPPED_VERDICT
            config = self.config
            checks = (
                lambda: self._check_safe_browsing(facts, url, config),
                lambda: self._check_search(facts, config),
                lambda: self._check_dns_tls(facts),
            )
            return _merge(*self._run_concurrently(checks))
        except Exception as exc:  # noqa: BLE001 - must never raise to caller
            _LOG.warning("online verification failed: %s", type(exc).__name__)
            return NOT_REACHED_VERDICT

    def _run_concurrently(self, checks) -> list[OnlineVerdict]:
        """Run checks in parallel under the total budget.

        Results come back in submission order (Safe Browsing, Search, DNS/TLS)
        whatever the completion order. A check that raises, or has not finished
        by the deadline, counts as attempted but not completed ("not reached").
        """
        pool = ThreadPoolExecutor(max_workers=len(checks), thread_name_prefix="authentix-web")
        try:
            futures = [pool.submit(check) for check in checks]
            wait(futures, timeout=self._budget)
            verdicts: list[OnlineVerdict] = []
            for name, future in zip(CHECK_NAMES, futures):
                if not future.done():
                    future.cancel()
                    verdicts.append(_single(name, STATUS_NOT_REACHED, attempted=1))
                    continue
                try:
                    verdicts.append(future.result())
                except Exception as exc:  # noqa: BLE001 - one check must not break others
                    _LOG.info("online check failed: %s", type(exc).__name__)
                    verdicts.append(_single(name, STATUS_NOT_REACHED, attempted=1))
            return verdicts
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _check_dns_tls(self, facts: UrlFacts) -> OnlineVerdict:
        """Live DNS then TLS check for suspicious, non-IP, unofficial hosts.

        Only the host name is used (no path, no keys, no HTTP request). A
        missing name or an untrusted certificate adds the points once. A
        timeout or any other failure means the check did not complete.
        """
        if self._transport is None or facts.is_ip or not facts.host:
            return _single(CHECK_DNS_TLS, STATUS_SKIPPED)
        if not (facts.lookalike_brand or facts.step_a_score >= DNS_TLS_MIN_STEP_A):
            return _single(CHECK_DNS_TLS, STATUS_SKIPPED)
        flagged = False
        try:
            self._transport.resolve(facts.host, DNS_TLS_TIMEOUT)
            self._transport.check_tls(facts.host, DNS_TLS_TIMEOUT)
        except TransportError as exc:
            if exc.kind in ("dns_nxdomain", "cert"):
                flagged = True
            else:
                _LOG.info("dns/tls check not completed: %s", exc.kind)
                return _single(CHECK_DNS_TLS, _failure_status(exc), attempted=1)
        except Exception as exc:  # noqa: BLE001 - any failure means not completed
            _LOG.info("dns/tls check not completed: %s", type(exc).__name__)
            return _single(CHECK_DNS_TLS, STATUS_NOT_REACHED, attempted=1)
        if not flagged:
            return _single(CHECK_DNS_TLS, STATUS_OK, completed=1, attempted=1)
        return _single(
            CHECK_DNS_TLS,
            STATUS_PROBLEM,
            points=DNS_TLS_POINTS,
            reasons=(DNS_TLS_REASON,),
            impacts=(DNS_TLS_POINTS,),
            completed=1,
            attempted=1,
        )

    def _check_search(self, facts: UrlFacts, config: WebConfig) -> OnlineVerdict:
        """Custom Search lookup. Silent (nothing attempted) when not applicable.

        Sends only the brand name and the registered domain.
        """
        if self._transport is None:
            return _single(CHECK_SEARCH, STATUS_SKIPPED)
        if facts.is_ip or not facts.registered_domain:
            return _single(CHECK_SEARCH, STATUS_SKIPPED)
        brand = brand_for(facts)
        if brand is None:
            return _single(CHECK_SEARCH, STATUS_SKIPPED)
        # Only a check that would have run reports a missing key.
        if not config.has_search:
            return _single(CHECK_SEARCH, STATUS_NO_KEY)
        candidate = facts.registered_domain.lower()
        query = urlencode({
            "key": config.search_key,
            "cx": config.search_cx,
            "q": search_query(brand, candidate),
            "num": SEARCH_RESULT_LIMIT,
        })
        try:
            reply = self._transport.get_json(f"{SEARCH_ENDPOINT}?{query}", HTTP_TIMEOUT)
            domains = _result_domains(reply)
        except TransportError as exc:
            _LOG.info("search check not completed: %s", exc.kind)
            return _single(CHECK_SEARCH, _failure_status(exc), attempted=1)
        except Exception as exc:  # noqa: BLE001 - any failure means not completed
            _LOG.info("search check not completed: %s", type(exc).__name__)
            return _single(CHECK_SEARCH, STATUS_NOT_REACHED, attempted=1)
        if domains is None:
            return _single(CHECK_SEARCH, STATUS_NOT_REACHED, attempted=1)
        if candidate in domains:
            return _single(CHECK_SEARCH, STATUS_VERIFIED, completed=1, attempted=1)
        return _single(
            CHECK_SEARCH,
            STATUS_NOT_VERIFIED,
            points=SEARCH_POINTS,
            reasons=(SEARCH_REASON,),
            impacts=(SEARCH_POINTS,),
            completed=1,
            attempted=1,
        )

    def _check_safe_browsing(
        self, facts: UrlFacts, url: str, config: WebConfig
    ) -> OnlineVerdict:
        """Google Safe Browsing v4 lookup. Skips silently without a key."""
        if self._transport is None:
            return _single(CHECK_SAFE_BROWSING, STATUS_SKIPPED)
        if not config.has_safe_browsing:
            return _single(CHECK_SAFE_BROWSING, STATUS_NO_KEY)
        entry = safe_browsing_entry_url(url)
        if entry is None:
            return _single(CHECK_SAFE_BROWSING, STATUS_SKIPPED)
        endpoint = f"{SAFE_BROWSING_ENDPOINT}?key={quote(config.safe_browsing_key, safe='')}"
        try:
            reply = self._transport.post_json(
                endpoint, safe_browsing_body(entry), HTTP_TIMEOUT
            )
            matches = reply.get("matches") if isinstance(reply, dict) else None
            if not isinstance(reply, dict) or (
                matches is not None and not isinstance(matches, list)
            ):
                raise ValueError("unexpected response shape")
        except TransportError as exc:
            _LOG.info("safe browsing check not completed: %s", exc.kind)
            return _single(CHECK_SAFE_BROWSING, _failure_status(exc), attempted=1)
        except Exception as exc:  # noqa: BLE001 - any failure means not completed
            _LOG.info("safe browsing check not completed: %s", type(exc).__name__)
            return _single(CHECK_SAFE_BROWSING, STATUS_NOT_REACHED, attempted=1)
        if not matches:
            return _single(CHECK_SAFE_BROWSING, STATUS_NO_MATCH, completed=1, attempted=1)
        return _single(
            CHECK_SAFE_BROWSING,
            STATUS_FLAGGED,
            points=SAFE_BROWSING_POINTS,
            reasons=(SAFE_BROWSING_REASON,),
            impacts=(SAFE_BROWSING_POINTS,),
            flagged_host=facts.host or None,
            completed=1,
            attempted=1,
        )


def _merge(*verdicts: OnlineVerdict) -> OnlineVerdict:
    """Combine verdicts by summing points and counts, keeping order."""
    return OnlineVerdict(
        points=sum(v.points for v in verdicts),
        reasons=tuple(r for v in verdicts for r in v.reasons),
        impacts=tuple(i for v in verdicts for i in v.impacts),
        flagged_host=next((v.flagged_host for v in verdicts if v.flagged_host), None),
        completed=sum(v.completed for v in verdicts),
        attempted=sum(v.attempted for v in verdicts),
        checks=tuple(c for v in verdicts for c in v.checks),
    )


def brand_for(facts: UrlFacts) -> OfficialBrand | None:
    """Brand a host claims to be, from the lookalike result or an embedded
    official domain (subdomain trap). None when the host names no brand."""
    for brand in OFFICIAL_REGISTRY:
        if facts.lookalike_brand == brand.key:
            return brand
    host = facts.host.lower()
    for brand in OFFICIAL_REGISTRY:
        if any(domain in host for domain in brand.registered_domains):
            return brand
    return None


def search_query(brand: OfficialBrand, registered_domain: str) -> str:
    """Query text: the brand name and the registered domain, nothing else."""
    return f"{brand.display} {registered_domain}"


def _result_domains(reply: object) -> set[str] | None:
    """Registered domains of result links, or None when the reply is unusable."""
    if not isinstance(reply, dict):
        return None
    items = reply.get("items")
    if not isinstance(items, list) or not items:
        return None
    domains: set[str] = set()
    for item in items[:SEARCH_RESULT_LIMIT]:
        link = item.get("link") if isinstance(item, dict) else None
        if not isinstance(link, str):
            continue
        try:
            host = urlsplit(link).hostname
        except ValueError:
            continue
        if host:
            domain = registered_domain(host)
            if domain:
                domains.add(domain.lower())
    return domains or None


def safe_browsing_entry_url(url: str) -> str | None:
    """Reduce ``url`` to ``scheme://host[:port]/path``.

    Drops userinfo, query and fragment. Returns None when no host can be read.
    """
    text = url.strip()
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return f"{parts.scheme.lower()}://{netloc}{parts.path or '/'}"


def safe_browsing_body(entry_url: str) -> dict:
    """Request body for ``threatMatches:find`` containing only ``entry_url``."""
    return {
        "client": {"clientId": SAFE_BROWSING_CLIENT_ID, "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": list(SAFE_BROWSING_THREAT_TYPES),
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": entry_url}],
        },
    }


# --------------------------------------------------------------------------
# Real transport
# --------------------------------------------------------------------------

MAX_RESPONSE_BYTES = 1024 * 1024
_CHUNK_SIZE = 64 * 1024
USER_AGENT = "Authentix-WebCheck/1.0"
_TLS_PORT = 443
_NXDOMAIN_CODES = frozenset(
    code
    for code in (
        getattr(socket, "EAI_NONAME", None),
        getattr(socket, "EAI_NODATA", None),
    )
    if code is not None
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Treat every redirect as an error (never follow, never leak the target)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise TransportError("http")


class HttpTransport:
    """Stdlib implementation of ``WebTransport``.

    Security: the default verifying SSL context is used and never weakened;
    proxy environment variables are ignored (``ProxyHandler({})``); no cookie
    handler is installed; only https is accepted; redirects are errors;
    responses are read in chunks and capped at 1 MB regardless of any
    Content-Length. Every ``TransportError`` carries only a fixed kind: no
    URL, host, key or response body ever reaches an error message or a log.
    """

    def __init__(self, opener: Any | None = None) -> None:
        self.ssl_context: ssl.SSLContext = ssl.create_default_context()
        self._opener = opener

    def _build_opener(self) -> urllib.request.OpenerDirector:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _NoRedirectHandler(),
        )
        opener.addheaders = [("User-Agent", USER_AGENT)]
        return opener

    # -- HTTPS JSON ---------------------------------------------------------

    def post_json(self, url: str, body: dict, timeout: float) -> dict:
        payload = json.dumps(body).encode("utf-8")
        return self._request_json(url, payload, timeout)

    def get_json(self, url: str, timeout: float) -> dict:
        return self._request_json(url, None, timeout)

    def _request_json(self, url: str, payload: bytes | None, timeout: float) -> dict:
        try:
            if not isinstance(url, str) or urlsplit(url).scheme.lower() != "https":
                raise TransportError("network")
            headers = {"User-Agent": USER_AGENT}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            request = urllib.request.Request(  # noqa: S310 - https enforced above
                url,
                data=payload,
                headers=headers,
                method="POST" if payload is not None else "GET",
            )
            opener = self._opener if self._opener is not None else self._build_opener()
            response = opener.open(request, timeout=timeout)
            try:
                raw = self._read_limited(response)
            finally:
                response.close()
            data = json.loads(raw.decode("utf-8"))
        except TransportError:
            raise
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            # 401 and 403 mean the key or the API itself was refused.
            raise TransportError("denied" if code in DENIED_HTTP_CODES else "http") from None
        except TimeoutError:
            raise TransportError("timeout") from None
        except urllib.error.URLError as exc:
            raise TransportError(_kind_of(exc.reason)) from None
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(_kind_of(exc)) from None
        except (ValueError, TypeError):
            # json.JSONDecodeError, UnicodeDecodeError and bad URLs are ValueErrors.
            raise TransportError("network") from None
        if not isinstance(data, dict):
            raise TransportError("network")
        return data

    @staticmethod
    def _read_limited(response: Any) -> bytes:
        """Read in chunks; fail once more than MAX_RESPONSE_BYTES arrive."""
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(min(_CHUNK_SIZE, MAX_RESPONSE_BYTES + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                raise TransportError("network")

    # -- DNS ------------------------------------------------------------------

    def resolve(self, host: str, timeout: float) -> None:
        """Resolve ``host``; ``getaddrinfo`` has no timeout, so it runs in a
        daemon thread that is abandoned when ``timeout`` elapses."""
        outcome: list[BaseException | None] = []

        def work() -> None:
            try:
                socket.getaddrinfo(host, None)
                outcome.append(None)
            except BaseException as exc:  # noqa: BLE001 - handed to caller thread
                outcome.append(exc)

        thread = threading.Thread(target=work, name="authentix-dns", daemon=True)
        thread.start()
        thread.join(timeout)
        if not outcome:
            raise TransportError("timeout")
        error = outcome[0]
        if error is None:
            return
        if isinstance(error, socket.gaierror) and error.errno in _NXDOMAIN_CODES:
            raise TransportError("dns_nxdomain")
        if isinstance(error, TimeoutError):
            raise TransportError("timeout")
        raise TransportError("network")

    # -- TLS ------------------------------------------------------------------

    def check_tls(self, host: str, timeout: float) -> None:
        """TLS handshake only (verifying context, SNI = host). No HTTP request."""
        try:
            with socket.create_connection((host, _TLS_PORT), timeout=timeout) as raw:
                with self.ssl_context.wrap_socket(raw, server_hostname=host):
                    pass
        except TimeoutError:
            raise TransportError("timeout") from None
        except ssl.SSLError:
            raise TransportError("cert") from None
        except (OSError, ValueError):
            raise TransportError("network") from None


def _kind_of(error: object) -> str:
    """Map an exception instance to a fixed transport error kind by type."""
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ssl.SSLError):
        return "cert"
    return "network"
