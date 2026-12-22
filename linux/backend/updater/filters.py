"""Host filtering for downloaded feeds. Pure functions: no Qt, no network.

Every feed line is a URL. ``filter_feed`` reduces the feed to a list of full
hostnames that are safe to store as known-bad hosts.

Pipeline per line (counted in ``FilterResult.skipped`` by reason):
  1. parse the URL (http/https only)            -> "unparsable"
  2. IP address hosts                           -> "ip"
  3. hostname syntax check                      -> "invalid"
  4. equal to or under an official domain       -> "official"
  5. shared host (platforms, shorteners, IPFS)  -> "shared"
  6. after the whole feed is read: hosts seen with MAX_PATHS_PER_HOST or more
     distinct path+query values                 -> "too_many_paths"

The IP check runs before the syntax check so numeric hosts are reported as
"ip" rather than "invalid". The path count for a host uses every line whose
host parsed, was not an IP, and passed the syntax check, regardless of the
official/shared decision (those hosts are dropped anyway). Skipped counters
count hosts for "too_many_paths" and lines for every other reason.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

# The hostname rule lives in backend.core.hostname; the names stay importable here.
from backend.core.hostname import MAX_HOST_CHARS, MAX_LABEL_CHARS, is_valid_hostname  # noqa: F401
from backend.core.patterns import BRANDS, OFFICIAL_DOMAINS, SHORT_BRANDS, URL_SHORTENERS

MAX_PATHS_PER_HOST = 5
MAX_LINES = 200_000
MAX_LINE_CHARS = 2048

# Matching rule for SHARED_HOSTS and official domains: host == entry or
# host.endswith("." + entry).
SHARED_HOSTS: frozenset[str] = frozenset(
    {
        # Google (sites, docs, drive, forms ... are all subdomains).
        "google.com",
        "forms.gle",
        # URL shorteners.
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
        *URL_SHORTENERS,
        # IPFS gateways.
        "ipfs.io", "dweb.link", "cloudflare-ipfs.com", "gateway.pinata.cloud",
        "w3s.link", "nftstorage.link",
    }
)

_SCHEMES = ("http", "https")
_SKIP_REASONS = ("invalid", "ip", "official", "shared", "too_many_paths", "unparsable")


@dataclass
class FilterResult:
    """Outcome of filtering one feed."""

    hosts: list[str] = field(default_factory=list)
    pakistan_relevant: int = 0
    skipped: dict[str, int] = field(default_factory=lambda: dict.fromkeys(_SKIP_REASONS, 0))


def _parse(url: str) -> tuple[str, str] | None:
    """Return (host, path+query) for an http(s) URL, or None."""
    if not isinstance(url, str):
        return None
    text = url.strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
        if parts.scheme.casefold() not in _SCHEMES:
            return None
        host = parts.hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.casefold().rstrip(".")
    if not host:
        return None
    return host, f"{parts.path}?{parts.query}"


def extract_host(url: str) -> str | None:
    """Return the lowercase hostname of an http(s) URL, or None."""
    parsed = _parse(url)
    return None if parsed is None else parsed[0]


def is_ip_host(host: str) -> bool:
    """True if the host is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _under(host: str, entries: Iterable[str]) -> bool:
    return any(host == e or host.endswith("." + e) for e in entries)


def is_official(host: str) -> bool:
    """True if the host is or is under an official brand domain."""
    return _under(host, OFFICIAL_DOMAINS)


def is_shared(host: str) -> bool:
    """True if the host is or is under a shared platform/shortener/gateway."""
    return _under(host, SHARED_HOSTS)


def is_pakistan_relevant(host: str) -> bool:
    """True if the host ends in .pk or contains a brand token."""
    if host.endswith(".pk"):
        return True
    tokens = {t for label in host.split(".") for t in label.split("-")}
    for brand in BRANDS:
        if brand in SHORT_BRANDS:
            if brand in tokens:
                return True
        elif brand in host:
            return True
    return False


def filter_feed(lines_or_text: str | Iterable[str]) -> FilterResult:
    """Filter a feed (text or iterable of lines) down to storable hosts."""
    lines = lines_or_text.splitlines() if isinstance(lines_or_text, str) else lines_or_text
    result = FilterResult()
    skipped = result.skipped
    paths: dict[str, set[str]] = {}
    order: list[str] = []
    for count, line in enumerate(lines):
        if count >= MAX_LINES:
            break
        if not isinstance(line, str) or len(line) > MAX_LINE_CHARS:
            skipped["unparsable"] += 1
            continue
        if not line.strip():
            continue
        parsed = _parse(line)
        if parsed is None:
            skipped["unparsable"] += 1
            continue
        host, path = parsed
        if is_ip_host(host):
            skipped["ip"] += 1
            continue
        if not is_valid_hostname(host):
            skipped["invalid"] += 1
            continue
        if host not in paths:
            paths[host] = set()
            order.append(host)
        paths[host].add(path)
        if is_official(host):
            skipped["official"] += 1
        elif is_shared(host):
            skipped["shared"] += 1
    for host in order:
        if is_official(host) or is_shared(host):
            continue
        if len(paths[host]) >= MAX_PATHS_PER_HOST:
            skipped["too_many_paths"] += 1
            continue
        result.hosts.append(host)
    result.pakistan_relevant = sum(1 for h in result.hosts if is_pakistan_relevant(h))
    return result
