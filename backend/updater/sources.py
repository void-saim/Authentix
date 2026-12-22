"""Fixed list of threat-data sources. No network code lives in this module.

Source verification (curl from the project machine, certificates verified,
no -k; read-only checks):

  KEPT
  https://openphish.com/feed.txt
      -> 200 after redirect to
         https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
         text/plain, one URL per line. Used as kind "feed".

  DROPPED (advisory pages for phrase suggestions)
  https://www.pta.gov.pk/ , https://pta.gov.pk , https://complaint.pta.gov.pk/
      -> TLS certificate verification failed (unable to get local issuer
         certificate). Not usable without disabling verification.
  https://nr3c.gov.pk/ , https://www.nr3c.gov.pk/
      -> redirects to https://www.nccia.gov.pk/ which returns HTTP 403.
  https://www.sbp.org.pk/ -> HTTP 403 (blocked for non-browser clients).
  https://sbp.org.pk/ -> DNS name did not resolve.
  https://www.fia.gov.pk/ and its pages (ctw, htsw, faqs, ecw, links, news_)
      -> HTTP 200 with valid certificate, but the pages hold organisation,
         law and department text with no scam-advisory sentences (none
         mention OTP, prize, blocked CNIC or phishing). Not useful for phrase
         suggestions, so not kept.

No advisory page passed verification, so no advisory source is listed. The
phrase-suggestion code path accepts an injected list of advisory sources;
add a verified ``Source(..., "advisory")`` entry to SOURCES when one is found.
"""
from __future__ import annotations

from typing import NamedTuple
from urllib.parse import urlsplit

KIND_FEED = "feed"
KIND_ADVISORY = "advisory"


class Source(NamedTuple):
    """One download source."""

    name: str
    url: str
    kind: str  # "feed" (list of bad URLs) or "advisory" (HTML for phrases)


SOURCES: tuple[Source, ...] = (
    Source("OpenPhish", "https://openphish.com/feed.txt", KIND_FEED),
)

# openphish.com redirects to raw.githubusercontent.com.
_EXTRA_REDIRECT_HOSTS = ("raw.githubusercontent.com",)


def source_hosts(sources: tuple[Source, ...] = SOURCES) -> frozenset[str]:
    """Return the hostnames of the given sources."""
    return frozenset((urlsplit(s.url).hostname or "").casefold() for s in sources)


ALLOWED_REDIRECT_HOSTS: frozenset[str] = source_hosts() | frozenset(_EXTRA_REDIRECT_HOSTS)
