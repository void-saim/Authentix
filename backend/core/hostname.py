"""DNS hostname syntax rule shared by the URL analyzer and the feed filter.

Pure function: no Qt, no network.
"""
from __future__ import annotations

import re

MAX_HOST_CHARS = 253
MAX_LABEL_CHARS = 63

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def is_valid_hostname(host: str) -> bool:
    """Check charset, length limits and label rules for a DNS hostname."""
    if not isinstance(host, str) or not host or len(host) > MAX_HOST_CHARS:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL_CHARS or not _LABEL_RE.match(label):
            return False
    return not labels[-1].isdigit()
