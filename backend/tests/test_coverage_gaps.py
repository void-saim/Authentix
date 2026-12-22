"""Small tests for error paths in the URL model and the web verifier."""
from __future__ import annotations

import math

from backend.core.url_model import _unit, extract_features
from backend.services.web_verifier import safe_browsing_entry_url


def test_unit_maps_non_finite_to_zero_and_clamps() -> None:
    assert _unit(math.nan) == 0.0
    assert _unit(math.inf) == 0.0
    assert _unit(-3.0) == 0.0
    assert _unit(7.0) == 1.0


def test_extract_features_rejects_non_string() -> None:
    assert extract_features(None) is None  # type: ignore[arg-type]
    assert extract_features(123) is None  # type: ignore[arg-type]


def test_safe_browsing_entry_url_strips_private_parts() -> None:
    assert (
        safe_browsing_entry_url("https://user:pw@Example.com:8443/a/b?q=1#f")
        == "https://example.com:8443/a/b"
    )
    assert safe_browsing_entry_url("example.com") == "http://example.com/"


def test_safe_browsing_entry_url_unreadable_returns_none() -> None:
    assert safe_browsing_entry_url("http://") is None
    assert safe_browsing_entry_url("http://host:notaport/") is None


def test_safe_browsing_entry_url_brackets_ipv6() -> None:
    assert safe_browsing_entry_url("http://[::1]/x") == "http://[::1]/x"
