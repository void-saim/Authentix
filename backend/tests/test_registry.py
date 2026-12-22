"""Tests for the official-domain registry (authentix-upgrade task 1.1)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from backend.core import patterns
from backend.core.patterns import (
    OFFICIAL_DOMAINS,
    OFFICIAL_REGISTRY,
    VERIFIED_HOSTS,
    OfficialStatus,
    official_status,
    registered_domain,
)

TABLE = {
    "jazzcash": ("jazzcash.com.pk", ("www",)),
    "easypaisa": ("easypaisa.com.pk", ("www",)),
    "hbl": ("hbl.com", ("www",)),
    "meezan": ("meezanbank.com", ("www",)),
    "ubl": ("ubl.com.pk", ("www",)),
    "nayapay": ("nayapay.com", ("www",)),
    "nadra": ("nadra.gov.pk", ("www",)),
    "bisp": ("bisp.gov.pk", ("www",)),
    "fbr": ("fbr.gov.pk", ("www", "iris")),
}


def test_registry_matches_design_table():
    assert len(OFFICIAL_REGISTRY) == 9
    for brand in OFFICIAL_REGISTRY:
        domain, subs = TABLE[brand.key]
        assert brand.registered_domains == (domain,)
        assert brand.subdomains == subs
        assert brand.canonical_urls == tuple(f"https://{s}.{domain}/" for s in subs)


def test_derived_tuples_keep_pre_upgrade_values():
    assert patterns.BRANDS == (
        "easypaisa", "jazzcash", "hbl", "nadra", "bisp",
        "fbr", "meezan", "ubl", "nayapay",
    )
    assert OFFICIAL_DOMAINS == (
        "easypaisa.com.pk", "jazzcash.com.pk", "hbl.com", "nadra.gov.pk",
        "bisp.gov.pk", "fbr.gov.pk", "meezanbank.com", "ubl.com.pk",
        "nayapay.com",
    )
    assert len(VERIFIED_HOSTS) == 19  # 9 domains + 9 www + fbr iris


@pytest.mark.parametrize("key", sorted(TABLE))
def test_each_brand_verified_hosts(key):
    domain, subs = TABLE[key]
    assert official_status(domain) is OfficialStatus.VERIFIED
    for sub in subs:
        assert official_status(f"{sub}.{domain}") is OfficialStatus.VERIFIED


@pytest.mark.parametrize(
    ("host", "status"),
    [
        ("www.jazzcash.com.pk", OfficialStatus.VERIFIED),
        ("WWW.JazzCash.com.pk.", OfficialStatus.VERIFIED),
        ("iris.fbr.gov.pk", OfficialStatus.VERIFIED),
        ("iris.hbl.com", OfficialStatus.OFFICIAL_UNLISTED),
        ("app.secure.jazzcash.com.pk", OfficialStatus.OFFICIAL_UNLISTED),
        ("jazzcash.com.pk.evil.top", OfficialStatus.NOT_OFFICIAL),
        ("jazzcash-verify.xyz", OfficialStatus.NOT_OFFICIAL),
        ("notjazzcash.com.pk", OfficialStatus.NOT_OFFICIAL),
        ("1.2.3.4", OfficialStatus.NOT_OFFICIAL),
        ("", OfficialStatus.NOT_OFFICIAL),
    ],
)
def test_official_status_examples(host, status):
    assert official_status(host) is status


def test_registered_domain_is_offline_and_correct():
    assert registered_domain("app.secure.jazzcash.com.pk") == "jazzcash.com.pk"
    assert registered_domain("bisp.gov.pk.reward-claim.top") == "reward-claim.top"
    assert registered_domain("localhost") == ""


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(OFFICIAL_REGISTRY))
def test_official_domains_equal_registry_registered_domains(_brand):
    expected = {d for b in OFFICIAL_REGISTRY for d in b.registered_domains}
    assert set(OFFICIAL_DOMAINS) == expected
    assert len(OFFICIAL_DOMAINS) == len(expected) == 9
