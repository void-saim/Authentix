"""Keyword and phrase data shared by the analyzers.

All matching lists are casefolded. No Qt imports and no network access.
Pakistani scam patterns covered: JazzCash/Easypaisa OTP/PIN calls, BISP/8171/
Ehsaas prize SMS, fake PTA/NADRA/FBR/FIA/bank "SIM/CNIC will be blocked"
calls, lucky draw/inam bait, remote-access apps, and fake processing or
legalisation fees.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass

import tldextract

# Bundled public-suffix snapshot only: no suffix-list download, no cache files.
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def build_regex(phrases: tuple[str, ...]) -> re.Pattern[str]:
    """Compile a case-insensitive, word-bounded alternation of literal phrases."""
    ordered = sorted(phrases, key=len, reverse=True)
    body = "|".join(re.escape(p) for p in ordered)
    return re.compile(rf"(?<!\w)(?:{body})(?!\w)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# URL data
# ---------------------------------------------------------------------------

class OfficialStatus(enum.Enum):
    """How a host relates to the official registry.

    VERIFIED: the host is a registered domain of a brand, or a listed
        subdomain of one (for example ``www.jazzcash.com.pk``). Only these
        are locally verified.
    OFFICIAL_UNLISTED: any other host under an official registered domain
        (``app.secure.jazzcash.com.pk``). It is not a lookalike, but it is
        not verified either, because a dangling subdomain can be taken over.
    NOT_OFFICIAL: everything else.
    """

    VERIFIED = "verified"
    OFFICIAL_UNLISTED = "official_unlisted"
    NOT_OFFICIAL = "not_official"


@dataclass(frozen=True)
class OfficialBrand:
    """One brand with its verified domains."""

    key: str                           # token used by BRANDS, e.g. "meezan"
    display: str                       # "Meezan Bank"
    registered_domains: tuple[str, ...]
    subdomains: tuple[str, ...]        # listed prefixes: "www", "iris"
    canonical_urls: tuple[str, ...]


def _brand(key: str, display: str, domain: str,
           subdomains: tuple[str, ...] = ("www",)) -> OfficialBrand:
    urls = tuple(f"https://{s}.{domain}/" for s in subdomains)
    return OfficialBrand(key, display, (domain,), subdomains, urls)


# Order matches the pre-upgrade BRANDS and OFFICIAL_DOMAINS tuples.
OFFICIAL_REGISTRY: tuple[OfficialBrand, ...] = (
    _brand("easypaisa", "Easypaisa", "easypaisa.com.pk"),
    _brand("jazzcash", "JazzCash", "jazzcash.com.pk"),
    _brand("hbl", "HBL", "hbl.com"),
    _brand("nadra", "NADRA", "nadra.gov.pk"),
    _brand("bisp", "BISP", "bisp.gov.pk"),
    _brand("fbr", "FBR", "fbr.gov.pk", ("www", "iris")),
    _brand("meezan", "Meezan Bank", "meezanbank.com"),
    _brand("ubl", "UBL", "ubl.com.pk"),
    _brand("nayapay", "NayaPay", "nayapay.com"),
)

# Pakistani brands that phishing domains imitate (derived from the registry).
BRANDS: tuple[str, ...] = tuple(b.key for b in OFFICIAL_REGISTRY)

# Short brands match only as a whole label or hyphen-separated token.
SHORT_BRANDS: tuple[str, ...] = ("hbl", "ubl", "fbr")

# Registered domains that legitimately belong to the brands above.
OFFICIAL_DOMAINS: tuple[str, ...] = tuple(
    d for b in OFFICIAL_REGISTRY for d in b.registered_domains
)

# Registered domains plus every listed "<sub>.<registered>" host.
VERIFIED_HOSTS: frozenset[str] = frozenset(
    host
    for b in OFFICIAL_REGISTRY
    for d in b.registered_domains
    for host in (d, *(f"{s}.{d}" for s in b.subdomains))
)


def _normalize_host(host: str) -> str:
    return host.strip().rstrip(".").casefold()


def registered_domain(host: str) -> str:
    """Registered domain of ``host`` using the offline suffix snapshot.

    Returns "" when the host has no recognised public suffix (IPs, bare
    labels).
    """
    return EXTRACTOR(_normalize_host(host)).top_domain_under_public_suffix


def official_status(host: str) -> OfficialStatus:
    """Classify ``host`` against the official registry (offline)."""
    host = _normalize_host(host)
    if host in VERIFIED_HOSTS:
        return OfficialStatus.VERIFIED
    if registered_domain(host) in OFFICIAL_DOMAINS:
        return OfficialStatus.OFFICIAL_UNLISTED
    return OfficialStatus.NOT_OFFICIAL

# Known URL shortener hosts.
URL_SHORTENERS: tuple[str, ...] = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "ow.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "buff.ly", "bl.ink",
    "t.ly", "s.id", "v.gd", "shorte.st", "tr.im",
)

# TLDs frequently used by throwaway scam domains (with leading dot).
SUSPICIOUS_TLDS: tuple[str, ...] = (
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".work",
    ".support",
)

# ---------------------------------------------------------------------------
# Screenshot data
# ---------------------------------------------------------------------------

# Editing software names looked for in the EXIF Software tag (casefolded).
EDITING_SOFTWARE: tuple[str, ...] = (
    "photoshop", "gimp", "canva", "snapseed", "lightroom", "pixlr",
)

# ---------------------------------------------------------------------------
# Message data (English and Roman Urdu)
# ---------------------------------------------------------------------------

# OTP/PIN REQUEST phrases (JazzCash/Easypaisa style). Requests only: a notice
# such as "Your OTP is 4821, do not share it" must not match.
OTP_REQUEST_PATTERNS: tuple[str, ...] = (
    r"(?<!not )(?<!never )(?<!n't )(?<!dont )send (?:me |us )?(?:the |your )?(?:otp|pin|code)",
    r"(?<!not )(?<!never )(?<!n't )(?<!dont )share (?:the |your )(?:otp|pin|code)",
    r"(?:reply|respond) (?:with )?(?:the |your )?(?:otp|pin|code)",
    r"(?:provide|give|tell|confirm|verify|enter) (?:me |us )?(?:the |your )(?:otp|pin|code)",
    r"(?:otp|pin|code) (?:batain|batayen|bataye|bataiye|bhejain|bhejein|bhej do|share karein|do)",
    r"(?:code|otp|pin) (?:send|share) (?:karo|karein|kijiye)",
    r"(?:code|pin|otp) bhejain",
    r"(?:pin|otp|code) batain",
    r"(?:apna|aapka) (?:pin|otp|code) (?:batain|bhejain|share karein)",
)
OTP_REQUEST_RE = re.compile("|".join(f"(?:{p})" for p in OTP_REQUEST_PATTERNS), re.IGNORECASE)

# Prize and money bait (BISP/8171/Ehsaas SMS, lucky draw, inam).
# Bare currency words ("rs.", "rupees", "rupay") are deliberately absent: they
# appear in every genuine bank balance or payment SMS and flagged those as bait.
PRIZE_KEYWORDS: tuple[str, ...] = (
    "bisp", "8171", "ehsaas", "benazir income support", "lucky draw",
    "lucky winner", "winner", "you have won", "you won", "prize", "jackpot",
    "reward", "cash prize", "inam", "inaam", "mubarak", "jeeta", "jeet gaye",
    "claim your", "congratulations",
)
PRIZE_RE = build_regex(PRIZE_KEYWORDS)

# Single urgency words: two distinct matches are needed to count.
URGENCY_WORDS: tuple[str, ...] = (
    "abhi", "jaldi", "fori", "foran", "warna", "urgent", "urgently",
    "immediately", "asap", "right now", "last chance", "expires today",
    "within 24 hours", "act now", "hurry",
)
URGENCY_WORDS_RE = build_regex(URGENCY_WORDS)

# Urgency action phrases: one match is enough on its own.
URGENCY_ACTION_PHRASES: tuple[str, ...] = (
    "abhi click karein", "abhi click karo", "jaldi click karein",
    "fori click karein", "abhi call karein", "abhi verify karein",
    "click immediately", "click now", "verify immediately", "verify now",
    "reply immediately", "or your account will be", "warna aap ka account",
)
URGENCY_ACTION_RE = build_regex(URGENCY_ACTION_PHRASES)

# Authority and brand impersonation.
AUTHORITY_KEYWORDS: tuple[str, ...] = (
    "nadra", "fbr", "fia", "pta", "bank", "state bank", "sbp", "jazzcash",
    "easypaisa", "hbl", "ubl", "meezan", "nayapay", "shanakhti card",
    "cnic", "customer care", "helpline",
)
AUTHORITY_RE = build_regex(AUTHORITY_KEYWORDS)

# ---------------------------------------------------------------------------
# Call-script data
# ---------------------------------------------------------------------------

# Caller asks the recipient to read out the OTP (variants, English + Roman Urdu).
CALL_OTP_PHRASES: tuple[str, ...] = (
    "tell me the otp", "tell me your otp", "tell me the code",
    "read out the otp", "read me the otp", "read the otp", "say the otp",
    "give me the otp", "give me your otp", "share the otp", "share your otp",
    "what is the otp", "what is your otp", "otp batain", "otp bata do",
    "otp batayen", "code batain", "code bata do", "pin batain",
    "pin bata do", "code bhejain",
)
CALL_OTP_RE = build_regex(CALL_OTP_PHRASES)

# Threat that an account, SIM or CNIC will be blocked.
CALL_BLOCK_PHRASES: tuple[str, ...] = (
    "will be blocked", "will be suspended", "will be closed",
    "will be deactivated", "will be cancelled", "block ho jayega",
    "block ho jayegi", "band ho jayega", "band ho jayegi",
    "account band", "sim band", "sim block", "cnic block",
    "account block", "account blocked", "sim blocked", "cnic blocked",
)
CALL_BLOCK_RE = build_regex(CALL_BLOCK_PHRASES)

# Targets of the block threat; a block phrase counts only with one of these.
CALL_BLOCK_TARGETS: tuple[str, ...] = (
    "account", "sim", "cnic", "number", "card", "wallet", "jazzcash",
    "easypaisa",
)
CALL_BLOCK_TARGET_RE = build_regex(CALL_BLOCK_TARGETS)

# Fake authority claims made by callers (PTA/NADRA/FBR/FIA/bank).
CALL_AUTHORITY_PHRASES: tuple[str, ...] = (
    "calling from nadra", "calling from fbr", "calling from fia",
    "calling from pta", "calling from the bank", "calling from state bank",
    "from nadra", "from fbr", "from fia", "from pta", "from state bank",
    "from the bank", "from your bank", "from jazzcash", "from easypaisa",
    "nadra officer", "fia officer", "fbr officer", "pta officer",
    "bank officer", "bank manager", "nadra se", "fbr se", "fia se",
    "pta se", "bank se", "state bank se", "cybercrime", "cyber crime",
)
CALL_AUTHORITY_RE = build_regex(CALL_AUTHORITY_PHRASES)

# Payment or fee demands (fake processing / legalisation fees).
CALL_PAYMENT_PHRASES: tuple[str, ...] = (
    "processing fee", "legalisation fee", "legalization fee",
    "registration fee", "clearance fee", "verification fee", "send money",
    "transfer money", "pay a fee", "pay the fee", "pay fee",
    "send rupees", "paisay bhejain", "paise bhejain", "fee jama karwayen",
    "fee bhejain", "payment karein", "payment kar do", "easypaisa karein",
    "jazzcash karein",
)
CALL_PAYMENT_RE = build_regex(CALL_PAYMENT_PHRASES)

# Remote-access apps scammers ask victims to install.
REMOTE_ACCESS_APPS: tuple[str, ...] = (
    "anydesk", "teamviewer", "quick support", "quicksupport", "ultraviewer",
    "ammyy", "rustdesk", "airdroid", "screen sharing app",
)
REMOTE_ACCESS_RE = build_regex(REMOTE_ACCESS_APPS)
