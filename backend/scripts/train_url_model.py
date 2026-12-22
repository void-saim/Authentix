"""Train the Authentix Advance URL model.

Usage (from the project root)::

    .venv/bin/python backend/scripts/train_url_model.py [--offline] [--gate 0.94]

The same functions are used by the GUI ``ModelUpdateWorker``:
``fetch_training_data()``, ``add_trust_marks_and_synthetic()`` and
``train_and_validate(data, progress)``.

Artifacts (written atomically, and only when validation accuracy >= gate):
``backend/models/authentix_advance_url.joblib``, ``backend/models/model_metrics.json`` and
``backend/data/top_domains.txt``. ``AUTHENTIX_MODELS_DIR`` and ``AUTHENTIX_DATA_DIR``
override the two directories.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import random
import string
import sys
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:  # allow ``python backend/scripts/train_url_model.py``
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.ensemble import RandomForestClassifier, VotingClassifier  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score  # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold, train_test_split  # noqa: E402
from sklearn.pipeline import FeatureUnion, Pipeline  # noqa: E402

from backend.core import patterns  # noqa: E402
from backend.core.ml_features import URLLexicalExtractor  # noqa: E402
from backend.storage.trust_marks import TrustMark, TrustMarkRepository, data_dir  # noqa: E402

log = logging.getLogger("authentix.trainer")

# --------------------------------------------------------------------------- constants

MODELS_DIR_ENV = "AUTHENTIX_MODELS_DIR"
MODEL_FILENAME = "authentix_advance_url.joblib"
METRICS_FILENAME = "model_metrics.json"
TOP_DOMAINS_FILENAME = "top_domains.txt"

FEED_TIMEOUT = 10  # seconds, per feed download
PHISHING_DB_CAP = 15_000
TRANCO_COUNT = 15_000
SYNTHETIC_TYPOSQUATS = 10_000
FALLBACK_BENIGN = 12_000
FALLBACK_MALICIOUS = 6_000
DEFAULT_SEED = 20240601
DEFAULT_GATE = 0.94

OPENPHISH_URL = (
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
)
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
    "master/phishing-links-ACTIVE-today.txt"
)
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"

CORE_BRANDS = (
    "jazzcash.com.pk", "easypaisa.com.pk", "sadapay.pk", "nayapay.com",
    "hbl.com", "meezanbank.com", "ubldigital.com", "bop.com.pk", "daraz.pk",
    "nadra.gov.pk", "fbr.gov.pk", "ptcl.com.pk", "google.com", "whatsapp.com",
)

# Well-known domains used for the offline benign corpus and as the offline
# Top_Domains_File content.
POPULAR_DOMAINS = (
    "youtube.com", "facebook.com", "instagram.com", "twitter.com", "linkedin.com",
    "wikipedia.org", "amazon.com", "apple.com", "microsoft.com", "netflix.com",
    "paypal.com", "ebay.com", "yahoo.com", "bing.com", "reddit.com", "github.com",
    "stackoverflow.com", "medium.com", "dropbox.com", "adobe.com", "zoom.us",
    "spotify.com", "twitch.tv", "pinterest.com", "tumblr.com", "wordpress.com",
    "cloudflare.com", "mozilla.org", "python.org", "nytimes.com", "bbc.com",
    "cnn.com", "theguardian.com", "dawn.com", "geo.tv", "thenews.com.pk",
    "tribune.com.pk", "urdupoint.com", "olx.com.pk", "pakwheels.com", "zameen.com",
    "foodpanda.pk", "careem.com", "telenor.com.pk", "zong.com.pk", "jazz.com.pk",
    "ufone.com", "ubl.com.pk", "mcb.com.pk", "alfalahbank.com", "bankalfalah.com",
    "askaribank.com", "faysalbank.com", "standardchartered.com", "citibank.com",
    "hsbc.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "visa.com",
    "mastercard.com", "stripe.com", "shopify.com", "aliexpress.com", "alibaba.com",
    "walmart.com", "target.com", "bestbuy.com", "ikea.com", "nike.com", "adidas.com",
    "booking.com", "airbnb.com", "expedia.com", "tripadvisor.com", "emirates.com",
    "pia.com.pk", "dhl.com", "fedex.com", "ups.com", "tcsexpress.com", "leopardscourier.com",
    "bisp.gov.pk", "pakistan.gov.pk", "secp.gov.pk", "hec.gov.pk", "nust.edu.pk",
    "lums.edu.pk", "comsats.edu.pk", "mit.edu", "stanford.edu", "harvard.edu",
    "ox.ac.uk", "cam.ac.uk", "nasa.gov", "who.int", "un.org", "imdb.com",
    "quora.com", "slack.com", "notion.so", "figma.com", "canva.com", "trello.com",
    "atlassian.com", "salesforce.com", "oracle.com", "ibm.com", "intel.com",
    "nvidia.com", "amd.com", "samsung.com", "sony.com", "huawei.com", "xiaomi.com",
    "telegram.org", "signal.org", "skype.com", "outlook.com", "live.com", "icloud.com",
    "gmail.com", "proton.me", "duckduckgo.com", "brave.com", "opera.com",
    "firefox.com", "ubuntu.com", "debian.org", "kernel.org", "gnu.org", "apache.org",
)

SUSPICIOUS_TLDS = ("xyz", "top", "click", "loan", "buzz", "tk", "ml", "ga", "cf",
                   "gq", "work", "vip", "icu", "cam", "cm")

ProgressCallback = Callable[[str, int], None]

# --------------------------------------------------------------------------- data model


@dataclass(frozen=True)
class Sample:
    url: str
    label: int  # 1 = malicious, 0 = benign
    group: str  # samples sharing a group never straddle the train/validation split


@dataclass
class TrainingData:
    samples: list[Sample] = field(default_factory=list)
    top_domains: list[str] = field(default_factory=list)
    new_threats_count: int = 0  # distinct malicious URLs learned from live feeds
    feed_results: dict[str, int] = field(default_factory=dict)  # feed name -> rows (0 = failed)
    used_fallback_malicious: bool = False
    used_fallback_benign: bool = False

    @property
    def all_feeds_failed(self) -> bool:
        """True when no live feed (malicious or benign) delivered anything."""
        return not any(self.feed_results.values())


@dataclass
class TrainResult:
    accepted: bool
    aborted: bool = False
    message: str = ""
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    total_samples: int = 0
    new_threats_count: int = 0
    trained_at: str = ""
    gate: float = DEFAULT_GATE

    @property
    def rejected_accuracy(self) -> float | None:
        return None if self.accepted or self.aborted else self.accuracy

    def metrics(self) -> dict:
        return {
            "trained_at": self.trained_at,
            "total_samples": self.total_samples,
            "new_threats_count": self.new_threats_count,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
        }


def models_dir() -> Path:
    """``backend/models/`` directory, overridable with ``AUTHENTIX_MODELS_DIR``."""
    override = os.environ.get(MODELS_DIR_ENV)
    if override:
        return Path(override)
    return PROJECT_ROOT / "backend" / "models"


def _emit(progress: ProgressCallback | None, stage: str, percent: int) -> None:
    if progress is None:
        return
    try:
        progress(stage, max(0, min(100, int(percent))))
    except Exception:  # a broken GUI callback must never break training
        log.exception("progress callback failed")


# --------------------------------------------------------------------------- helpers


def _host_of(url: str) -> str:
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        return (urlsplit(raw).hostname or "").rstrip(".").casefold()
    except ValueError:
        return ""


def _group_of(url: str) -> str:
    host = _host_of(url)
    return patterns.registered_domain(host) or host or url


def _split_domain(domain: str) -> tuple[str, str]:
    """``jazzcash.com.pk`` -> (``jazzcash``, ``com.pk``)."""
    ext = patterns.EXTRACTOR(domain)
    if ext.domain and ext.suffix:
        return ext.domain, ext.suffix
    return domain, ""


def _dedupe(urls: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for url in urls:
        key = url.strip()
        if key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _finalize(samples: Iterable[Sample]) -> list[Sample]:
    """Drop duplicate URLs. A URL seen in both classes stays malicious."""
    best: dict[str, Sample] = {}
    for s in samples:
        old = best.get(s.url)
        if old is None or (s.label == 1 and old.label == 0):
            best[s.url] = s
    return list(best.values())


# --------------------------------------------------------------------------- feeds


def _download(session, url: str):
    response = session.get(url, timeout=FEED_TIMEOUT)
    response.raise_for_status()
    return response


def _parse_url_lines(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith(("http://", "https://")):
            out.append(line)
    return out


def _parse_tranco(content: bytes, count: int) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        name = next(n for n in archive.namelist() if n.lower().endswith(".csv"))
        with archive.open(name) as handle:
            reader = csv.reader(io.TextIOWrapper(handle, encoding="utf-8", errors="replace"))
            domains: list[str] = []
            for row in reader:
                if len(row) >= 2 and row[1].strip():
                    domains.append(row[1].strip().lower())
                if len(domains) >= count:
                    break
    return domains


def fetch_training_data(
    session=None,
    *,
    offline: bool = False,
    seed: int = DEFAULT_SEED,
    progress: ProgressCallback | None = None,
    fallback_benign: int = FALLBACK_BENIGN,
    fallback_malicious: int = FALLBACK_MALICIOUS,
) -> TrainingData:
    """Download the feeds, falling back to a deterministic corpus per class.

    A feed that fails or times out is logged (feed name and error type only,
    never URLs from the feed) and skipped. ``offline=True`` skips every
    download. ``data.all_feeds_failed`` tells callers (the GUI worker) that
    nothing live was reachable.
    """
    rng = random.Random(seed)
    data = TrainingData()
    malicious: list[str] = []
    benign_domains: list[str] = []

    if not offline:
        if session is None:
            import requests

            session = requests.Session()
        steps = (
            ("openphish", OPENPHISH_URL),
            ("urlhaus", URLHAUS_URL),
            ("phishing_database", PHISHING_DB_URL),
        )
        for i, (name, url) in enumerate(steps):
            _emit(progress, f"fetching {name}", 2 + i * 5)
            try:
                urls = _parse_url_lines(_download(session, url).text)
                if name == "phishing_database" and len(urls) > PHISHING_DB_CAP:
                    urls = random.Random(seed).sample(sorted(urls), PHISHING_DB_CAP)
                data.feed_results[name] = len(urls)
                malicious.extend(urls)
            except Exception as exc:
                data.feed_results[name] = 0
                log.warning("feed %s skipped: %s", name, type(exc).__name__)
        _emit(progress, "fetching tranco", 17)
        try:
            benign_domains = _parse_tranco(_download(session, TRANCO_URL).content, TRANCO_COUNT)
            data.feed_results["tranco"] = len(benign_domains)
        except Exception as exc:
            data.feed_results["tranco"] = 0
            log.warning("feed tranco skipped: %s", type(exc).__name__)

    malicious = _dedupe(malicious)
    data.new_threats_count = len(malicious)
    samples: list[Sample] = [Sample(u, 1, _group_of(u)) for u in malicious]

    if benign_domains:
        top_domains = _dedupe([*CORE_BRANDS, *benign_domains])
        samples.extend(_benign_from_domains(top_domains, rng))
    else:
        data.used_fallback_benign = True
        top_domains = _dedupe([*CORE_BRANDS, *POPULAR_DOMAINS])
        samples.extend(_fallback_benign(rng, fallback_benign))
    if not malicious:
        data.used_fallback_malicious = True
        samples.extend(_fallback_malicious(rng, fallback_malicious))

    data.samples = _finalize(samples)
    data.top_domains = top_domains
    _emit(progress, "data ready", 20)
    return data


# --------------------------------------------------------------------------- benign corpus

_WORDS = (
    "garden", "river", "mountain", "coffee", "bakery", "studio", "design", "travel",
    "photo", "music", "movie", "health", "clinic", "dental", "fitness", "yoga",
    "school", "academy", "college", "library", "science", "history", "market",
    "fashion", "jewelry", "furniture", "kitchen", "recipe", "pizza", "burger",
    "sports", "cricket", "football", "hockey", "garage", "motors", "bikes",
    "books", "novel", "poetry", "gallery", "museum", "theatre", "festival",
    "events", "wedding", "florist", "pets", "vet", "farm", "organic", "energy",
    "solar", "water", "cleaning", "repair", "plumbing", "builders", "realty",
    "homes", "rentals", "hotel", "hostel", "resort", "tours", "flights", "cargo",
    "logistics", "software", "cloud", "data", "robotics", "systems", "network",
    "digital", "media", "news", "daily", "herald", "post", "times", "journal",
    "review", "guide", "forum", "community", "charity", "foundation", "trust",
    "legal", "lawyers", "tax", "accounts", "insurance", "capital", "finance",
    "labs", "works", "group", "partners", "global", "united", "royal", "golden",
    "blue", "green", "red", "bright", "smart", "swift", "prime", "urban", "rural",
    "northern", "southern", "eastern", "western", "lahore", "karachi", "islamabad",
    "peshawar", "quetta", "multan", "faisalabad", "sialkot", "london", "paris",
)
_BENIGN_TLDS = (
    ("com", 40), ("org", 8), ("net", 8), ("pk", 8), ("com.pk", 12), ("edu.pk", 3),
    ("gov.pk", 2), ("co.uk", 4), ("io", 4), ("info", 3), ("edu", 2), ("ac.uk", 1),
    ("co", 2), ("us", 1), ("ca", 1), ("de", 1),
)
_SUBS = ("www", "blog", "shop", "mail", "support", "docs", "news", "app", "store", "help")
_BENIGN_PATHS = (
    "", "/", "/about", "/contact", "/products/{w}", "/blog/{y}/{m}/{w}-{w2}",
    "/news/{w}.html", "/login", "/account/settings", "/search?q={w}",
    "/category/{w}?page={n}", "/en/{w}/{w2}", "/faq", "/careers/{w}", "/shop/{w}-{w2}",
    "/index.html", "/privacy-policy", "/terms", "/products?sort=price&page={n}",
    "/docs/{w}/{w2}", "/events/{y}", "/signin", "/cart", "/wiki/{w}_{w2}",
)


def _weighted_tld(rng: random.Random) -> str:
    total = sum(w for _, w in _BENIGN_TLDS)
    pick = rng.uniform(0, total)
    acc = 0.0
    for tld, weight in _BENIGN_TLDS:
        acc += weight
        if pick <= acc:
            return tld
    return "com"


def _fill_path(template: str, rng: random.Random) -> str:
    return (template.replace("{w2}", rng.choice(_WORDS)).replace("{w}", rng.choice(_WORDS))
            .replace("{y}", str(rng.randint(2015, 2025)))
            .replace("{m}", f"{rng.randint(1, 12):02d}").replace("{n}", str(rng.randint(1, 40))))


def _benign_url(domain: str, rng: random.Random) -> str:
    scheme = "https" if rng.random() < 0.88 else "http"
    host = domain
    roll = rng.random()
    if roll < 0.45:
        host = "www." + domain
    elif roll < 0.55:
        host = f"{rng.choice(_SUBS)}.{domain}"
    return f"{scheme}://{host}{_fill_path(rng.choice(_BENIGN_PATHS), rng)}"


def _benign_from_domains(domains: Iterable[str], rng: random.Random) -> list[Sample]:
    out = []
    for domain in domains:
        url = _benign_url(domain, rng)
        out.append(Sample(url, 0, _group_of(url)))
    return out


def _fallback_benign(rng: random.Random, count: int) -> list[Sample]:
    """Deterministic benign corpus: real well-known domains plus invented sites."""
    out: list[Sample] = []
    for domain in (*CORE_BRANDS, *POPULAR_DOMAINS):
        for _ in range(3):  # several path variants of each real site
            url = _benign_url(domain, rng)
            out.append(Sample(url, 0, _group_of(url)))
    seen_domains: set[str] = set()
    attempts = 0
    while len(out) < count and attempts < count * 20:
        attempts += 1
        shape = rng.random()
        if shape < 0.5:
            label = rng.choice(_WORDS) + rng.choice(_WORDS)
        elif shape < 0.8:
            label = f"{rng.choice(_WORDS)}-{rng.choice(_WORDS)}"
        else:
            label = rng.choice(_WORDS)
        domain = f"{label}.{_weighted_tld(rng)}"
        if domain in seen_domains:
            continue
        seen_domains.add(domain)
        url = _benign_url(domain, rng)
        out.append(Sample(url, 0, _group_of(url)))
    return out


# --------------------------------------------------------------------------- malicious corpus

_PHISH_BRANDS = (
    "paypal", "apple", "microsoft", "netflix", "amazon", "facebook", "instagram",
    "whatsapp", "google", "dhl", "fedex", "tcs", "jazzcash", "easypaisa", "hbl",
    "ubl", "meezan", "nadra", "bisp", "daraz", "sadapay", "nayapay", "telenor",
    "zong", "ufone", "binance", "coinbase", "steam", "dropbox", "linkedin",
    "icloud", "outlook", "alfalah", "askari", "mcb", "fbr", "ptcl", "careem",
)
_PHISH_WORDS = (
    "verify", "login", "secure", "account", "update", "support", "billing",
    "refund", "claim", "reward", "bonus", "confirm", "unlock", "suspended",
    "alert", "signin", "wallet", "payment", "invoice", "delivery", "parcel",
    "tracking", "customs", "recover", "validate", "limited", "security", "center",
    "helpdesk", "service", "online", "portal", "official", "registration", "prize",
)
_PLATFORMS = ("weebly.com", "blogspot.com", "000webhostapp.com", "firebaseapp.com",
              "github.io", "web.app", "netlify.app", "pages.dev", "wixsite.com")
_PHISH_PATHS = (
    "/login", "/login.php", "/signin.html", "/verify/account?token={r}",
    "/secure/update.php?id={n}&session={r}", "/wp-content/uploads/{n}/login.php",
    "/wp-includes/{r}/index.php", "/cgi-bin/{r}.cgi", "/~{r}/signin/", "/account/confirm",
    "/auth/{r}", "/webscr?cmd=_login&dispatch={r}", "/claim?ref={r}%20{n}",
    "/{r}/{r2}.html", "/index.php?id={n}", "/", "", "/pay/{r}", "/track?no={n}",
    "/bisp/registration", "/fee/{n}", "/rewards/{r}",
)


def _rand_str(rng: random.Random, low: int, high: int) -> str:
    return "".join(rng.choice(string.ascii_lowercase + string.digits)
                   for _ in range(rng.randint(low, high)))


def _phish_path(rng: random.Random) -> str:
    return (rng.choice(_PHISH_PATHS).replace("{r2}", _rand_str(rng, 3, 8))
            .replace("{r}", _rand_str(rng, 4, 16)).replace("{n}", str(rng.randint(10, 99999))))


def _rand_ip(rng: random.Random) -> str:
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


def _fallback_malicious(rng: random.Random, count: int) -> list[Sample]:
    """Deterministic phishing corpus built from seeded templates."""
    out: list[Sample] = []
    seen: set[str] = set()
    attempts = 0
    while len(out) < count and attempts < count * 20:
        attempts += 1
        brand = rng.choice(_PHISH_BRANDS)
        word = rng.choice(_PHISH_WORDS)
        tld = rng.choice(SUSPICIOUS_TLDS)
        kind = rng.randrange(11)
        scheme = "https" if rng.random() < 0.45 else "http"
        if kind == 0:
            host = f"{brand}-{word}.{tld}"
        elif kind == 1:
            host = f"{word}{brand}.{tld}"
        elif kind == 2:
            host = f"{brand}.{word}-{rng.choice(_PHISH_WORDS)}.{tld}"
        elif kind == 3:
            host = f"{brand}.com.{word}-{_rand_str(rng, 3, 7)}.{tld}"
        elif kind == 4:
            host = _rand_ip(rng)
            if rng.random() < 0.4:
                host += f":{rng.choice((8080, 8000, 81, 8443))}"
            scheme = "http"
        elif kind == 5:
            host = f"{brand}.com@{_rand_ip(rng)}"
            scheme = "http"
        elif kind == 6:
            host = f"xn--{brand}-{_rand_str(rng, 3, 6)}.{rng.choice(('com', 'net', tld))}"
        elif kind == 7:
            host = f"{_rand_str(rng, 8, 16)}.{tld}"
        elif kind == 8:
            host = f"{brand}-{word}-{_rand_str(rng, 2, 5)}.{rng.choice(_PLATFORMS)}"
            scheme = "https"
        elif kind == 9:
            host = f"{rng.choice(('secure', 'my', 'web', 'login'))}-{brand}-{rng.choice(('pk', 'pak', 'online', 'app'))}.{tld}"
        else:
            host = f"{brand}{rng.choice(('', '-'))}{rng.choice(('2024', '2025', 'pk', 'free', 'gift'))}.{tld}"
        url = f"{scheme}://{host}{_phish_path(rng)}"
        if url in seen:
            continue
        seen.add(url)
        out.append(Sample(url, 1, _group_of(url)))
    return out


# --------------------------------------------------------------------------- synthetic typosquats

_HOMOGLYPHS = (("o", "0"), ("l", "1"), ("i", "1"), ("i", "l"), ("l", "i"), ("m", "rn"), ("rn", "m"))
_SWAP_TLDS = ("cm", "pk", "xyz")
_SPOOF_TLDS = ("xyz", "top", "click", "cm", "work", "vip", "icu")
_SPOOF_WORDS = ("secure", "verify", "login", "account", "update", "support", "portal", "help")
_SQUAT_PATHS = ("", "/", "/login", "/signin", "/verify", "/account/login", "/secure/update",
                "/reset-password", "/claim", "/pay", "/index.php", "/webapp/login")


def _drop_char(label: str, rng: random.Random) -> str:
    i = rng.randrange(len(label))
    return label[:i] + label[i + 1:]


def _transpose(label: str, rng: random.Random) -> str:
    i = rng.randrange(len(label) - 1)
    return label[:i] + label[i + 1] + label[i] + label[i + 2:]


def _homoglyph(label: str, rng: random.Random) -> str:
    options = [(a, b) for a, b in _HOMOGLYPHS if a in label]
    if not options:
        return _drop_char(label, rng)
    old, new = rng.choice(options)
    positions = [i for i in range(len(label)) if label.startswith(old, i)]
    i = rng.choice(positions)
    return label[:i] + new + label[i + len(old):]


def _swap_suffix(suffix: str, rng: random.Random) -> str:
    choice = rng.choice((*_SWAP_TLDS, "cm-pk"))
    if choice == "cm-pk":  # com.pk -> cm.pk style
        if suffix.startswith("com."):
            return "cm." + suffix[4:]
        return "cm." + suffix if suffix else "cm"
    return choice


def _typosquat_host(base: str, rng: random.Random) -> str | None:
    label, suffix = _split_domain(base)
    if len(label) < 4:
        return None
    kind = rng.randrange(9)
    if kind == 0:
        host = f"{_drop_char(label, rng)}.{suffix}"
    elif kind == 1:
        host = f"{_transpose(label, rng)}.{suffix}"
    elif kind == 2:
        host = f"{_homoglyph(label, rng)}.{suffix}"
    elif kind == 3:
        host = f"{label}.{_swap_suffix(suffix, rng)}"
    elif kind == 4:  # drop + TLD swap, the jazcash.cm.pk pattern
        host = f"{_drop_char(label, rng)}.{_swap_suffix(suffix, rng)}"
    elif kind == 5:  # homoglyph + TLD swap
        host = f"{_homoglyph(label, rng)}.{_swap_suffix(suffix, rng)}"
    elif kind == 6:  # brand as subdomain of an unrelated domain
        host = f"{label}.{rng.choice(_SPOOF_WORDS)}-{_rand_str(rng, 3, 6)}.{rng.choice(_SPOOF_TLDS)}"
    elif kind == 7:  # full brand domain used as a subdomain
        host = f"{label}.{suffix}.{rng.choice(_SPOOF_WORDS)}-{_rand_str(rng, 3, 6)}.{rng.choice(_SPOOF_TLDS)}"
    else:  # two character edits
        host = f"{_transpose(_drop_char(label, rng), rng) if len(label) > 4 else _drop_char(label, rng)}.{suffix}"
    host = host.strip(".")
    return None if host == base else host


def generate_typosquats(bases: list[str], count: int, rng: random.Random) -> list[Sample]:
    """``count`` unique class-1 samples. Each sample's group is its base domain."""
    out: list[Sample] = []
    seen: set[str] = set()
    attempts = 0
    while bases and len(out) < count and attempts < count * 30:
        attempts += 1
        base = rng.choice(bases)
        host = _typosquat_host(base, rng)
        if host is None:
            continue
        scheme = "https" if rng.random() < 0.35 else "http"
        url = f"{scheme}://{host}{rng.choice(_SQUAT_PATHS)}"
        if url in seen:
            continue
        seen.add(url)
        out.append(Sample(url, 1, base))
    return out


def add_trust_marks_and_synthetic(
    data: TrainingData,
    marks: Iterable[TrustMark] = (),
    seed: int = DEFAULT_SEED,
    count: int = SYNTHETIC_TYPOSQUATS,
    variants_per_mark: int = 12,
) -> TrainingData:
    """Return a new TrainingData with trust marks and seeded typosquats added.

    Dangerous marks become class 1 plus synthetic lookalike variants; Safe
    marks become class 0. Same inputs and seed give identical output.
    """
    rng = random.Random(seed)
    marks = sorted(marks, key=lambda m: m.domain)
    extra: list[Sample] = []
    for mark in marks:
        domain = mark.domain.strip().lower()
        if mark.status == "Dangerous":
            extra.append(Sample(f"http://{domain}/", 1, domain))
            extra.append(Sample(f"https://{domain}/login", 1, domain))
            extra.extend(generate_typosquats([domain], variants_per_mark, rng))
        elif mark.status == "Safe":
            extra.append(Sample(f"https://{domain}/", 0, domain))
            extra.append(Sample(f"https://www.{domain}/", 0, domain))

    # Typosquat targets: Core_Brands plus popular benign registrable domains.
    benign_pool = sorted({s.group for s in data.samples if s.label == 0 and s.group})
    pool = rng.sample(benign_pool, min(len(benign_pool), 2000))
    core_count = count // 2
    synthetic = generate_typosquats(list(CORE_BRANDS), core_count, rng)
    synthetic += generate_typosquats(_dedupe([*pool, *POPULAR_DOMAINS]), count - len(synthetic), rng)

    merged = TrainingData(
        samples=_finalize([*data.samples, *extra, *synthetic]),
        top_domains=list(data.top_domains),
        new_threats_count=data.new_threats_count,
        feed_results=dict(data.feed_results),
        used_fallback_malicious=data.used_fallback_malicious,
        used_fallback_benign=data.used_fallback_benign,
    )
    return merged


# --------------------------------------------------------------------------- model


def build_pipeline(n_estimators: int = 150) -> Pipeline:
    union = FeatureUnion([
        ("lexical", URLLexicalExtractor()),
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5),
                                  max_features=20000, sublinear_tf=True)),
    ])
    voter = VotingClassifier(
        estimators=[
            ("lr", LogisticRegression(max_iter=1000, C=2.0)),
            ("rf", RandomForestClassifier(n_estimators=n_estimators, max_depth=28,
                                          n_jobs=-1, random_state=42)),
        ],
        voting="soft",
    )
    return Pipeline([("features", union), ("model", voter)])


def split_indices(samples: list[Sample], seed: int = 42, folds: int = 5):
    """Stratified held-out split where every group stays on one side.

    Typosquats share their base domain as group, so near-duplicates of one
    brand never appear in both train and validation.
    """
    y = np.array([s.label for s in samples])
    groups = np.array([s.group for s in samples])
    idx = np.arange(len(samples))
    try:
        splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
        train_idx, val_idx = next(splitter.split(idx, y, groups))
        if len(set(y[train_idx])) == 2 and len(set(y[val_idx])) == 2:
            return train_idx, val_idx
    except ValueError:
        pass
    # Too little data for grouping: fall back to a plain stratified split.
    return train_test_split(idx, test_size=0.2, stratify=y, random_state=seed)


def _atomic_replace_all(writers: list[tuple[Path, Callable[[Path], None]]]) -> None:
    """Write every file to a temp name first, then replace each target.

    If any temp write fails nothing is replaced and all temp files are removed.
    """
    temps: list[tuple[Path, Path]] = []
    try:
        for target, write in writers:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".tmp")
            temps.append((tmp, target))
            write(tmp)
        for tmp, target in temps:
            os.replace(tmp, target)
    finally:
        for tmp, _ in temps:
            try:
                tmp.unlink()
            except OSError:
                pass


def train_and_validate(
    data: TrainingData,
    progress: ProgressCallback | None = None,
    gate: float = DEFAULT_GATE,
    *,
    models_path: Path | None = None,
    data_path: Path | None = None,
    pipeline: Pipeline | None = None,
    require_network: bool = False,
    seed: int = 42,
) -> TrainResult:
    """Train, validate and, when accuracy >= ``gate``, write the artifacts.

    ``progress(stage, percent)`` is called as the run advances. With
    ``require_network=True`` the run aborts (no files touched) when no live
    feed delivered anything.
    """
    trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if require_network and data.all_feeds_failed:
        return TrainResult(False, aborted=True, trained_at=trained_at, gate=gate,
                           message="No threat feed was reachable; the device appears to be offline.")
    samples = data.samples
    labels = {s.label for s in samples}
    if len(samples) < 10 or labels != {0, 1}:
        return TrainResult(False, aborted=True, trained_at=trained_at, gate=gate,
                           message="Not enough training data of both classes.")

    models_path = Path(models_path) if models_path is not None else models_dir()
    data_path = Path(data_path) if data_path is not None else data_dir()

    _emit(progress, "splitting", 25)
    train_idx, val_idx = split_indices(samples, seed)
    urls = [s.url for s in samples]
    y = np.array([s.label for s in samples])
    x_train = [urls[i] for i in train_idx]
    x_val = [urls[i] for i in val_idx]

    _emit(progress, "training", 30)
    model = pipeline if pipeline is not None else build_pipeline()
    model.fit(x_train, y[train_idx])

    _emit(progress, "validating", 75)
    predicted = model.predict(x_val)
    truth = y[val_idx]
    result = TrainResult(
        accepted=False,
        accuracy=float(accuracy_score(truth, predicted)),
        precision=float(precision_score(truth, predicted, zero_division=0)),
        recall=float(recall_score(truth, predicted, zero_division=0)),
        f1_score=float(f1_score(truth, predicted, zero_division=0)),
        total_samples=len(samples),
        new_threats_count=data.new_threats_count,
        trained_at=trained_at,
        gate=gate,
    )
    if result.accuracy < gate:
        result.message = (f"Validation accuracy {result.accuracy:.4f} is below the gate "
                          f"{gate:.2f}; the previous model was kept.")
        _emit(progress, "rejected", 100)
        return result

    _emit(progress, "writing", 90)
    top = data.top_domains or list(_dedupe([*CORE_BRANDS, *POPULAR_DOMAINS]))
    _atomic_replace_all([
        (models_path / MODEL_FILENAME, lambda p: joblib.dump(model, p)),
        (models_path / METRICS_FILENAME,
         lambda p: p.write_text(json.dumps(result.metrics(), indent=2), encoding="utf-8")),
        (data_path / TOP_DOMAINS_FILENAME,
         lambda p: p.write_text("\n".join(top) + "\n", encoding="utf-8")),
    ])
    result.accepted = True
    result.message = f"Model accepted with validation accuracy {result.accuracy:.4f}."
    _emit(progress, "done", 100)
    return result


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train the Authentix Advance URL model.")
    parser.add_argument("--offline", action="store_true", help="skip downloads, use the built-in corpus")
    parser.add_argument("--gate", type=float, default=DEFAULT_GATE, help="minimum validation accuracy")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed for generated data")
    parser.add_argument("--synthetic", type=int, default=SYNTHETIC_TYPOSQUATS,
                        help="number of synthetic typosquats")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    def show(stage: str, percent: int) -> None:
        print(f"[{percent:3d}%] {stage}", flush=True)

    data = fetch_training_data(offline=args.offline, seed=args.seed, progress=show)
    marks = TrustMarkRepository().list()
    data = add_trust_marks_and_synthetic(data, marks, seed=args.seed, count=args.synthetic)
    result = train_and_validate(data, show, gate=args.gate)
    print(result.message)
    print(json.dumps(result.metrics(), indent=2))
    return 0 if result.accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
