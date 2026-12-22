"""Network-free URL feature extraction for the URL scoring model.

``extract_features`` is a pure function of the URL string. It never touches the
network or the threat database, never logs, and never raises. Every value is
a float in [0, 1] and the order follows ``FEATURE_NAMES``.
"""
from __future__ import annotations

import json
import math
import random
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from platformdirs import user_data_dir

from backend.core import patterns
from backend.core import url as _url
from backend.exceptions import AuthentixError

FEATURE_NAMES: tuple[str, ...] = (
    "official_verified",
    "official_unlisted",
    "brand_lookalike",
    "subdomain_trap",
    "brand_token",
    "lure_token_ratio",
    "is_ip",
    "has_at",
    "shortener",
    "suspicious_tld",
    "explicit_http",
    "https",
    "subdomain_labels",
    "punycode",
    "digit_ratio",
    "hyphen_count",
    "host_length",
    "path_depth",
    "has_query",
)

SEED = 1337
EPOCHS = 200
LEARNING_RATE = 0.1
L2 = 0.001
RETRAIN_REPLAY = 5  # confirmed examples are repeated so they outweigh one seed row

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def _unit(value: float) -> float:
    """Clamp ``value`` into [0, 1]."""
    if not math.isfinite(value):
        return 0.0
    return min(1.0, max(0.0, float(value)))


def extract_features(url: str) -> list[float] | None:
    """Return the feature vector of ``url`` or None when it is not a valid URL."""
    if not isinstance(url, str):
        return None
    try:
        text = url.strip()
        analyzer = _url.URLAnalyzer()
        analyzer._validate(text)
        parsed = analyzer._parse(text)
        return _build(text, parsed)
    except (AuthentixError, ValueError):
        return None


def _build(text: str, parsed: "_url._ParsedUrl") -> list[float]:
    host = parsed.host
    status = parsed.status
    explicit = _SCHEME_RE.match(text) is not None
    scheme = text.split(":", 1)[0].lower() if explicit else ""
    parts = urlsplit(text if explicit else "//" + text)
    lure_text = parsed.path if parsed.is_ip else host + "/" + parsed.path
    tokens = _url._TOKEN_SPLIT_RE.split(lure_text.casefold())
    lure_hits = sum(1 for t in tokens if t in _url.LURE_KEYWORDS)
    labels = host.split(".")
    subdomain = "" if parsed.is_ip else patterns.EXTRACTOR(host).subdomain
    sub_count = len(subdomain.split(".")) if subdomain else 0
    brand_token = (not parsed.is_ip
                   and status is patterns.OfficialStatus.NOT_OFFICIAL
                   and any(_url._brand_in_host(b, host) for b in patterns.BRANDS))
    path_depth = len([seg for seg in parsed.path.split("/") if seg])
    values = (
        status is patterns.OfficialStatus.VERIFIED,
        status is patterns.OfficialStatus.OFFICIAL_UNLISTED,
        parsed.lookalike_brand is not None,
        parsed.trap,
        brand_token,
        min(lure_hits, 3) / 3,
        parsed.is_ip,
        "@" in text,
        _url.URLAnalyzer._is_shortener(host),
        host.endswith(patterns.SUSPICIOUS_TLDS),
        parsed.explicit_http,
        scheme == "https",
        min(sub_count, 6) / 6,
        any(label.startswith("xn--") for label in labels),
        sum(c.isdigit() for c in host) / len(host),
        min(host.count("-"), 4) / 4,
        min(len(host), 60) / 60,
        min(path_depth, 5) / 5,
        bool(parts.query),
    )
    return [_unit(float(v)) for v in values]


# --------------------------------------------------------------------------
# Logistic model (stdlib only)
# --------------------------------------------------------------------------

# Synthetic seed data. Every scam-style host is fictional; none is a real
# malicious site and none appears in the threat database's SEED_DOMAINS.
# Official-style and benign examples are labelled False (not a scam).
_OFFICIAL_STYLE: tuple[str, ...] = (
    "https://www.jazzcash.com.pk/",
    "https://www.jazzcash.com.pk/help/contact",
    "https://jazzcash.com.pk/",
    "https://www.easypaisa.com.pk/",
    "https://easypaisa.com.pk/login",
    "https://www.hbl.com/personal",
    "https://hbl.com/",
    "https://www.meezanbank.com/",
    "https://www.meezanbank.com/accounts/savings",
    "https://www.ubl.com.pk/",
    "https://www.nayapay.com/",
    "https://www.nadra.gov.pk/",
    "https://nadra.gov.pk/services",
    "https://www.bisp.gov.pk/",
    "https://bisp.gov.pk/",
    "https://www.fbr.gov.pk/",
    "https://iris.fbr.gov.pk/",
    "https://iris.fbr.gov.pk/login",
    "https://app.secure.jazzcash.com.pk/",
    "https://portal.hbl.com/account",
    "https://www.example.com/",
    "https://www.example.com/about/team",
    "https://docs.example.org/guide/start",
    "https://example.net/products?id=42",
    "https://www.example.org/news/2024/report",
    "https://shop.example.com/cart",
    "https://blog.example.com/posts/hello-world",
    "https://learn.example.edu/courses",
)

_SCAM_STYLE: tuple[str, ...] = (
    "http://jazzcash-verify.xyz/login",
    "http://jazzcash-verify.tk/x",
    "https://j4zzcash.com.pk/claim",
    "https://bisp.gov.pk.reward-claim.top/8171",
    "http://bisp-8171-portal.com/claim",
    "http://bisp-8171-inam.xyz/",
    "http://easypaisa-prize.top/claim/reward",
    "https://e4sypaisa-login.click/verify",
    "http://hbl-secure-update.xyz/update",
    "http://nadra-cnic-blocked.tk/verify",
    "https://meezan-bank-verify.top/login",
    "http://ubl-reward.work/claim",
    "http://nayapay-login.support/verify",
    "https://fbr.gov.pk.refund-claim.xyz/cnic",
    "http://nadra.gov.pk.cnic-update.top/login",
    "http://192.0.2.10/login",
    "http://203.0.113.7/verify/account",
    "http://198.51.100.4/claim",
    "http://bit.ly/jazzcash-verify",
    "http://tinyurl.com/prize-claim",
    "http://secure-pay-demo.xyz/login?acct=1",
    "http://free-prize-demo.top/claim",
    "http://account-blocked-demo.click/verify",
    "http://login.verify.account.update.demo-pay.tk/x",
    "http://demo-wallet-reward.ml/claim/prize",
    "https://xn--jazzcash-verify-demo.xyz/login",
    "http://user@verify-demo-bank.xyz/login",
    "http://demo-bank-1234-5678.top/verify",
    "http://fake-demo-portal.cf/update",
    "http://claim-your-reward-demo.gq/login",
    "https://secure.login.demo-bank-verify.work/update",
    "http://easypaisa-8171.example-scam.xyz/claim",
)

SEED_EXAMPLES: tuple[tuple[str, bool], ...] = (
    tuple((u, False) for u in _OFFICIAL_STYLE)
    + tuple((u, True) for u in _SCAM_STYLE)
)


@dataclass(frozen=True)
class ModelWeights:
    """Bias and one weight per feature name."""

    bias: float
    weights: dict[str, float]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def _score(weights: ModelWeights, features: list[float]) -> float:
    z = weights.bias + sum(weights.weights[n] * x
                           for n, x in zip(FEATURE_NAMES, features))
    return _sigmoid(z)


def _prepare(examples) -> list[tuple[list[float], float]]:
    prepared = []
    for url, is_scam in examples:
        feats = extract_features(url)
        if feats is not None:
            prepared.append((feats, 1.0 if is_scam else 0.0))
    return prepared


def _fit(start: ModelWeights, data: list[tuple[list[float], float]],
         epochs: int = EPOCHS) -> ModelWeights:
    """Deterministic SGD: a fresh ``Random(SEED)`` shuffles every run."""
    rng = random.Random(SEED)
    bias = start.bias
    w = [start.weights[n] for n in FEATURE_NAMES]
    order = list(range(len(data)))
    for _ in range(epochs):
        rng.shuffle(order)
        for i in order:
            x, y = data[i]
            z = bias + sum(wi * xi for wi, xi in zip(w, x))
            err = _sigmoid(z) - y
            bias -= LEARNING_RATE * err
            for j, xj in enumerate(x):
                w[j] -= LEARNING_RATE * (err * xj + L2 * w[j])
    return ModelWeights(bias, dict(zip(FEATURE_NAMES, w)))


def train() -> ModelWeights:
    """Train from zero weights on ``SEED_EXAMPLES``; identical on every run."""
    zero = ModelWeights(0.0, {n: 0.0 for n in FEATURE_NAMES})
    return _fit(zero, _prepare(SEED_EXAMPLES))


# Output of ``train()`` (SEED=1337, EPOCHS=200), pasted as a constant.
BUNDLED_WEIGHTS: ModelWeights = ModelWeights(
    -0.702216762458961,
    {
        "official_verified": -2.00748180549859,
        "official_unlisted": -0.646524469725848,
        "brand_lookalike": 3.509404329412325,
        "subdomain_trap": 0.18257103606897704,
        "brand_token": 0.44458946035852515,
        "lure_token_ratio": 3.156779892805693,
        "is_ip": 0.8527613214364155,
        "has_at": 0.047315125205262695,
        "shortener": 0.7438639365426168,
        "suspicious_tld": 2.130793013111887,
        "explicit_http": 2.173923014580336,
        "https": -2.4772322286176807,
        "subdomain_labels": -0.5583482543146002,
        "punycode": 0.06108709166989938,
        "digit_ratio": 0.8482294998374077,
        "hyphen_count": 1.0095723657138647,
        "host_length": 0.18203592689911818,
        "path_depth": -0.16083418722460227,
        "has_query": -0.341574058163241,
    },
)


def probability(url: str, weights: ModelWeights | None = None) -> float:
    """Scam probability in [0, 1]; 0.0 when ``url`` is not a valid URL."""
    feats = extract_features(url)
    if feats is None:
        return 0.0
    return _score(weights or BUNDLED_WEIGHTS, feats)


WEIGHTS_VERSION = 1
WEIGHTS_FILENAME = "url_model_weights.json"


def default_weights_path() -> Path:
    """Location of the persisted weights (tests redirect this function)."""
    return Path(user_data_dir("authentix")) / WEIGHTS_FILENAME


def _weights_to_json(weights: ModelWeights) -> str:
    return json.dumps({
        "version": WEIGHTS_VERSION,
        "bias": weights.bias,
        "weights": {n: weights.weights[n] for n in FEATURE_NAMES},
    })


def _weights_from_json(text: str) -> ModelWeights:
    """Parse and validate; raises ValueError, KeyError or TypeError on bad data."""
    data = json.loads(text)
    if not isinstance(data, dict) or data.get("version") != WEIGHTS_VERSION:
        raise ValueError("bad version")
    raw = data["weights"]
    if not isinstance(raw, dict) or set(raw) != set(FEATURE_NAMES):
        raise ValueError("bad feature names")

    def number(value: object) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError("not a number")
        out = float(value)
        if not math.isfinite(out):
            raise ValueError("not finite")
        return out

    return ModelWeights(number(data["bias"]),
                        {n: number(raw[n]) for n in FEATURE_NAMES})


class UrlModel:
    """Logistic URL scorer holding a ``ModelWeights`` instance."""

    def __init__(self, weights: ModelWeights | None = None) -> None:
        self.weights = weights or BUNDLED_WEIGHTS

    def probability(self, url: str) -> float:
        return probability(url, self.weights)

    def save(self, path: Path | None = None) -> bool:
        """Atomically write only version, bias and weights. False on failure."""
        target = Path(path) if path is not None else default_weights_path()
        tmp = target.with_name(target.name + ".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(_weights_to_json(self.weights), encoding="utf-8")
            tmp.replace(target)
        except (OSError, ValueError, KeyError, TypeError):
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        return True

    def retrain(self, examples, path: Path | None = None) -> bool:
        """Retrain on the seed set plus confirmed ``(url, is_scam)`` examples.

        Training restarts from zero weights with the fixed seed and epochs, so
        the same inputs always give the same weights. Examples are sorted first,
        so their order does not matter. Invalid URLs and wrongly typed items are
        skipped. Only the weights are saved, never the example URLs.
        Returns the result of ``save()``.
        """
        clean: set[tuple[str, bool]] = set()
        try:
            items = list(examples)
        except TypeError:
            items = []
        for item in items:
            try:
                url, is_scam = item
            except (TypeError, ValueError):
                continue
            if isinstance(url, str) and isinstance(is_scam, bool):
                clean.add((url.strip(), is_scam))
        confirmed = sorted(clean)
        data = _prepare(SEED_EXAMPLES) + _prepare(confirmed * RETRAIN_REPLAY)
        zero = ModelWeights(0.0, {n: 0.0 for n in FEATURE_NAMES})
        self.weights = _fit(zero, data)
        return self.save(path)

    @classmethod
    def load(cls, path: Path | None = None) -> "UrlModel":
        """Load saved weights; any problem yields the bundled weights."""
        target = Path(path) if path is not None else default_weights_path()
        try:
            weights = _weights_from_json(target.read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError, TypeError):
            # UnicodeDecodeError and JSONDecodeError are ValueError subclasses.
            return cls(BUNDLED_WEIGHTS)
        return cls(weights)
