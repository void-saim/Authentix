"""Tests for UrlModel.retrain (task 1.11)."""
from __future__ import annotations

from pathlib import Path

from backend.core import url_model
from backend.core.url_model import BUNDLED_WEIGHTS, UrlModel

SCAM_URL = "https://www.example.org/news/2024/report"
SAFE_URL = "http://secure-pay-demo.xyz/login?acct=1"


def test_confirmed_scam_raises_probability() -> None:
    model = UrlModel(BUNDLED_WEIGHTS)
    before = model.probability(SCAM_URL)
    model.retrain([(SCAM_URL, True)])
    assert model.probability(SCAM_URL) > before


def test_confirmed_safe_lowers_probability() -> None:
    model = UrlModel(BUNDLED_WEIGHTS)
    before = model.probability(SAFE_URL)
    model.retrain([(SAFE_URL, False)])
    assert model.probability(SAFE_URL) < before


def test_deterministic_and_order_independent() -> None:
    ex = [("http://a-demo-claim.xyz/login", True),
          ("https://www.example.com/docs", False),
          ("http://b-demo-verify.top/x", True)]
    m1, m2, m3 = UrlModel(), UrlModel(), UrlModel()
    m1.retrain(ex)
    m2.retrain(ex)
    m3.retrain(list(reversed(ex)))
    assert m1.weights == m2.weights == m3.weights


def test_invalid_items_are_skipped() -> None:
    clean, dirty = UrlModel(), UrlModel()
    ex = [("http://a-demo-claim.xyz/login", True)]
    clean.retrain(ex)
    dirty.retrain(ex + [("not a url", True), (None, True), ("x",),
                        ("http://c.example/", "yes"), 5, ("", False)])
    assert clean.weights == dirty.weights
    UrlModel().retrain(None)  # type: ignore[arg-type]


def test_saved_file_has_no_urls(tmp_path: Path) -> None:
    path = tmp_path / "w.json"
    url = "http://zzz-unique-demo-claim.xyz/login"
    model = UrlModel()
    assert model.retrain([(url, True)], path) is True
    text = path.read_text(encoding="utf-8")
    assert "zzz-unique" not in text and "://" not in text
    assert UrlModel.load(path).weights == model.weights


def test_default_save_goes_to_redirected_path() -> None:
    assert UrlModel().retrain([(SCAM_URL, True)]) is True
    assert url_model.default_weights_path().exists()
