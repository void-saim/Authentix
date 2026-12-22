"""Persistence tests for UrlModel weights (task 1.10)."""
from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.core import url_model
from backend.core.url_model import (BUNDLED_WEIGHTS, FEATURE_NAMES, ModelWeights,
                                UrlModel)

finite = st.floats(allow_nan=False, allow_infinity=False, width=64,
                   min_value=-1e6, max_value=1e6)
weights_st = st.builds(
    ModelWeights, finite,
    st.fixed_dictionaries({n: finite for n in FEATURE_NAMES}))


def _valid_doc() -> dict:
    return {"version": 1, "bias": 0.5,
            "weights": {n: 0.1 for n in FEATURE_NAMES}}


def test_autouse_fixture_redirects_default_path(tmp_path: Path) -> None:
    default = url_model.default_weights_path()
    assert tmp_path in default.parents
    assert ".local/share/authentix" not in str(default)


def test_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "w.json"
    model = UrlModel(ModelWeights(0.25, {n: i / 10 for i, n in enumerate(FEATURE_NAMES)}))
    assert model.save(path) is True
    assert UrlModel.load(path).weights == model.weights
    assert not list(tmp_path.glob("*.tmp"))


def test_default_path_roundtrip() -> None:
    model = UrlModel(ModelWeights(1.0, {n: 0.5 for n in FEATURE_NAMES}))
    assert model.save() is True
    assert UrlModel.load().weights == model.weights


def test_missing_file_gives_bundle(tmp_path: Path) -> None:
    assert UrlModel.load(tmp_path / "nope.json").weights == BUNDLED_WEIGHTS


def test_corrupt_json_gives_bundle(tmp_path: Path) -> None:
    path = tmp_path / "w.json"
    path.write_text("{not json", encoding="utf-8")
    assert UrlModel.load(path).weights == BUNDLED_WEIGHTS


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(version=2),
    lambda d: d.pop("version"),
    lambda d: d.pop("bias"),
    lambda d: d["weights"].pop(FEATURE_NAMES[0]),
    lambda d: d["weights"].update(extra=1.0),
    lambda d: d.update(weights=[1, 2, 3]),
    lambda d: d["weights"].update({FEATURE_NAMES[0]: "x"}),
    lambda d: d.update(bias=True),
])
def test_wrong_shape_gives_bundle(tmp_path: Path, mutate) -> None:
    doc = _valid_doc()
    mutate(doc)
    path = tmp_path / "w.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert UrlModel.load(path).weights == BUNDLED_WEIGHTS


def test_non_json_top_level_gives_bundle(tmp_path: Path) -> None:
    path = tmp_path / "w.json"
    path.write_text("[1, 2]", encoding="utf-8")
    assert UrlModel.load(path).weights == BUNDLED_WEIGHTS


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_values_give_bundle(tmp_path: Path, token: str) -> None:
    text = json.dumps(_valid_doc()).replace('"bias": 0.5', f'"bias": {token}')
    path = tmp_path / "w.json"
    path.write_text(text, encoding="utf-8")
    assert UrlModel.load(path).weights == BUNDLED_WEIGHTS
    text = json.dumps(_valid_doc()).replace("0.1", token, 1)
    path.write_text(text, encoding="utf-8")
    assert UrlModel.load(path).weights == BUNDLED_WEIGHTS


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permissions")
def test_unwritable_directory_returns_false(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        assert UrlModel().save(locked / "w.json") is False
    finally:
        locked.chmod(0o700)


def test_path_is_a_file_parent_returns_false(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert UrlModel().save(blocker / "w.json") is False


def test_saved_file_has_no_urls_and_no_log_output(tmp_path: Path, caplog) -> None:
    path = tmp_path / "w.json"
    with caplog.at_level(logging.DEBUG):
        UrlModel().save(path)
        path.write_text("garbage http://evil.example/x", encoding="utf-8")
        UrlModel.load(path)
    assert "evil.example" not in caplog.text
    UrlModel().save(path)
    text = path.read_text(encoding="utf-8")
    assert "://" not in text
    assert set(json.loads(text)) == {"version", "bias", "weights"}


# Feature: authentix-upgrade, Property 9: Weights persist as a round trip and contain no URLs
@settings(max_examples=100, deadline=None)
@given(weights_st)
def test_property_roundtrip(weights: ModelWeights) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "w.json"
        assert UrlModel(weights).save(path) is True
        assert UrlModel.load(path).weights == weights
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert set(doc) == {"version", "bias", "weights"}
        assert set(doc["weights"]) == set(FEATURE_NAMES)
        assert "://" not in path.read_text(encoding="utf-8")


# Feature: authentix-upgrade, Property 10: A bad weights file never breaks scoring
@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=300))
def test_property_bad_file_never_raises(content: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "w.json"
        path.write_bytes(content)
        model = UrlModel.load(path)
        assert model.weights == BUNDLED_WEIGHTS
        assert 0.0 <= model.probability("http://example.test/login") <= 1.0
