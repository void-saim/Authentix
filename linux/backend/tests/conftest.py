"""Shared pytest configuration.

QT_QPA_PLATFORM is set before any Qt module is imported so GUI tests run
headless on machines without a display.
"""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest


@pytest.fixture(autouse=True)
def _isolated_models_and_data_dirs(tmp_path_factory, monkeypatch):
    """Point backend/models/ and backend/data/ at empty tmp folders for every test.

    Keeps the trained artifact, top_domains.txt and the real trust marks out of
    the existing suite, so legacy scores stay identical. Tests that need the
    real artifact pass explicit paths. The folders live outside ``tmp_path``
    so tests that expect an empty ``tmp_path`` are unaffected.
    """
    models = tmp_path_factory.mktemp("isolated_models")
    data = tmp_path_factory.mktemp("isolated_data")
    monkeypatch.setenv("AUTHENTIX_MODELS_DIR", str(models))
    monkeypatch.setenv("AUTHENTIX_DATA_DIR", str(data))


@pytest.fixture(autouse=True)
def _isolated_url_model_weights(tmp_path, monkeypatch):
    """Point the default weights file at a tmp folder for every test."""
    from backend.core import url_model

    monkeypatch.setattr(url_model, "default_weights_path",
                        lambda: tmp_path / "url_model_weights_home"
                        / url_model.WEIGHTS_FILENAME)
