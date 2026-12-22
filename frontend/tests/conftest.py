"""GUI test fixtures: isolate QSettings and the theme state from the real user.

The backend conftest is imported first: it sets QT_QPA_PLATFORM=offscreen before Qt
loads, and re-exporting its autouse fixtures keeps the models, data and weights
isolation active here too (backend/tests/ and frontend/tests/ are siblings).
"""

from backend.tests.conftest import (  # noqa: F401 - autouse fixtures, re-registered here
    _isolated_models_and_data_dirs,
    _isolated_url_model_weights,
)

import pytest
import shiboken6
from PySide6.QtCore import QEvent, QSettings
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from backend.storage.threat_db import ThreatDatabase
from frontend import themes as theme
from backend.services.scan_service import ScanService


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path_factory, qapp):
    """Redirect QSettings to a temp dir and reset global theme state."""
    root = tmp_path_factory.mktemp("qsettings")
    for fmt in (QSettings.Format.NativeFormat, QSettings.Format.IniFormat):
        QSettings.setPath(fmt, QSettings.Scope.UserScope, str(root))
        QSettings.setPath(fmt, QSettings.Scope.SystemScope, str(root))
    QSettings("Authentix", "Authentix").clear()
    yield root
    QSettings("Authentix", "Authentix").clear()
    theme._active_palette = theme.LIGHT
    qapp.setStyleSheet("")


@pytest.fixture(autouse=True)
def reduced_motion():
    """Disable animations for every GUI test and restore the setting after."""
    before = theme.motion_enabled()
    theme.set_motion_enabled(False)
    yield
    theme.set_motion_enabled(before)


@pytest.fixture(autouse=True)
def clear_clipboard_after_test(qapp):
    """Release clipboard contents so no QMimeData outlives the QApplication.

    Without this, a test that calls ``clipboard().setMimeData(...)`` makes the
    interpreter segfault at exit (found while auditing task 3.6).
    """
    yield
    QGuiApplication.clipboard().clear()


@pytest.fixture(autouse=True)
def close_leaked_widgets(qapp):
    """Destroy every top-level widget a test left behind.

    Each ``app.setStyleSheet`` call re-polishes all live widgets, so widgets
    leaked by earlier tests make later theme tests slow. Runs after qtbot's own
    cleanup (autouse fixtures are set up first, so torn down last).
    """
    yield
    for widget in QApplication.topLevelWidgets():
        if shiboken6.isValid(widget):
            widget.close()
            widget.deleteLater()
    QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QApplication.processEvents()
    QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.setStyleSheet("")
    theme._active_palette = theme.LIGHT


@pytest.fixture
def service():
    """A ScanService backed by an in-memory database."""
    db = ThreatDatabase(":memory:")
    svc = ScanService(db)
    yield svc
    svc.close()
    db.close()
