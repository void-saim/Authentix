"""Shutdown and startup tests for frontend.application (bugfix.md 1.6, 1.7).

Exploration tests for design.md Properties 5 and 6. ``application`` is imported
at module level and ``make_shutdown`` is looked up inside each test, so a
missing function fails per test instead of breaking collection.
"""
import os
import subprocess
import sys
from pathlib import Path

import frontend.application as application

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _FakePool:
    def __init__(self, calls: list[str]) -> None:
        self._calls = calls

    def waitForDone(self, ms: int) -> bool:  # noqa: N802 - Qt name
        self._calls.append(f"waitForDone({ms})")
        return True


class _FakeService:
    def __init__(self, calls: list[str]) -> None:
        self._calls = calls

    def close(self) -> None:
        self._calls.append("close")


def test_shutdown_waits_before_close():
    calls: list[str] = []
    application.make_shutdown(_FakeService(calls), pool=_FakePool(calls))()
    assert calls == ["waitForDone(15000)", "close"]


def test_shutdown_without_service_still_waits():
    calls: list[str] = []
    application.make_shutdown(None, pool=_FakePool(calls))()
    assert calls == ["waitForDone(15000)"]


# -- end-to-end subprocess harness ------------------------------------------

_STARTUP_SCRIPT = """
import sys
from PySide6.QtWidgets import QApplication

def fake_exec(*_args):
    app = QApplication.instance()
    wins = [w for w in QApplication.topLevelWidgets()
            if w.isVisible() and hasattr(w, "statusBar")]
    print("STATUS:" + (wins[0].statusBar().currentMessage() if wins else ""), flush=True)
    app.aboutToQuit.emit()
    return 0

QApplication.exec = fake_exec
from backend.logging_setup import configure_logging
from frontend import application
configure_logging()
sys.exit(application.run(["authentix"], splash_ms=0))
"""

_QUIT_SCRIPT = """
import sys
import time
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication
from frontend.workers import ScanWorker

KEEP = []

def fake_exec(*_args):
    app = QApplication.instance()
    wins = [w for w in QApplication.topLevelWidgets()
            if w.isVisible() and hasattr(w, "scan_service")]
    service = wins[0].scan_service

    def slow_scan():
        time.sleep(1)
        try:
            service.db.fetch_recent()
        except Exception as exc:
            print("WORKER:" + type(exc).__name__, flush=True)
            raise
        print("WORKER:ok", flush=True)
        return 1

    worker = ScanWorker(slow_scan)
    KEEP.append(worker)
    QThreadPool.globalInstance().start(worker)
    time.sleep(0.1)
    app.aboutToQuit.emit()
    return 0

QApplication.exec = fake_exec
from backend.logging_setup import configure_logging
from frontend import application
configure_logging()
sys.exit(application.run(["authentix"], splash_ms=0))
"""


_SPLASH_ORDER_SCRIPT = """
import sys
from PySide6.QtWidgets import QApplication
from frontend.main_window import MainWindow
from frontend.splash import SplashScreen

_splash_show = SplashScreen.show
_main_show = MainWindow.show

def splash_show(self, *args):
    print("SHOW:splash", flush=True)
    return _splash_show(self, *args)

def main_show(self, *args):
    print("SHOW:main", flush=True)
    return _main_show(self, *args)

SplashScreen.show = splash_show
MainWindow.show = main_show

def fake_exec(*_args):
    app = QApplication.instance()
    splashes = [w for w in QApplication.topLevelWidgets()
                if w.isVisible() and w.objectName() == "splashScreen"]
    print("SPLASH_VISIBLE_AT_EXEC:%d" % len(splashes), flush=True)
    app.aboutToQuit.emit()
    return 0

QApplication.exec = fake_exec
from backend.logging_setup import configure_logging
from frontend import application
configure_logging()
sys.exit(application.run(["authentix"], splash_ms=0))
"""


def _run_script(script: str, tmp_path: Path, data_home: Path, config_home: Path):
    env = dict(os.environ)
    env.update(
        QT_QPA_PLATFORM="offscreen",
        XDG_DATA_HOME=str(data_home),
        XDG_CONFIG_HOME=str(config_home),
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        XDG_STATE_HOME=str(tmp_path / "state"),
    )
    out_path, err_path = tmp_path / "stdout.txt", tmp_path / "stderr.txt"
    with open(out_path, "wb") as out, open(err_path, "wb") as err:
        proc = subprocess.run(
            [sys.executable, "-X", "dev", "-c", script],
            cwd=PROJECT_ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, timeout=60, check=False,
        )
    return (
        proc.returncode,
        out_path.read_text(encoding="utf-8", errors="replace"),
        err_path.read_text(encoding="utf-8", errors="replace"),
    )


def test_run_with_unwritable_data_dir_subprocess(tmp_path):
    blocker = tmp_path / "file.txt"
    blocker.write_text("not a directory", encoding="utf-8")
    code, out, err = _run_script(
        _STARTUP_SCRIPT, tmp_path, blocker / "data", blocker / "config"
    )
    assert "Traceback" not in err, err
    assert code == 0, err
    assert application.STARTUP_DB_MESSAGE in out


def test_quit_during_running_worker_subprocess(tmp_path):
    code, out, err = _run_script(
        _QUIT_SCRIPT, tmp_path, tmp_path / "data", tmp_path / "config"
    )
    assert "Signal source has been deleted" not in err, err
    assert "WORKER:ok" in out, (out, err)
    assert code == 0, err


def test_splash_shows_before_main_window_subprocess(tmp_path):
    """run(), the function main.py calls, shows the splash first (Req 1.1, 1.5, 1.6, 6.3)."""
    code, out, err = _run_script(
        _SPLASH_ORDER_SCRIPT, tmp_path, tmp_path / "data", tmp_path / "config"
    )
    assert "Traceback" not in err, err
    assert code == 0, err
    shows = [line for line in out.splitlines() if line.startswith("SHOW:")]
    assert "SHOW:splash" in shows, out
    assert shows.count("SHOW:main") == 1, out
    assert shows.index("SHOW:splash") < shows.index("SHOW:main"), out
    assert "SPLASH_VISIBLE_AT_EXEC:0" in out, out


# -- Bug condition exploration (splash-close-and-panel-fixes, C5) ------------

_CAUSE_SCRIPT = """
import sys
from backend.exceptions import AuthentixError
import frontend.application as application

def boom(*args, **kwargs):
    raise AuthentixError("probe-cause")

application.MainWindow = boom
from backend.logging_setup import configure_logging
configure_logging()
try:
    application.run(["authentix"], splash_ms=0)
except Exception as e:
    cause = e.__cause__
    print("CAUSE_TYPE:" + type(cause).__name__, flush=True)
    print("CAUSE_MSG:" + (str(cause) if cause is not None else ""), flush=True)
"""


def test_startup_error_is_chained_to_authentix_error_subprocess(tmp_path):
    """Property 1 (C5): the startup error's __cause__ is the original AuthentixError.

    **Validates: Requirements 2.5**
    """
    code, out, err = _run_script(
        _CAUSE_SCRIPT, tmp_path, tmp_path / "data", tmp_path / "config"
    )
    assert "CAUSE_TYPE:AuthentixError" in out, (out, err)
    assert "CAUSE_MSG:probe-cause" in out, (out, err)
