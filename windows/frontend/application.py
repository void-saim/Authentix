"""Qt application bootstrap for the ``frontend`` package, started by ``frontend/main.py``."""

import sys
from pathlib import Path
from collections.abc import Callable

from PySide6.QtCore import QThreadPool
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from backend.env_loader import load_env_file
from backend.exceptions import AuthentixError
from frontend.main_window import MainWindow
from frontend.splash import SplashController, StartupContext, StartupStep
from frontend.themes import apply_theme, load_saved_mode
from backend.logging_setup import log_unexpected
from backend.services.scan_service import ScanService
from backend.services.web_verifier import HttpTransport, WebVerifier
from backend.updater.update_service import UpdateService

STARTUP_DB_MESSAGE = "The local database could not be opened. Scanning is unavailable."
SHUTDOWN_WAIT_MS = 15000
SPLASH_MIN_MS = 4000  # Minimum_Display_Time for the startup splash
APP_ICON = Path(__file__).resolve().parent.parent / "assets" / "icons" / "authentix.png"


def make_shutdown(
    service: ScanService | None,
    pool: QThreadPool | None = None,
    wait_ms: int = SHUTDOWN_WAIT_MS,
) -> Callable[[], None]:
    """Return the aboutToQuit handler: wait for pool workers, then close the service."""

    def shutdown() -> None:
        target = pool if pool is not None else QThreadPool.globalInstance()
        target.waitForDone(wait_ms)
        if service is not None:
            service.close()

    return shutdown


def build_startup_steps(app: QApplication, ctx: StartupContext) -> list[StartupStep]:
    """Return the Startup_Work steps run while the splash is visible."""

    def theme() -> None:
        apply_theme(app, load_saved_mode())

    def scan_service() -> None:
        try:
            ctx.service = ScanService(web_verifier=WebVerifier(HttpTransport()))
        except AuthentixError as exc:
            log_unexpected(exc, context="startup")
            ctx.service = None

    def update_service() -> None:
        ctx.update_service = UpdateService(ctx.service.db) if ctx.service is not None else None

    def main_window() -> None:
        # Built here, shown by run() after the splash finishes.
        ctx.window = MainWindow(scan_service=ctx.service, update_service=ctx.update_service)

    return [
        StartupStep("theme", 15, theme),
        StartupStep("scan_service", 55, scan_service),
        StartupStep("update_service", 70, update_service),
        StartupStep("main_window", 90, main_window),
    ]


def run(argv: list[str] | None = None, splash_ms: int = SPLASH_MIN_MS) -> int:
    """Create the QApplication, show the splash during startup, then run the event loop."""
    load_env_file()
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("Authentix")
    app.setOrganizationName("Authentix")
    app.setDesktopFileName("authentix")  # matches the installed authentix.desktop
    if APP_ICON.exists():
        app.setWindowIcon(QIcon(str(APP_ICON)))

    ctx = StartupContext()
    controller = SplashController(build_startup_steps(app, ctx), min_ms=splash_ms)
    controller.exec()

    # Connected even without a service: update workers share the global pool.
    app.aboutToQuit.connect(make_shutdown(ctx.service))
    window = ctx.window
    if window is None:
        # A non-Authentix step error stopped startup before the window existed.
        controller.dispose()
        controller.raise_startup_error()
        error = RuntimeError("Startup finished without a main window")
        cause = controller.swallowed_error()
        if cause is not None:
            raise error from cause
        raise error
    if ctx.service is None:
        window.statusBar().showMessage(STARTUP_DB_MESSAGE)
    # Shown before the splash closes so there is always a visible top-level window.
    window.show()
    controller.dispose()
    controller.raise_startup_error()
    # One background retrain when Online Mode is on and the model is stale.
    window.maybe_start_auto_retrain()
    return app.exec()
