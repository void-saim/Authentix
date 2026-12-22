"""Save light and dark screenshots of the main window with a demo result.

Run from the project root:

    env QT_QPA_PLATFORM=offscreen .venv/bin/python frontend/tools/grab_window.py [OUTPUT_DIR]

The default folder is /tmp/authentix-shots. Developer tool only: it uses an
in-memory database, a temporary weights file and temporary QSettings, has no
web verifier and makes no network call. Nothing is written to the user's data
directory or settings.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = Path("/tmp/authentix-shots")
DEMO_URL = "http://jazzcash-verify.xyz/login"
SIZE = (1100, 720)


def grab(output_dir: Path) -> list[Path]:
    """Build the window, show a demo scan result, save both themes."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication

    from backend.core.url_model import UrlModel
    from backend.storage.threat_db import ThreatDatabase
    from frontend import themes as theme
    from frontend.main_window import MainWindow
    from backend.services.scan_service import ScanService

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="authentix-grab-") as tmp:
        tmp_path = Path(tmp)
        for fmt in (QSettings.Format.NativeFormat, QSettings.Format.IniFormat):
            for scope in (QSettings.Scope.UserScope, QSettings.Scope.SystemScope):
                QSettings.setPath(fmt, scope, str(tmp_path / "settings"))
        app = QApplication.instance() or QApplication([])
        theme.set_motion_enabled(False)

        db = ThreatDatabase(":memory:")
        model = UrlModel.load(tmp_path / "url_model_weights.json")
        service = ScanService(db, model=model)
        window = MainWindow(service)
        window.resize(*SIZE)
        window.show()

        report = service.scan_url(DEMO_URL)
        window.last_report = report
        window.last_tool = "url"
        window.export_action.setEnabled(True)
        window.input_widgets["url"].setPlainText(DEMO_URL)
        window.result_panel.show_report(report)
        window.refresh_history()

        paths: list[Path] = []
        for mode in ("light", "dark"):
            window.set_theme(mode)
            app.processEvents()
            path = output_dir / f"main_window_{mode}.png"
            if not window.grab().save(str(path)):
                raise OSError(f"could not save {path}")
            paths.append(path)

        window.close()
        service.close()
        db.close()
    return paths


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    output = Path(args[0]) if args else DEFAULT_OUTPUT
    for path in grab(output):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
