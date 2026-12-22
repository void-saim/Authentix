#!/usr/bin/env python3
"""Entry point for Authentix Desktop: ``python frontend/main.py`` or ``python -m frontend.main``."""
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENV_DIR = PROJECT_ROOT / ".venv"
if os.name == "nt":  # pythonw.exe has no console window
    VENV_PYTHON = VENV_DIR / "Scripts" / "pythonw.exe"
else:
    VENV_PYTHON = VENV_DIR / "bin" / "python"


def _use_project_venv() -> None:
    """Re-run with the project .venv Python when started by another interpreter."""
    if not VENV_PYTHON.exists() or Path(sys.prefix).resolve() == VENV_DIR.resolve():
        return
    args = [str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]]
    if os.name == "nt":
        # os.execv mangles paths with spaces on Windows; start a new process instead.
        subprocess.Popen(args, cwd=str(PROJECT_ROOT))
        sys.exit(0)
    os.execv(args[0], args)


if __name__ == "__main__":
    _use_project_venv()

if str(PROJECT_ROOT) not in sys.path:  # allow ``python frontend/main.py``
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.logging_setup import configure_logging  # noqa: E402
from frontend.application import run  # noqa: E402


def main() -> int:
    configure_logging()
    return run()


if __name__ == "__main__":
    sys.exit(main())
