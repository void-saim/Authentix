#!/usr/bin/env python3
"""Entry point for Authentix Desktop: ``python frontend/main.py`` or ``python -m frontend.main``."""
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENV_PYTHON = PROJECT_ROOT / ".venv" / "bin" / "python"


def _use_project_venv() -> None:
    """Re-run with the project .venv Python when started by another interpreter."""
    venv_dir = VENV_PYTHON.parent.parent
    if VENV_PYTHON.exists() and Path(sys.prefix).resolve() != venv_dir.resolve():
        os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]])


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
