"""Review-fix preservation guards: layering and demo scores (bugfix.md 3.12, 3.13)."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from frontend.tests import test_demo_inputs

PROJECT_ROOT = Path(__file__).resolve().parents[2]
QT_ROOTS = {"PySide6", "PyQt5", "PyQt6", "shiboken6"}
QT_FREE_MODULES = [
    "backend/core/hostname.py",
    "backend/core/url.py",
    "backend/core/qr.py",
    "backend/core/screenshot.py",
    "backend/logging_setup.py",
    "backend/storage/threat_db.py",
]


def _import_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("relative", QT_FREE_MODULES)
def test_edited_modules_import_no_qt(relative):
    """**Validates: Requirements 3.13**"""
    path = PROJECT_ROOT / relative
    assert path.is_file(), relative
    assert not (_import_roots(path) & QT_ROOTS), relative


def test_demo_table_scores_frozen():
    """The demo table itself must not be edited to fit the fixes.

    **Validates: Requirements 3.12**
    """
    observed = [(row[3], row[4]) for row in test_demo_inputs.DEMO_TABLE]
    assert observed == [
        (97, "Dangerous"), (100, "Dangerous"), (100, "Dangerous"), (97, "Dangerous"),
        (75, "Dangerous"), (60, "Suspicious"), (0, "Safe"), (0, "Safe"), (0, "Safe"),
        (0, "Safe"), (5, "Safe"),
    ]


def test_demo_levels_unchanged_by_lure_rule():
    """Task 1.6: the lure rule raised scores but every demo row keeps its level.

    Task 1.13 deliberate exception: Demo 4b (bit.ly QR) moved from Suspicious to
    Dangerous because the learned model also recognises the brand in the path.
    """
    levels = {row[0]: row[4] for row in test_demo_inputs.DEMO_TABLE}
    assert levels["Demo 1: JazzCash lookalike URL"] == "Dangerous"
    assert levels["Demo 4: QR with bad .tk link"] == "Dangerous"
    assert levels["Demo 4b: QR with bit.ly shortened link"] == "Dangerous"
    assert all(levels[k] == "Safe" for k in levels if k.startswith("Safe"))
