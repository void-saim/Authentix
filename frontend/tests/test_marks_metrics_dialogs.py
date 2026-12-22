"""Trust marks dialog and model metrics dialog.

**Validates: Requirements 10.5, 10.6, 10.7, 10.8, 12.8, 12.9**
"""
import json

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from backend.storage.trust_marks import TrustMarkRepository
from frontend import themes as theme
from frontend.widgets import model_metrics_dialog as mmd
from frontend.widgets.model_metrics_dialog import NO_METRICS_TEXT, ModelMetricsDialog
from frontend.widgets.trust_marks_dialog import COLUMNS, TrustMarksDialog


@pytest.fixture
def repo(tmp_path):
    r = TrustMarkRepository(tmp_path / "marks.json")
    r.add_or_update("jazzcash.com.pk", "Safe")
    r.add_or_update("jazcash.cm.pk", "Dangerous")
    return r


def _dialog(qtbot, repo):
    dlg = TrustMarksDialog(repo)
    qtbot.addWidget(dlg)
    return dlg


def test_table_shows_domain_status_badge_and_date(qtbot, repo):
    dlg = _dialog(qtbot, repo)
    assert [dlg.table().horizontalHeaderItem(i).text() for i in range(3)] == list(COLUMNS)
    rows = dlg.rows()
    assert [r[:2] for r in rows] == [("jazcash.cm.pk", "DANGEROUS"), ("jazzcash.com.pk", "SAFE")]
    assert all(r[2] for r in rows)
    badge = dlg.table().item(0, 1)
    assert badge.foreground().color().name() == theme.level_colour("Dangerous").lower()


def test_change_status_persists_immediately(qtbot, repo):
    dlg = _dialog(qtbot, repo)
    changed = []
    dlg.marks_changed.connect(lambda: changed.append(1))
    assert dlg.select_domain("jazcash.cm.pk")
    assert dlg.change_selected_status("Suspicious")
    assert TrustMarkRepository(repo.path).get("jazcash.cm.pk").status == "Suspicious"
    assert dlg.rows()[0][1] == "SUSPICIOUS"
    assert changed == [1]


@pytest.mark.parametrize("confirmed", [True, False])
def test_delete_asks_for_confirmation(qtbot, repo, monkeypatch, confirmed):
    dlg = _dialog(qtbot, repo)
    asked = []
    monkeypatch.setattr(dlg, "_confirm_delete", lambda d: asked.append(d) or confirmed)
    dlg.select_domain("jazzcash.com.pk")
    assert dlg.delete_selected() is confirmed
    assert asked == ["jazzcash.com.pk"]
    on_disk = TrustMarkRepository(repo.path).get("jazzcash.com.pk")
    assert (on_disk is None) is confirmed
    assert len(dlg.rows()) == (1 if confirmed else 2)


def test_actions_need_a_selection(qtbot, repo):
    dlg = _dialog(qtbot, repo)
    dlg.table().clearSelection()
    assert dlg.selected_domain() is None
    assert not dlg.change_selected_status("Safe")
    assert not dlg.delete_selected()


def test_metrics_missing_file_shows_fallback(qtbot, tmp_path):
    dlg = ModelMetricsDialog(tmp_path / "model_metrics.json")
    qtbot.addWidget(dlg)
    assert not dlg.is_available()
    assert dlg.message_text() == NO_METRICS_TEXT
    assert "no trained model metrics are available" in NO_METRICS_TEXT.lower()


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '{"accuracy": 0.9}', b"\xff\xfe"])
def test_metrics_malformed_file_shows_fallback(qtbot, tmp_path, content):
    path = tmp_path / "model_metrics.json"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    dlg = ModelMetricsDialog(path)
    qtbot.addWidget(dlg)
    assert dlg.message_text() == NO_METRICS_TEXT
    assert dlg.values() == {}


def test_metrics_default_path_uses_models_dir(qtbot, tmp_path, monkeypatch):
    monkeypatch.setenv("AUTHENTIX_MODELS_DIR", str(tmp_path))
    assert mmd.default_metrics_path() == tmp_path / "model_metrics.json"


def test_metrics_text_is_plain(qtbot, tmp_path):
    path = tmp_path / "model_metrics.json"
    metrics = {k: 1 for k, _ in mmd.FIELDS} | {"trained_at": "<b>x</b>"}
    path.write_text(json.dumps(metrics), encoding="utf-8")
    dlg = ModelMetricsDialog(path)
    qtbot.addWidget(dlg)
    assert dlg.values()["Trained at"] == "<b>x</b>"
    assert all(label.textFormat() == Qt.TextFormat.PlainText for label in dlg.findChildren(QLabel))


@pytest.mark.parametrize("accuracy,total,new", [(0.9612, 21034, 57), (1.0, 0, 0), (0.0, 5, 1)])
def test_metrics_dialog_renders_every_field(qtbot, tmp_path, accuracy, total, new):
    metrics = {
        "trained_at": "2024-06-01T12:00:00+00:00", "total_samples": total,
        "new_threats_count": new, "accuracy": accuracy, "precision": 0.95,
        "recall": 0.9, "f1_score": 0.925,
    }
    path = tmp_path / "model_metrics.json"
    path.write_text(json.dumps(metrics), encoding="utf-8")
    dlg = ModelMetricsDialog(path)
    qtbot.addWidget(dlg)
    shown = dlg.values()
    captions = dict(mmd.FIELDS)
    assert dlg.is_available() and set(shown) == set(captions.values())
    for key, value in metrics.items():
        assert shown[captions[key]] == mmd.format_value(key, value)
        assert str(value) in shown[captions[key]] or f"{value:.4f}" in shown[captions[key]]
