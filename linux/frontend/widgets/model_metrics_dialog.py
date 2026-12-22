"""Read-only view of ``backend/models/model_metrics.json``. Plain text only."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from backend.core.hybrid_engine import models_dir

METRICS_FILENAME = "model_metrics.json"
NO_METRICS_TEXT = "No trained model metrics are available."

# Required keys of the metrics file, in display order, with their captions.
FIELDS: tuple[tuple[str, str], ...] = (
    ("trained_at", "Trained at"),
    ("total_samples", "Total samples"),
    ("new_threats_count", "New threats learned"),
    ("accuracy", "Accuracy"),
    ("precision", "Precision"),
    ("recall", "Recall"),
    ("f1_score", "F1 score"),
)
_RATIO_KEYS = frozenset({"accuracy", "precision", "recall", "f1_score"})


def default_metrics_path() -> Path:
    return models_dir() / METRICS_FILENAME


def load_metrics(path: Path) -> dict | None:
    """Return the metrics dict, or None when the file is missing or malformed."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or any(key not in data for key, _ in FIELDS):
        return None
    return data


def format_value(key: str, value) -> str:
    """Show ratio metrics as "0.9612 (96.12%)"; everything else as str(value)."""
    if key in _RATIO_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"{value:.4f} ({value * 100:.2f}%)"
    return str(value)


def _plain_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


class ModelMetricsDialog(QDialog):
    """Show every field of the metrics file, or a fixed fallback message."""

    def __init__(self, path: Path | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Model Metrics")
        self.setMinimumWidth(380)
        self._path = Path(path) if path is not None else default_metrics_path()
        self._values: dict[str, str] = {}
        self._message = ""

        lay = QVBoxLayout(self)
        metrics = load_metrics(self._path)
        if metrics is None:
            self._message = NO_METRICS_TEXT
            message = _plain_label(NO_METRICS_TEXT)
            message.setWordWrap(True)
            message.setAccessibleName("Model metrics status")
            lay.addWidget(message)
        else:
            captions = dict(FIELDS)
            ordered = [key for key, _ in FIELDS] + [k for k in metrics if k not in captions]
            form = QFormLayout()
            for key in ordered:
                caption_text = captions.get(key, str(key))
                text = format_value(key, metrics[key])
                self._values[caption_text] = text
                caption = _plain_label(caption_text)
                caption.setObjectName("mutedLabel")
                value = _plain_label(text)
                value.setWordWrap(True)
                value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                value.setAccessibleName(caption_text)
                form.addRow(caption, value)
            lay.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)

    def is_available(self) -> bool:
        return not self._message

    def message_text(self) -> str:
        """The fallback message, or "" when metrics are shown."""
        return self._message

    def values(self) -> dict[str, str]:
        """Displayed texts keyed by caption (empty when no metrics are shown)."""
        return dict(self._values)
