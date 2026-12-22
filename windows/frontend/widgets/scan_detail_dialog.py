"""Read-only detail view for one stored scan. Plain text only."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from frontend.widgets.history_table import _format_timestamp, badge_text

MAX_INPUT_CHARS = 100


def truncate_input(value) -> str:
    """Return the stored input cut to at most MAX_INPUT_CHARS characters."""
    return str(value)[:MAX_INPUT_CHARS]


class ScanDetailDialog(QDialog):
    """Show type, score, level, input (max 100 chars) and time of a scan row."""

    def __init__(self, row: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Scan details")
        self.setMinimumWidth(420)
        self._values = {
            "Type": str(row.get("input_type", "")),
            "Risk score": str(row.get("score", "")),
            "Level": badge_text(row.get("level", "")),
            "Input": truncate_input(row.get("input_text", "")),
            "Time": _format_timestamp(row.get("timestamp", "")),
        }
        self._labels: dict[str, QLabel] = {}

        form = QFormLayout()
        for name, text in self._values.items():
            caption = QLabel(name)
            caption.setObjectName("mutedLabel")
            caption.setTextFormat(Qt.TextFormat.PlainText)
            value = QLabel(text)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setAccessibleName(name)
            self._labels[name] = value
            form.addRow(caption, value)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)

        lay = QVBoxLayout(self)
        lay.addLayout(form)
        lay.addWidget(buttons)

    def values(self) -> dict[str, str]:
        """Return the displayed texts keyed by field name."""
        return {name: label.text() for name, label in self._labels.items()}
