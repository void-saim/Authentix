"""Scan history model and table with a Clear history button."""

from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QStackedLayout,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from frontend import themes as theme

COLUMNS = ("Time", "Type", "Input", "Score", "Level")
_KEYS = ("timestamp", "input_type", "input_text", "score", "level")
EMPTY_TEXT = "No scans yet."
_TIME_FORMAT = "%Y-%m-%d %H:%M"


def _format_timestamp(value) -> str:
    """Show a stored ISO timestamp in local time; malformed values as str(value).

    Naive values are treated as local time by astimezone(), so they display
    unchanged when already in "YYYY-MM-DD HH:MM" form.
    """
    try:
        return datetime.fromisoformat(value).astimezone().strftime(_TIME_FORMAT)
    except (ValueError, TypeError, OverflowError):
        return str(value)


def badge_text(level) -> str:
    """Return SAFE, SUSPICIOUS or DANGEROUS for known levels, else the stored level."""
    text = str(level)
    return text.upper() if text in theme.LEVEL_KEYS else text


class HistoryModel(QAbstractTableModel):
    """Read-only model over ThreatDatabase.fetch_recent() dicts."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._rows: list[dict] = []

    def set_rows(self, rows: list[dict]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def clear(self) -> None:
        self.set_rows([])

    def row_at(self, row: int) -> dict | None:
        return dict(self._rows[row]) if 0 <= row < len(self._rows) else None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        value = self._rows[index.row()].get(_KEYS[index.column()], "")
        if role == Qt.ItemDataRole.DisplayRole:
            if index.column() == 0:
                return _format_timestamp(value)
            if index.column() == 4:
                return badge_text(value)
            return str(value)
        if role == Qt.ItemDataRole.ForegroundRole and index.column() == 4:
            if value in theme.LEVEL_KEYS:
                return QBrush(QColor(theme.level_colour(value)))
            return None
        if role == Qt.ItemDataRole.FontRole:
            if index.column() in (0, 3):
                return theme.mono_font()
            if index.column() == 4:
                font = QFont(QApplication.font())
                font.setBold(True)
                return font
            return None
        if role == Qt.ItemDataRole.ToolTipRole and index.column() == 0:
            return str(value)
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() == 3:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return COLUMNS[section]
        return None


class HistoryTable(QWidget):
    """Table of recent scans plus a Clear history button."""

    clear_requested = Signal()
    row_activated = Signal(dict)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = HistoryModel(self)
        self._view = QTableView()
        self._view.setModel(self._model)
        self._view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._view.setAlternatingRowColors(True)
        self._view.setWordWrap(False)
        self._view.setTextElideMode(Qt.TextElideMode.ElideRight)
        self._view.verticalHeader().setVisible(False)
        self._view.horizontalHeader().setStretchLastSection(True)
        header = self._view.horizontalHeader()
        for column in (0, 1, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._view.setAccessibleName("Scan history")
        self._view.doubleClicked.connect(self._on_double_clicked)
        self._detail_dialog = None

        self._empty = QLabel(EMPTY_TEXT)
        self._empty.setObjectName("mutedLabel")
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._stack = QStackedLayout()
        self._stack.addWidget(self._empty)
        self._stack.addWidget(self._view)

        self._clear_button = QPushButton("Clear history")
        self._clear_button.clicked.connect(self.clear_requested)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self._clear_button)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addLayout(self._stack, 1)
        lay.addLayout(row)
        self._sync()

    def set_rows(self, rows: list[dict]) -> None:
        self._model.set_rows(rows)
        self._sync()

    def clear(self) -> None:
        self._model.clear()
        self._sync()

    def row_count(self) -> int:
        return self._model.rowCount()

    def model(self) -> HistoryModel:
        return self._model

    def _on_double_clicked(self, index: QModelIndex) -> None:
        row = self._model.row_at(index.row())
        if row is None:
            return
        self.row_activated.emit(row)
        from frontend.widgets.scan_detail_dialog import ScanDetailDialog

        self._detail_dialog = ScanDetailDialog(row, self)
        self._detail_dialog.open()

    def _sync(self) -> None:
        has_rows = self._model.rowCount() > 0
        self._stack.setCurrentIndex(1 if has_rows else 0)
        self._clear_button.setEnabled(has_rows)
