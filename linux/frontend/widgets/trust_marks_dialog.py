"""Manage saved website marks: change status or delete, persisted immediately."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QStackedLayout,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from backend.storage.trust_marks import STATUSES, TrustMarkRepository
from frontend import themes as theme
from frontend.widgets.history_table import _format_timestamp, badge_text

COLUMNS = ("Domain", "Status", "Date Added")
EMPTY_TEXT = "No saved website marks."


class TrustMarksDialog(QDialog):
    """Table of Domain, Status badge and Date Added with change/delete controls."""

    marks_changed = Signal()

    def __init__(self, repository: TrustMarkRepository, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Saved Website Marks")
        self.setMinimumSize(520, 360)
        self._repo = repository
        self._domains: list[str] = []

        self._table = QTableWidget(0, len(COLUMNS))
        self._table.setHorizontalHeaderLabels(list(COLUMNS))
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setAlternatingRowColors(True)
        self._table.setWordWrap(False)
        self._table.verticalHeader().setVisible(False)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setAccessibleName("Saved website marks")
        self._table.itemSelectionChanged.connect(self._on_selection_changed)

        self._empty = QLabel(EMPTY_TEXT)
        self._empty.setTextFormat(Qt.TextFormat.PlainText)
        self._empty.setObjectName("mutedLabel")
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._stack = QStackedLayout()
        self._stack.addWidget(self._empty)
        self._stack.addWidget(self._table)

        self._status_combo = QComboBox()
        self._status_combo.addItems(list(STATUSES))
        self._status_combo.setAccessibleName("New status")
        self._apply_button = QPushButton("Change Status")
        self._apply_button.clicked.connect(self._on_apply_clicked)
        self._delete_button = QPushButton("Delete...")
        self._delete_button.clicked.connect(self._on_delete_clicked)

        controls = QHBoxLayout()
        controls.addWidget(self._status_combo)
        controls.addWidget(self._apply_button)
        controls.addStretch(1)
        controls.addWidget(self._delete_button)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)

        lay = QVBoxLayout(self)
        lay.addLayout(self._stack, 1)
        lay.addLayout(controls)
        lay.addWidget(buttons)
        self.refresh()

    # ----- data -----

    def refresh(self) -> None:
        """Reload the table from the repository, keeping the selected domain."""
        selected = self.selected_domain()
        marks = sorted(self._repo.list(), key=lambda m: m.domain)
        self._table.setRowCount(len(marks))
        self._domains = [m.domain for m in marks]
        bold = QFont(QApplication.font())
        bold.setBold(True)
        for row, mark in enumerate(marks):
            self._table.setItem(row, 0, QTableWidgetItem(mark.domain))
            badge = QTableWidgetItem(badge_text(mark.status))
            badge.setFont(bold)
            if mark.status in theme.LEVEL_KEYS:
                badge.setForeground(QBrush(QColor(theme.level_colour(mark.status))))
            self._table.setItem(row, 1, badge)
            date_item = QTableWidgetItem(_format_timestamp(mark.date_added))
            date_item.setToolTip(str(mark.date_added))
            self._table.setItem(row, 2, date_item)
        if selected in self._domains:
            self._table.selectRow(self._domains.index(selected))
        self._stack.setCurrentIndex(1 if marks else 0)
        self._on_selection_changed()

    def selected_domain(self) -> str | None:
        rows = {index.row() for index in self._table.selectionModel().selectedRows()}
        if len(rows) != 1:
            return None
        row = rows.pop()
        return self._domains[row] if 0 <= row < len(self._domains) else None

    def select_domain(self, domain: str) -> bool:
        if domain not in self._domains:
            return False
        self._table.selectRow(self._domains.index(domain))
        return True

    def rows(self) -> list[tuple[str, str, str]]:
        """Displayed (domain, status badge, date added) texts, top to bottom."""
        return [
            tuple(self._table.item(r, c).text() for c in range(len(COLUMNS)))
            for r in range(self._table.rowCount())
        ]

    def table(self) -> QTableWidget:
        return self._table

    # ----- actions -----

    def change_selected_status(self, status: str) -> bool:
        """Persist a new status for the selected mark. Returns True when saved."""
        domain = self.selected_domain()
        if domain is None or status not in STATUSES:
            return False
        try:
            self._repo.change_status(domain, status)
        except KeyError:
            # Removed elsewhere since the table was built.
            self.refresh()
            return False
        self.refresh()
        self.marks_changed.emit()
        return True

    def delete_selected(self) -> bool:
        """Ask for confirmation, then delete the selected mark. Returns True when deleted."""
        domain = self.selected_domain()
        if domain is None or not self._confirm_delete(domain):
            return False
        self._repo.delete(domain)
        self.refresh()
        self.marks_changed.emit()
        return True

    def _confirm_delete(self, domain: str) -> bool:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle("Delete website mark")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"Delete the saved mark for {domain}?")
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    def _on_apply_clicked(self) -> None:
        self.change_selected_status(self._status_combo.currentText())

    def _on_delete_clicked(self) -> None:
        self.delete_selected()

    def _on_selection_changed(self) -> None:
        domain = self.selected_domain()
        has_selection = domain is not None
        self._apply_button.setEnabled(has_selection)
        self._delete_button.setEnabled(has_selection)
        self._status_combo.setEnabled(has_selection)
        if has_selection:
            mark = self._repo.get(domain)
            if mark is not None:
                self._status_combo.setCurrentText(mark.status)
