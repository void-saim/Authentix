"""Dialog to review suggested phrases and manage approved ones.

The dialog never touches the database itself: the owner passes callables.
Phrases are plain text only (table items and PlainText labels).
"""

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from backend.exceptions import AuthentixError
from backend.updater.parsers import is_valid_phrase, normalize_phrase

CATEGORY_LABELS = (
    ("otp_request", "OTP request"),
    ("prize_bait", "Prize bait"),
    ("urgency", "Urgency"),
    ("authority", "Authority"),
    ("call_script", "Call script"),
)
_LABEL_BY_KEY = dict(CATEGORY_LABELS)
INVALID_TEXT = "Enter a phrase of 10 to 80 characters."
DUPLICATE_TEXT = "That phrase is already approved."


class PhraseReviewDialog(QDialog):
    """Approve or reject suggested phrases; delete approved phrases.

    ``candidates`` are objects with ``phrase``, ``category`` and
    ``source_name``. ``approve(phrase, category) -> bool`` returns False for a
    duplicate and may raise AuthentixError. ``list_approved()`` returns dicts
    with ``id``, ``phrase`` and ``category``; ``delete_approved(id)`` removes one.
    """

    def __init__(
        self,
        candidates: list,
        approve: Callable[[str, str], bool],
        list_approved: Callable[[], list[dict]],
        delete_approved: Callable[[int], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Review suggested phrases")
        self.setMinimumSize(640, 480)
        self._pending = list(candidates)
        self._approve = approve
        self._list_approved = list_approved
        self._delete_approved = delete_approved
        self._approved_ids: list[int] = []

        intro = QLabel("Suggested phrases are matched as plain text. Edit before approving.")
        intro.setObjectName("mutedLabel")
        intro.setTextFormat(Qt.TextFormat.PlainText)
        intro.setWordWrap(True)

        self.pending_table = QTableWidget(0, 3)
        self.pending_table.setHorizontalHeaderLabels(["Phrase", "Category", "Source"])
        self.pending_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.pending_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.pending_table.verticalHeader().setVisible(False)
        self.pending_table.horizontalHeader().setStretchLastSection(True)
        self.pending_table.setColumnWidth(0, 340)
        self.pending_table.setColumnWidth(1, 130)
        self.pending_table.setAccessibleName("Suggested phrases")

        self.approve_button = QPushButton("Approve selected")
        self.approve_button.setObjectName("primaryButton")
        self.reject_button = QPushButton("Reject selected")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.reject_button)
        buttons.addWidget(self.approve_button)

        self.error_label = QLabel("")
        self.error_label.setObjectName("errorLabel")
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setWordWrap(True)

        approved_title = QLabel("Approved phrases")
        approved_title.setTextFormat(Qt.TextFormat.PlainText)
        self.approved_table = QTableWidget(0, 2)
        self.approved_table.setHorizontalHeaderLabels(["Phrase", "Category"])
        self.approved_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.approved_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.approved_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.approved_table.verticalHeader().setVisible(False)
        self.approved_table.horizontalHeader().setStretchLastSection(True)
        self.approved_table.setColumnWidth(0, 340)
        self.approved_table.setAccessibleName("Approved phrases")
        self.delete_button = QPushButton("Delete selected")
        self.close_button = QPushButton("Close")
        bottom = QHBoxLayout()
        bottom.addWidget(self.delete_button)
        bottom.addStretch(1)
        bottom.addWidget(self.close_button)

        lay = QVBoxLayout(self)
        lay.setSpacing(8)
        lay.addWidget(intro)
        lay.addWidget(self.pending_table, 2)
        lay.addLayout(buttons)
        lay.addWidget(self.error_label)
        lay.addWidget(approved_title)
        lay.addWidget(self.approved_table, 1)
        lay.addLayout(bottom)

        self.approve_button.clicked.connect(self.approve_selected)
        self.reject_button.clicked.connect(self.reject_selected)
        self.delete_button.clicked.connect(self.delete_selected)
        self.close_button.clicked.connect(self.accept)
        self.pending_table.itemChanged.connect(self._on_item_changed)

        self._fill_pending()
        self._fill_approved()

    # -- public ---------------------------------------------------------
    def pending(self) -> list:
        """Candidates not yet approved or rejected."""
        return list(self._pending)

    def error_text(self) -> str:
        """Current inline error text."""
        return self.error_label.text()

    # -- filling --------------------------------------------------------
    def _fill_pending(self) -> None:
        table = self.pending_table
        table.blockSignals(True)
        table.setRowCount(0)
        for cand in self._pending:
            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QTableWidgetItem(cand.phrase))
            combo = QComboBox()
            for key, label in CATEGORY_LABELS:
                combo.addItem(label, key)
            index = combo.findData(cand.category)
            combo.setCurrentIndex(max(0, index))
            combo.setAccessibleName("Category")
            table.setCellWidget(row, 1, combo)
            source = QTableWidgetItem(cand.source_name)
            source.setFlags(source.flags() & ~Qt.ItemFlag.ItemIsEditable)
            table.setItem(row, 2, source)
        table.blockSignals(False)
        self._sync_buttons()

    def _fill_approved(self) -> None:
        try:
            rows = self._list_approved()
        except AuthentixError as exc:
            self._set_error(exc.user_message)
            rows = []
        table = self.approved_table
        table.setRowCount(0)
        self._approved_ids = []
        for data in rows:
            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QTableWidgetItem(str(data["phrase"])))
            label = _LABEL_BY_KEY.get(data["category"], str(data["category"]))
            table.setItem(row, 1, QTableWidgetItem(label))
            self._approved_ids.append(int(data["id"]))
        self._sync_buttons()

    def _sync_buttons(self) -> None:
        has_pending = bool(self._pending)
        self.approve_button.setEnabled(has_pending)
        self.reject_button.setEnabled(has_pending)
        self.delete_button.setEnabled(bool(self._approved_ids))

    def _set_error(self, text: str) -> None:
        self.error_label.setText(text)

    # -- actions --------------------------------------------------------
    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        self._set_error("" if is_valid_phrase(item.text()) else INVALID_TEXT)

    def _selected_pending_rows(self) -> list[int]:
        return sorted({i.row() for i in self.pending_table.selectedIndexes()})

    def approve_selected(self) -> None:
        """Approve the selected rows; invalid or duplicate rows report inline."""
        self._set_error("")
        problems: list[str] = []
        done: list[int] = []
        for row in self._selected_pending_rows():
            item = self.pending_table.item(row, 0)
            combo = self.pending_table.cellWidget(row, 1)
            if item is None or combo is None:
                continue
            phrase = normalize_phrase(item.text())
            if not is_valid_phrase(phrase):
                problems.append(INVALID_TEXT)
                continue
            try:
                added = self._approve(phrase, combo.currentData())
            except AuthentixError as exc:
                problems.append(exc.user_message)
                continue
            if not added:
                problems.append(DUPLICATE_TEXT)
            done.append(row)
        self._remove_rows(done)
        self._fill_approved()
        if problems:
            self._set_error(" ".join(dict.fromkeys(problems)))

    def reject_selected(self) -> None:
        """Discard the selected suggestions."""
        self._set_error("")
        self._remove_rows(self._selected_pending_rows())
        self._sync_buttons()

    def delete_selected(self) -> None:
        """Delete the selected approved phrase."""
        self._set_error("")
        row = self.approved_table.currentRow()
        if not 0 <= row < len(self._approved_ids):
            return
        try:
            self._delete_approved(self._approved_ids[row])
        except AuthentixError as exc:
            self._set_error(exc.user_message)
            return
        self._fill_approved()

    def _keep_edits(self) -> None:
        """Copy edited text and categories from the table back into pending."""
        for i, cand in enumerate(self._pending):
            item = self.pending_table.item(i, 0)
            combo = self.pending_table.cellWidget(i, 1)
            if item is None or combo is None:
                continue
            self._pending[i] = cand._replace(
                phrase=item.text(), category=combo.currentData()
            )

    def _remove_rows(self, rows: list[int]) -> None:
        if not rows:
            return
        self._keep_edits()
        drop = set(rows)
        self._pending = [c for i, c in enumerate(self._pending) if i not in drop]
        self._fill_pending()
