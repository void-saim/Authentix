"""Navigation rail: a QListWidget whose rows draw a glyph, a label and an accent bar."""

from PySide6.QtCore import QModelIndex, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QListWidget,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from frontend import themes as theme
from frontend.widgets.glyphs import draw_glyph

ROW_HEIGHT = 40
RAIL_WIDTH = 180
BAR_WIDTH = 3
RADIUS = 6
PAD = 12
GLYPH_SIZE = 20
GLYPH_GAP = 10
GLYPH_ROLE = Qt.ItemDataRole.UserRole


def bar_rect(row: QRect) -> QRect:
    """The accent bar for the row rectangle ``row`` (left edge, inset vertically)."""
    return QRect(row.left(), row.top() + 6, BAR_WIDTH, max(0, row.height() - 12))


def glyph_rect(row: QRect) -> QRectF:
    """The square the glyph is drawn in, vertically centred in ``row``."""
    top = row.top() + (row.height() - GLYPH_SIZE) / 2.0
    return QRectF(row.left() + PAD, top, GLYPH_SIZE, GLYPH_SIZE)


class NavDelegate(QStyledItemDelegate):
    """Paints one rail row from the active palette at paint time."""

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        return QSize(option.rect.width(), ROW_HEIGHT)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        p = theme.current_palette()
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        focused = bool(option.state & QStyle.StateFlag.State_HasFocus)
        row = option.rect.adjusted(2, 1, -2, -1)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if selected or hovered:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(p["card"] if selected else p["canvas"]))
            painter.drawRoundedRect(QRectF(row), RADIUS, RADIUS)
        if selected:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(p["accent"]))
            painter.drawRect(bar_rect(row))
        if focused:
            painter.setPen(QColor(p["focus"]))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(row).adjusted(0.5, 0.5, -0.5, -0.5), RADIUS, RADIUS)

        ink = QColor(p["accent_ink"] if selected else p["text"])
        kind = index.data(GLYPH_ROLE)
        if kind:
            draw_glyph(painter, str(kind), glyph_rect(row), ink)

        font = QFont(option.font)
        font.setBold(selected)
        painter.setFont(font)
        painter.setPen(QColor(p["text"]))
        text_left = row.left() + PAD + GLYPH_SIZE + GLYPH_GAP
        text_rect = QRect(text_left, row.top(), max(0, row.right() - text_left), row.height())
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        painter.drawText(
            text_rect,
            int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
            text,
        )
        painter.restore()


class NavRail(QListWidget):
    """The tool list. Items keep their plain label as text; glyphs sit in item data."""

    def __init__(self, entries=(), parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("toolList")
        self.setFixedWidth(RAIL_WIDTH)
        self.setAccessibleName("Tools")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMouseTracking(True)
        self.setSpacing(2)
        self.setFrameShape(QListWidget.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setItemDelegate(NavDelegate(self))
        for label, kind in entries:
            self.add_entry(label, kind)

    def add_entry(self, label: str, kind: str) -> None:
        """Append a row with plain text ``label`` and glyph ``kind``."""
        self.addItem(label)
        self.item(self.count() - 1).setData(GLYPH_ROLE, kind)
