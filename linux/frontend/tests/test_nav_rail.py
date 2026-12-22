"""Navigation rail: rows, glyphs, accent bar, keyboard and theme repaint."""

import pytest
from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QColor, QImage, QPainter
from PySide6.QtWidgets import QStyleOptionViewItem

from frontend import themes as theme
from frontend.main_window import MainWindow
from frontend.widgets.glyphs import GLYPH_KINDS, draw_glyph
from frontend.widgets.nav_rail import ROW_HEIGHT, NavRail, bar_rect

LABELS = ["URL", "Message", "Call script", "QR code", "Screenshot"]
PALETTES = [theme.LIGHT, theme.DARK]


@pytest.fixture
def window(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    return w


def _render_glyph(kind, palette):
    image = QImage(48, 48, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    draw_glyph(painter, kind, image.rect().toRectF().adjusted(8, 8, -8, -8), palette["text"])
    painter.end()
    return image


def test_rail_is_the_tool_list_with_five_ordered_items(window):
    rail = window.tool_list
    assert isinstance(rail, NavRail)
    assert rail.objectName() == "toolList"
    assert rail.accessibleName() == "Tools"
    assert [rail.item(i).text() for i in range(rail.count())] == LABELS


def test_item_texts_are_plain_ascii_labels(window):
    rail = window.tool_list
    for i in range(rail.count()):
        assert rail.item(i).text().isascii()


def test_row_size_hint_is_at_least_40(window):
    rail = window.tool_list
    option = QStyleOptionViewItem()
    option.rect = QRect(0, 0, rail.width(), 10)
    hint = rail.itemDelegate().sizeHint(option, rail.model().index(0, 0))
    assert hint.height() >= 40
    assert hint.height() == ROW_HEIGHT


def test_selecting_row_switches_stack_page(window):
    window.tool_list.setCurrentRow(3)
    assert window.stack.currentIndex() == 3


def test_arrow_keys_change_the_tool(qtbot, window):
    window.show()
    qtbot.waitExposed(window)
    window.tool_list.setFocus()
    window.tool_list.setCurrentRow(0)
    qtbot.keyClick(window.tool_list, Qt.Key.Key_Down)
    assert window.tool_list.currentRow() == 1
    assert window.stack.currentIndex() == 1
    qtbot.keyClick(window.tool_list, Qt.Key.Key_Up)
    assert window.tool_list.currentRow() == 0


def test_rail_takes_tab_focus(window):
    assert window.tool_list.focusPolicy() == Qt.FocusPolicy.StrongFocus


@pytest.mark.parametrize("palette", PALETTES, ids=["light", "dark"])
def test_each_glyph_paints_and_kinds_differ(palette):
    images = {}
    for kind in GLYPH_KINDS:
        image = _render_glyph(kind, palette)
        assert any(
            image.pixelColor(x, y).alpha() > 0
            for x in range(image.width())
            for y in range(image.height())
        )
        images[kind] = image
    kinds = list(GLYPH_KINDS)
    for i, a in enumerate(kinds):
        for b in kinds[i + 1:]:
            assert images[a] != images[b]


def test_unknown_glyph_kind_is_rejected():
    image = QImage(8, 8, QImage.Format.Format_ARGB32)
    painter = QPainter(image)
    with pytest.raises(ValueError):
        draw_glyph(painter, "nope", image.rect().toRectF(), "#000000")
    painter.end()


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_selected_row_has_accent_bar(qtbot, window, mode):
    window.set_theme(mode)
    window.show()
    qtbot.waitExposed(window)
    rail = window.tool_list
    rail.setCurrentRow(2)
    rect = rail.visualItemRect(rail.item(2))
    row = rect.adjusted(2, 1, -2, -1)
    bar = bar_rect(row)
    assert bar.width() == 3
    image = rail.viewport().grab().toImage()
    sample = image.pixelColor(bar.center().x(), bar.center().y())
    accent = QColor(theme.current_palette()["accent"])
    assert abs(sample.red() - accent.red()) <= 8
    assert abs(sample.green() - accent.green()) <= 8
    assert abs(sample.blue() - accent.blue()) <= 8
    # An unselected row has no bar at the same offset.
    other = rail.visualItemRect(rail.item(0)).adjusted(2, 1, -2, -1)
    ob = bar_rect(other)
    assert image.pixelColor(ob.center().x(), ob.center().y()) != sample


def test_theme_switch_repaints_the_rail(window, monkeypatch):
    calls = []
    viewport = window.tool_list.viewport()
    monkeypatch.setattr(type(viewport), "update", lambda self, *a: calls.append(1))
    window.set_theme("dark")
    assert calls
