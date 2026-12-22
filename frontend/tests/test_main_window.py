"""MainWindow tests: default state, navigation, status bar, menus, service."""

import pytest

from frontend.main_window import (
    FIXED_NOTE,
    IMAGE_TOOLS,
    MIN_HEIGHT,
    MIN_WIDTH,
    TEXT_TOOLS,
    TOOLS,
    UPDATER_TIP,
    MainWindow,
)

KEYS = ["url", "message", "call", "qr", "screenshot"]
LABELS = ["URL", "Message", "Call script", "QR code", "Screenshot"]


@pytest.fixture
def window(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    return w


def test_default_state_without_service(window):
    assert window.scan_service is None
    assert all(not b.isEnabled() for b in window.analyze_buttons.values())
    assert window.history_table.row_count() == 0
    assert window.result_panel.state() == "empty"


def test_five_tools_in_order(window):
    assert [t[0] for t in TOOLS] == KEYS
    items = [window.tool_list.item(i).text() for i in range(window.tool_list.count())]
    assert items == LABELS
    assert window.stack.count() == 5
    assert set(window.analyze_buttons) == set(KEYS)
    assert set(window.input_widgets) == set(KEYS)


@pytest.mark.parametrize("row,key", list(enumerate(KEYS)))
def test_selecting_tool_switches_page(window, row, key):
    window.tool_list.setCurrentRow(row)
    assert window.stack.currentIndex() == row
    assert window.current_tool() == key


def test_status_bar_texts(window):
    assert FIXED_NOTE == "Scores are risk estimates, not proof."
    assert window.note_label.text() == "Scores are risk estimates, not proof."
    assert window.updated_label.text() == "Threat data updated: never"
    window.set_threat_data_updated("2024-05-01")
    assert window.updated_label.text() == "Threat data updated: 2024-05-01"


def test_minimum_size_holds_after_resize(window):
    window.show()
    window.resize(100, 100)
    assert window.width() >= MIN_WIDTH == 900
    assert window.height() >= MIN_HEIGHT == 600


def test_with_service_text_tools_enabled_image_tools_disabled(qtbot, service):
    w = MainWindow(scan_service=service)
    qtbot.addWidget(w)
    assert w.scan_service is service
    for key in TEXT_TOOLS:
        assert w.analyze_buttons[key].isEnabled()
    for key in IMAGE_TOOLS:
        assert not w.analyze_buttons[key].isEnabled()
    assert w.history_table.row_count() == 0


def test_image_tool_enables_after_image_selected(qtbot, service, tmp_path):
    from PySide6.QtGui import QImage

    path = tmp_path / "q.png"
    image = QImage(4, 4, QImage.Format.Format_RGB32)
    image.fill(0)
    assert image.save(str(path))
    w = MainWindow(scan_service=service)
    qtbot.addWidget(w)
    w.input_widgets["qr"]._accept_path(path)
    assert w.analyze_buttons["qr"].isEnabled()
    assert not w.analyze_buttons["screenshot"].isEnabled()


def test_history_loaded_and_cleared_through_service(qtbot, service):
    service.scan_url("http://example.example")
    w = MainWindow(scan_service=service)
    qtbot.addWidget(w)
    assert w.history_table.row_count() == 1
    w.clear_history()
    assert w.history_table.row_count() == 0
    assert service.history() == []


def test_rejected_image_shows_status_message(window):
    window.input_widgets["qr"].rejected.emit("Only png, jpg, or jpeg images are supported.")
    assert window.statusBar().currentMessage().startswith("Only png")


def test_updater_actions_are_disabled_placeholders(window):
    for action in (window.update_action, window.phrases_action):
        assert not action.isEnabled()
        assert action.statusTip() == UPDATER_TIP


def test_export_disabled(window):
    assert not window.export_action.isEnabled()


def test_menus_present(window):
    titles = [a.text() for a in window.menuBar().actions()]
    assert titles == ["&File", "&Edit", "&View", "&Tools", "&Help"]


# -- review fixes: bug condition C8 (bugfix.md 1.9, design.md Property 8) --


def test_system_theme_follows_os_change(qtbot, monkeypatch):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    from frontend import themes as theme

    theme.save_mode("system")
    w = MainWindow()
    qtbot.addWidget(w)
    calls = []
    monkeypatch.setattr(w.result_panel, "refresh_theme", lambda: calls.append(1))
    monkeypatch.setattr(theme, "resolve_mode", lambda mode: "dark")
    assert theme.current_palette() is theme.LIGHT
    try:
        QGuiApplication.styleHints().colorSchemeChanged.emit(Qt.ColorScheme.Dark)
    except (TypeError, RuntimeError):
        getattr(w, "_on_color_scheme_changed")()
    assert theme.current_palette() is theme.DARK
    assert calls


# -- review fixes: preservation (3.11) ---------------------------------


@pytest.mark.parametrize("mode", ["light", "dark"])
@pytest.mark.parametrize("scheme", ["Dark", "Light"])
def test_explicit_theme_ignores_os_change(qtbot, monkeypatch, qapp, mode, scheme):
    """**Validates: Requirements 3.11**"""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    from frontend import themes as theme

    theme.save_mode(mode)
    theme.apply_theme(qapp, mode)
    expected = theme.DARK if mode == "dark" else theme.LIGHT
    w = MainWindow()
    qtbot.addWidget(w)
    calls = []
    monkeypatch.setattr(w.result_panel, "refresh_theme", lambda: calls.append(1))
    # Any re-apply would now pick the opposite palette, so a wrong re-apply is visible.
    opposite = "light" if mode == "dark" else "dark"
    monkeypatch.setattr(theme, "resolve_mode", lambda _m: opposite)
    QGuiApplication.styleHints().colorSchemeChanged.emit(getattr(Qt.ColorScheme, scheme))
    assert theme.current_palette() is expected
    assert theme.load_saved_mode() == mode
    assert w.theme_actions[mode].isChecked()
    assert calls == []


def test_destroyed_window_drops_color_scheme_connection(qtbot, monkeypatch, qapp):
    """A deleted window must not be called on later OS scheme changes."""
    import shiboken6
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    from frontend import themes as theme

    theme.save_mode("system")
    from PySide6.QtCore import QCoreApplication, QEvent

    # Flush deleteLater() from windows closed by earlier tests.
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    w = MainWindow()
    shiboken6.delete(w)
    calls = []
    monkeypatch.setattr(theme, "load_saved_mode", lambda: calls.append(1) or "light")
    QGuiApplication.styleHints().colorSchemeChanged.emit(Qt.ColorScheme.Dark)
    assert calls == []


SIZES = [(900, 600), (1280, 800), (1920, 1080)]


def _key_widgets(w):
    return {
        "header": w.header_bar,
        "sidebar": w.sidebar,
        "rail": w.tool_list,
        "canvas": w.canvas,
        "stack": w.stack,
        "result": w.result_panel,
        "history": w.history_table,
    }


@pytest.mark.parametrize("width,height", SIZES)
def test_layout_fits_inside_window_at_sizes(qtbot, width, height):
    from PySide6.QtCore import QPoint, QRect

    w = MainWindow()
    qtbot.addWidget(w)
    w.resize(width, height)
    w.show()
    qtbot.waitExposed(w)
    w.centralWidget().layout().activate()
    window_rect = QRect(0, 0, w.width(), w.height())
    assert w.width() >= width and w.height() >= height
    for name, widget in _key_widgets(w).items():
        assert widget.isVisible(), name
        assert widget.width() > 0 and widget.height() > 0, name
        top_left = widget.mapTo(w, QPoint(0, 0))
        rect = QRect(top_left, widget.size())
        assert window_rect.contains(rect), name
    for key in KEYS:
        w.tool_list.setCurrentRow(KEYS.index(key))
        page = w.stack.currentWidget()
        assert page.width() > 0 and page.height() > 0
        assert w.analyze_buttons[key].isVisible()
        assert w.analyze_buttons[key].height() > 0
        btn = w.analyze_buttons[key]
        rect = QRect(btn.mapTo(w, QPoint(0, 0)), btn.size())
        assert window_rect.contains(rect), key


def test_three_surfaces_exist(window):
    assert window.sidebar.objectName() == "sidebar"
    assert window.canvas.objectName() == "canvas"
    assert window.sidebar.isAncestorOf(window.tool_list)
    assert window.canvas.isAncestorOf(window.stack)
    assert window.canvas.isAncestorOf(window.result_panel)
    assert window.canvas.isAncestorOf(window.history_table)
    assert not window.top_splitter.childrenCollapsible()


def test_theme_switch_repaints_custom_widgets(window, monkeypatch):
    calls = []
    monkeypatch.setattr(window.result_panel, "refresh_theme", lambda: calls.append(1))
    window.set_theme("dark")
    assert calls == [1]
    from frontend import themes as theme

    assert theme.current_palette() == theme.DARK
    window.set_theme("light")
    assert calls == [1, 1]
    assert theme.current_palette() == theme.LIGHT
