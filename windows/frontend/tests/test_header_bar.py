"""Header bar and the Online Mode status pill (no real network)."""

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from PySide6.QtCore import QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from frontend.main_window import MainWindow
from frontend.widgets.header_bar import PILL_OFF_TEXT, PILL_ON_TEXT
from frontend.tests.test_online_notice import FakeService


def _qs() -> QSettings:
    return QSettings("Authentix", "Authentix")


def _window(qtbot, svc=None, choice="enable", enabled=True, ack=False):
    qs = _qs()
    qs.setValue("online/enabled", enabled)
    qs.setValue("online/notice_acknowledged", ack)
    qs.sync()
    win = MainWindow(scan_service=svc if svc is not None else FakeService())
    qtbot.addWidget(win)
    shown = []

    def fake():
        shown.append(1)
        return choice

    win._show_online_notice = fake
    win.shown = shown
    return win


def test_header_texts(qtbot):
    win = _window(qtbot)
    titles = {w.objectName(): w.text() for w in win.header_bar.findChildren(QLabel)}
    assert titles["titleLabel"] == "Authentix"
    assert titles["subtitleLabel"] == "Verify Before You Trust"
    assert win.header_bar.objectName() == "headerBar"


@pytest.mark.parametrize(
    ("enabled", "ack", "verifier", "text", "variant"),
    [
        (True, True, True, PILL_ON_TEXT, "on"),
        (False, True, True, PILL_OFF_TEXT, "off"),
        (True, False, True, PILL_OFF_TEXT, "off"),
        (True, True, False, PILL_OFF_TEXT, "off"),
    ],
)
def test_pill_states(qtbot, enabled, ack, verifier, text, variant):
    win = _window(qtbot, FakeService(verifier=verifier), enabled=enabled, ack=ack)
    assert win.header_bar.pill_text() == text
    assert win.header_bar.pill_variant() == variant
    assert win.header_bar.pill.property("variant") == variant
    assert win.header_bar.pill.accessibleName() == "Online check status"
    assert win.header_bar.pill.focusPolicy() == Qt.FocusPolicy.StrongFocus
    assert not win.header_bar.pill.isCheckable()
    assert win.online_action.isChecked() == enabled


def test_click_turns_off_and_on_and_persists(qtbot):
    svc = FakeService()
    win = _window(qtbot, svc, ack=True)
    pill = win.header_bar.pill
    qtbot.mouseClick(pill, Qt.MouseButton.LeftButton)
    assert _qs().value("online/enabled", True, type=bool) is False
    assert win.header_bar.pill_text() == PILL_OFF_TEXT
    assert not win.online_action.isChecked()
    assert svc.flag is False
    qtbot.mouseClick(pill, Qt.MouseButton.LeftButton)
    assert _qs().value("online/enabled", False, type=bool) is True
    assert win.header_bar.pill_text() == PILL_ON_TEXT
    assert win.online_action.isChecked()
    assert svc.flag is True
    assert win.shown == []


def test_click_unacknowledged_enable_turns_on_only_after_notice(qtbot):
    svc = FakeService()
    win = _window(qtbot, svc, choice="enable")
    assert win.header_bar.pill_text() == PILL_OFF_TEXT
    qtbot.mouseClick(win.header_bar.pill, Qt.MouseButton.LeftButton)
    assert len(win.shown) == 1
    assert win.online_notice_acknowledged()
    assert win.header_bar.pill_text() == PILL_ON_TEXT
    assert svc.flag is True


def test_click_unacknowledged_stay_offline_and_cancel(qtbot):
    win = _window(qtbot, choice="offline")
    qtbot.mouseClick(win.header_bar.pill, Qt.MouseButton.LeftButton)
    assert len(win.shown) == 1
    assert win.header_bar.pill_text() == PILL_OFF_TEXT
    assert not win.online_enabled()
    assert not win.online_action.isChecked()
    assert not win.online_notice_acknowledged()

    win2 = _window(qtbot, choice="cancel")
    qtbot.mouseClick(win2.header_bar.pill, Qt.MouseButton.LeftButton)
    assert win2.header_bar.pill_text() == PILL_OFF_TEXT
    assert not win2.online_notice_acknowledged()


def test_click_when_disabled_and_unacknowledged_enables_then_shows_notice(qtbot):
    win = _window(qtbot, choice="enable", enabled=False)
    qtbot.mouseClick(win.header_bar.pill, Qt.MouseButton.LeftButton)
    assert len(win.shown) == 1
    assert win.online_enabled()
    assert win.header_bar.pill_text() == PILL_ON_TEXT
    assert win.online_action.isChecked()


def test_menu_action_updates_pill(qtbot):
    win = _window(qtbot, ack=True)
    win.online_action.trigger()
    assert win.header_bar.pill_text() == PILL_OFF_TEXT
    win.online_action.trigger()
    assert win.header_bar.pill_text() == PILL_ON_TEXT


@pytest.mark.parametrize("key", [Qt.Key.Key_Space, Qt.Key.Key_Return])
def test_keyboard_activation(qtbot, key):
    win = _window(qtbot, ack=True)
    win.show()
    pill = win.header_bar.pill
    pill.setFocus()
    QTest.keyClick(pill, key)
    assert win.header_bar.pill_text() == PILL_OFF_TEXT
    assert _qs().value("online/enabled", True, type=bool) is False


def test_add_right_widget_sits_before_pill(qtbot):
    win = _window(qtbot)
    extra = QLabel("x")
    win.header_bar.add_right_widget(extra)
    win.show()
    qtbot.waitExposed(win)
    assert extra.geometry().right() <= win.header_bar.pill.geometry().left()


def test_layout_at_minimum_size_does_not_clip_title(qtbot):
    win = _window(qtbot)
    win.resize(900, 600)
    win.show()
    qtbot.waitExposed(win)
    bar = win.header_bar
    title = bar.findChild(QLabel, "titleLabel")
    sub = bar.findChild(QLabel, "subtitleLabel")
    for label in (title, sub):
        assert label.width() >= label.sizeHint().width()
        assert label.height() >= label.sizeHint().height()
    assert bar.pill.width() >= bar.pill.sizeHint().width()
    assert bar.geometry().right() <= win.centralWidget().width()
    assert bar.pill.geometry().right() <= bar.width()


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(enabled=st.booleans(), ack=st.booleans(), verifier=st.booleans())
def test_pill_matches_state_property(qtbot, enabled, ack, verifier):
    """Feature: authentix-upgrade, Property 26: The status pill reflects Online Mode."""
    win = _window(qtbot, FakeService(verifier=verifier), enabled=enabled, ack=ack)
    expect_on = enabled and ack and verifier
    assert win.header_bar.pill_text() == (PILL_ON_TEXT if expect_on else PILL_OFF_TEXT)
