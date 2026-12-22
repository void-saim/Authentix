"""Widget tests: RiskBar, ResultPanel, DropZone, HistoryTable."""

import pytest
from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QDropEvent, QGuiApplication, QImage, QPixmap
from PySide6.QtWidgets import QFileDialog, QLabel

from backend.core.report import RiskReport
from frontend.widgets import drop_zone as dz_module
from frontend.widgets.drop_zone import REJECT_MESSAGE, DropZone
from frontend.widgets.history_table import COLUMNS, EMPTY_TEXT, HistoryTable
from frontend.widgets.result_panel import NO_SIGNALS_TEXT, ResultPanel
from frontend.widgets.risk_bar import RiskBar


# -- RiskBar ---------------------------------------------------------
@pytest.mark.parametrize("score", range(0, 101))
def test_risk_bar_label_matches_band(qtbot, score):
    """Property 2 (UI): label matches the score band.

    Validates: Requirements 1.2, 1.3, 1.4, 15.5
    """
    report = RiskReport(score)
    bar = RiskBar()
    qtbot.addWidget(bar)
    bar.set_report(report.score, report.level)
    text = bar.level_text()
    assert report.level in text
    assert str(score) in text
    for other in {"Safe", "Suspicious", "Dangerous"} - {report.level}:
        assert other not in text
    assert bar.score() == score
    assert bar.accessibleDescription() == text


def test_risk_bar_rejects_mismatch_and_unknown(qtbot):
    bar = RiskBar()
    qtbot.addWidget(bar)
    with pytest.raises(ValueError):
        bar.set_report(80, "Safe")
    with pytest.raises(ValueError):
        bar.set_report(10, "Bogus")


def test_risk_bar_clear_resets(qtbot):
    bar = RiskBar()
    qtbot.addWidget(bar)
    bar.set_report(75, "Dangerous")
    bar.clear()
    assert bar.score() == 0
    assert bar.level_text() == "No result"
    bar.refresh_theme()


# -- ResultPanel -----------------------------------------------------
def test_result_panel_state_transitions(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    assert panel.state() == "empty"
    panel.show_loading()
    assert panel.state() == "loading"
    panel.show_report(RiskReport(75, ["first", "second"]))
    assert panel.state() == "result"
    panel.show_error("Nope")
    assert panel.state() == "error"
    panel.show_empty()
    assert panel.state() == "empty"
    assert panel.reasons() == []


def test_result_panel_shows_level_score_and_ordered_bullets(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(45, ["alpha", "beta", "gamma"]))
    assert panel.level_text() == "Suspicious"
    assert panel.reasons() == ["alpha", "beta", "gamma"]
    assert panel._score_label.text() == "Risk score: 45/100"
    lines = panel.reasons_text().split("\n")
    assert lines == ["\u2022 alpha", "\u2022 beta", "\u2022 gamma"]
    assert panel._risk_bar.score() == 45
    panel.refresh_theme()


def test_result_panel_no_reasons_shows_no_signals_text(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show()
    panel.show_report(RiskReport(0))
    assert panel._no_reasons.isVisible()
    assert panel._no_reasons.text() == NO_SIGNALS_TEXT
    assert panel.reasons() == []


def test_result_panel_renders_plain_text(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(10, ["<b>x</b>"]))
    row_label = panel._row_widgets[0].findChildren(QLabel)[0]
    assert row_label.textFormat() == Qt.TextFormat.PlainText
    assert panel._level_label.textFormat() == Qt.TextFormat.PlainText
    assert "<b>x</b>" in row_label.text()
    panel.show_error("<i>bad</i>")
    assert panel._error_label.textFormat() == Qt.TextFormat.PlainText
    assert panel.error_text() == "<i>bad</i>"


def test_result_panel_error_is_exact_message_without_traceback(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_error("The input is empty, too long, or not valid.")
    assert panel.error_text() == "The input is empty, too long, or not valid."
    assert "Traceback" not in panel.error_text()


# -- DropZone --------------------------------------------------------
def _make_png(path):
    image = QImage(8, 8, QImage.Format.Format_RGB32)
    image.fill(0xFF0000)
    assert image.save(str(path))
    return path


def _drop(zone, *paths):
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(p)) for p in paths])
    event = QDropEvent(
        QPointF(5, 5), Qt.DropAction.CopyAction, mime,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    zone.dropEvent(event)
    return mime, event


@pytest.mark.parametrize("name", ["a.png", "a.jpg", "a.jpeg", "A.PNG"])
def test_drop_zone_accepts_images(qtbot, tmp_path, name):
    path = _make_png(tmp_path / name)
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.image_selected) as blocker:
        _mime, event = _drop(zone, path)
    assert blocker.args == [path]
    assert zone.current_source() == path
    assert event.isAccepted()


@pytest.mark.parametrize("name", ["a.gif", "a.txt", "a.pdf"])
def test_drop_zone_rejects_other_types(qtbot, tmp_path, name):
    path = tmp_path / name
    path.write_bytes(b"data")
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.rejected) as blocker:
        _drop(zone, path)
    assert blocker.args == [REJECT_MESSAGE]
    assert zone.current_source() is None


def test_drop_zone_rejects_missing_file_and_non_file_drop(qtbot, tmp_path):
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.rejected):
        _drop(zone, tmp_path / "missing.png")
    mime = QMimeData()
    mime.setText("hello")
    event = QDropEvent(
        QPointF(5, 5), Qt.DropAction.CopyAction, mime,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    with qtbot.waitSignal(zone.rejected):
        zone.dropEvent(event)
    assert not event.isAccepted()
    assert zone.current_source() is None


def test_drop_zone_drag_enter(qtbot, tmp_path):
    zone = DropZone()
    qtbot.addWidget(zone)
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(tmp_path / "x.png"))])

    class FakeEvent:
        """Stands in for QDragEnterEvent (its constructor is deprecated)."""

        def __init__(self):
            self.accepted = None

        def mimeData(self):  # noqa: N802
            return mime

        def acceptProposedAction(self):  # noqa: N802
            self.accepted = True

        def ignore(self):
            self.accepted = False

    ev = FakeEvent()
    zone.dragEnterEvent(ev)
    assert ev.accepted is True
    zone.set_enabled(False)
    ev2 = FakeEvent()
    zone.dragEnterEvent(ev2)
    assert ev2.accepted is False


def test_drop_zone_disabled_blocks_drop(qtbot, tmp_path):
    path = _make_png(tmp_path / "a.png")
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.set_enabled(False)
    with qtbot.waitSignal(zone.rejected):
        _, event = _drop(zone, path)
    assert zone.current_source() is None
    assert not event.isAccepted()
    zone.set_enabled(True)
    assert zone.isEnabled() and zone.acceptDrops()


def test_drop_zone_paste_image_gives_png_bytes_without_files(qtbot, tmp_path):
    zone = DropZone()
    qtbot.addWidget(zone)
    image = QImage(6, 6, QImage.Format.Format_RGB32)
    image.fill(0x00FF00)
    QGuiApplication.clipboard().setImage(image)
    before = sorted(tmp_path.iterdir())
    with qtbot.waitSignal(zone.image_selected) as blocker:
        zone.paste()
    source = blocker.args[0]
    assert isinstance(source, bytes)
    assert source.startswith(b"\x89PNG\r\n\x1a\n")
    assert zone.current_source() == source
    assert sorted(tmp_path.iterdir()) == before


def test_drop_zone_paste_without_image_rejects(qtbot):
    zone = DropZone()
    qtbot.addWidget(zone)
    QGuiApplication.clipboard().setText("just text")
    with qtbot.waitSignal(zone.rejected):
        zone.paste()
    assert zone.current_source() is None


def test_drop_zone_paste_ignored_when_disabled(qtbot):
    zone = DropZone()
    qtbot.addWidget(zone)
    image = QImage(4, 4, QImage.Format.Format_RGB32)
    image.fill(0)
    QGuiApplication.clipboard().setImage(image)
    zone.set_enabled(False)
    zone.paste()
    assert zone.current_source() is None


def test_drop_zone_browse_selects_file(qtbot, tmp_path, monkeypatch):
    path = _make_png(tmp_path / "pick.png")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.image_selected):
        zone.browse()
    assert zone.current_source() == path


def test_drop_zone_browse_cancel_and_bad_type(qtbot, tmp_path, monkeypatch):
    zone = DropZone()
    qtbot.addWidget(zone)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: ("", ""))
    )
    zone.browse()
    assert zone.current_source() is None
    bad = tmp_path / "x.gif"
    bad.write_bytes(b"x")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(bad), ""))
    )
    with qtbot.waitSignal(zone.rejected):
        zone.browse()


def test_drop_zone_clear_resets(qtbot, tmp_path):
    path = _make_png(tmp_path / "a.png")
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    _drop(zone, path)
    assert zone._preview.isVisible()
    assert not zone._prompt.isVisible()
    zone.clear()
    assert zone.current_source() is None
    assert not zone._preview.isVisible()
    assert zone._prompt.isVisible()
    assert zone._info.text() == ""
    assert dz_module.PROMPT_TEXT == zone._prompt.text()


# -- HistoryTable ----------------------------------------------------
ROWS = [
    {"timestamp": "2024-01-01 10:00", "input_type": "url", "input_text": "http://a.example",
     "score": 80, "level": "Dangerous"},
    {"timestamp": "2024-01-01 09:00", "input_type": "message", "input_text": "hi",
     "score": 5, "level": "Safe"},
]


def test_history_table_empty_state(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    table.show()
    assert table.row_count() == 0
    assert table._empty.isVisible()
    assert table._empty.text() == EMPTY_TEXT
    assert not table._view.isVisible()
    assert not table._clear_button.isEnabled()


def test_history_table_rows_headers_and_clear(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    table.show()
    table.set_rows(ROWS)
    model = table.model()
    assert table.row_count() == 2
    assert model.columnCount() == len(COLUMNS) == 5
    headers = [model.headerData(i, Qt.Orientation.Horizontal) for i in range(5)]
    assert headers == ["Time", "Type", "Input", "Score", "Level"]
    assert model.index(0, 2).data() == "http://a.example"
    assert model.index(0, 3).data() == "80"
    assert model.index(1, 4).data() == "SAFE"
    assert table._view.isVisible()
    assert not table._empty.isVisible()
    assert table._clear_button.isEnabled()

    table.clear()
    assert table.row_count() == 0
    assert table._empty.isVisible()
    assert not table._clear_button.isEnabled()


def test_history_table_clear_button_emits_signal(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    table.set_rows(ROWS)
    with qtbot.waitSignal(table.clear_requested):
        table._clear_button.click()


# -- review fixes: bug condition C7 (bugfix.md 1.8, design.md Property 7) --

import random as _random  # noqa: E402
import time as _time  # noqa: E402
from datetime import datetime as _dt, timedelta as _td, timezone as _tz  # noqa: E402

from frontend.widgets.history_table import HistoryModel  # noqa: E402


@pytest.fixture
def karachi_tz(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Karachi")
    _time.tzset()
    yield
    monkeypatch.undo()
    _time.tzset()


def _cell(model, row, role=Qt.ItemDataRole.DisplayRole):
    return model.data(model.index(row, 0), role)


def test_history_time_is_local_and_short(qtbot, karachi_tz):
    model = HistoryModel()
    raw = "2026-12-10T20:29:27.321394+00:00"
    model.set_rows([
        {"timestamp": raw}, {"timestamp": "t0"}, {"timestamp": None},
    ])
    assert _cell(model, 0) == "2026-12-11 01:29"
    assert _cell(model, 1) == "t0"
    assert _cell(model, 2) == "None"
    assert _cell(model, 0, Qt.ItemDataRole.ToolTipRole) == raw


@pytest.mark.parametrize("seed", range(6))
def test_property_history_time_local_format(qtbot, karachi_tz, seed):
    """Property 7: local-time history display.

    **Validates: Requirements 2.8**
    """
    rng = _random.Random(seed)
    values = []
    for _ in range(5):
        offset = _tz(_td(minutes=rng.choice([-480, -300, 0, 60, 300, 330, 345, 540])))
        moment = _dt(2020, 1, 1, tzinfo=_tz.utc) + _td(seconds=rng.randint(0, 10**9))
        moment = moment.astimezone(offset).replace(microsecond=rng.randint(0, 999_999))
        values.append(moment.isoformat())
    model = HistoryModel()
    model.set_rows([{"timestamp": v} for v in values])
    for row, value in enumerate(values):
        expected = _dt.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M")
        assert _cell(model, row) == expected


# -- review fixes: preservation (3.10) ---------------------------------


@pytest.mark.parametrize(
    "value", ["2024-01-01 10:00", "2024-01-01 09:00", "2023-06-15 23:59"]
)
def test_history_naive_timestamps_display_unchanged(qtbot, karachi_tz, value):
    """**Validates: Requirements 3.10**"""
    model = HistoryModel()
    model.set_rows([{"timestamp": value}])
    assert _cell(model, 0) == value


@pytest.mark.parametrize("value", ["t0", "", "yesterday", 12345, None, "2024-13-45"])
def test_history_malformed_timestamps_display_as_str(qtbot, value):
    """**Validates: Requirements 3.10**"""
    model = HistoryModel()
    model.set_rows([{"timestamp": value}])
    assert _cell(model, 0) == str(value)


def test_history_other_columns_unchanged(qtbot):
    """**Validates: Requirements 3.10**"""
    model = HistoryModel()
    model.set_rows(ROWS)
    assert [model.index(0, c).data() for c in range(1, 5)] == [
        "url", "http://a.example", "80", "DANGEROUS",
    ]
    align = model.data(model.index(0, 3), Qt.ItemDataRole.TextAlignmentRole)
    assert align == int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)


def test_saved_scan_keeps_utc_iso_and_truncated_input(service):
    """**Validates: Requirements 3.10**"""
    before = _dt.now(_tz.utc)
    service.scan_message("hello " + "x" * 200)
    row = service.history()[0]
    stamp = _dt.fromisoformat(row["timestamp"])
    assert stamp.utcoffset() == _td(0)
    assert row["timestamp"] == stamp.isoformat()
    assert before - _td(seconds=5) <= stamp <= _dt.now(_tz.utc) + _td(seconds=5)
    assert len(row["input_text"]) == 100


# -- Bug condition exploration (splash-close-and-panel-fixes, Property 1) ---
# C3 and C4. These encode the EXPECTED behaviour and fail on unfixed code.

import math

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from PySide6.QtCore import QPoint
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication

from frontend import themes as theme

_PBT = settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
_LEVEL_SCORE = {"Safe": 10, "Suspicious": 45, "Dangerous": 80}
_PANEL_BORDER, _PANEL_RADIUS = 1, 6  # mirrors QFrame#panel in theme.py


def _outside_inner_shape(px, py, width, height):
    """Distance of a point outside the panel rect inset by the border, rounded."""
    radius = _PANEL_RADIUS - _PANEL_BORDER
    half_w, half_h = (width - 2 * _PANEL_BORDER) / 2, (height - 2 * _PANEL_BORDER) / 2
    qx = abs(px - width / 2) - (half_w - radius)
    qy = abs(py - height / 2) - (half_h - radius)
    return math.hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0) - radius


def _shown_panel(qtbot, qapp, mode, width, height):
    theme.apply_theme(qapp, mode)
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.resize(width, height)
    panel.show()
    return panel


def _strip_corner_violations(panel, level):
    image = panel.grab().toImage()
    width, height = image.width(), image.height()
    level_hex = theme.level_colour(level).lower()
    bad = []
    rows = list(range(0, 12)) + list(range(height - 12, height))
    for y in rows:
        for x in range(0, 12):
            if _outside_inner_shape(x + 0.5, y + 0.5, width, height) > 0.5:
                if QColor(image.pixel(x, y)).name().lower() == level_hex:
                    bad.append((x, y))
    return bad


@given(
    width=st.integers(320, 800),
    height=st.integers(160, 600),
    level=st.sampled_from(["Safe", "Suspicious", "Dangerous"]),
    mode=st.sampled_from(["light", "dark"]),
)
@_PBT
def test_c3_strip_stays_inside_rounded_border(qtbot, qapp, width, height, level, mode):
    """Property 1 (C3): no level-coloured pixel outside the inner rounded shape.

    **Validates: Requirements 2.3**
    """
    panel = _shown_panel(qtbot, qapp, mode, width, height)
    panel.show_report(RiskReport(_LEVEL_SCORE[level], []))
    QApplication.processEvents()
    assert _strip_corner_violations(panel, level) == []
    image = panel.grab().toImage()
    mid = QColor(image.pixel(panel._strip.x() + 3, image.height() // 2)).name().lower()
    assert mid == theme.level_colour(level).lower()


def test_c3_concrete_400x300_dangerous(qtbot, qapp):
    panel = _shown_panel(qtbot, qapp, "light", 400, 300)
    panel.show_report(RiskReport(80, []))
    QApplication.processEvents()
    image = panel.grab().toImage()
    pixel = QColor(image.pixel(2, 2)).name().lower()
    assert pixel != theme.level_colour("Dangerous").lower(), pixel


def _content_x(panel):
    QApplication.processEvents()
    panel.layout().activate()
    container = panel._stack.parentWidget()
    return container.mapTo(panel, QPoint(0, 0)).x()


def _apply_state(panel, state):
    if state == "result":
        panel.show_report(RiskReport(80, ["reason"]))
    elif state == "empty":
        panel.show_empty()
    elif state == "loading":
        panel.show_loading()
    else:
        panel.show_error("boom")


@given(
    states=st.lists(
        st.sampled_from(["result", "empty", "loading", "error"]), min_size=1, max_size=6
    ).filter(lambda s: "result" in s and any(x != "result" for x in s))
)
@_PBT
def test_c4_content_x_is_constant_across_states(qtbot, qapp, states):
    """Property 1 (C4): the content container x is identical in every state.

    **Validates: Requirements 2.4**
    """
    panel = _shown_panel(qtbot, qapp, "light", 400, 300)
    xs = []
    for state in states:
        _apply_state(panel, state)
        xs.append(_content_x(panel))
    assert len(set(xs)) == 1, list(zip(states, xs))


def test_c4_concrete_result_then_loading(qtbot, qapp):
    panel = _shown_panel(qtbot, qapp, "light", 400, 300)
    panel.show_report(RiskReport(80, []))
    result_x = _content_x(panel)
    panel.show_loading()
    loading_x = _content_x(panel)
    assert (result_x, loading_x) == (9, 9)


# Task 3.6: LevelStrip and strip size policy unit tests.


def test_level_strip_without_level_paints_nothing(qtbot):
    from frontend.widgets.result_panel import LevelStrip

    strip = LevelStrip()
    qtbot.addWidget(strip)
    strip.resize(8, 40)
    image = strip.grab().toImage()
    assert image.pixelColor(4, 20) == strip.palette().window().color()


def test_level_strip_without_parent_fills_full_rect(qtbot, qapp):
    from frontend.widgets.result_panel import LevelStrip

    theme.apply_theme(qapp, "light")
    strip = LevelStrip()
    qtbot.addWidget(strip)
    strip.set_level("Dangerous")
    strip.resize(8, 40)
    image = strip.grab().toImage()
    expected = QColor(theme.level_colour("Dangerous"))
    assert image.pixelColor(0, 0) == expected
    assert image.pixelColor(7, 39) == expected


def test_result_panel_strip_retains_size_when_hidden(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    assert panel._strip.sizePolicy().retainSizeWhenHidden()
    for show in (panel.show_empty, panel.show_loading):
        show()
        assert not panel._strip.isVisible()


# -- task 2.11: verification mode and point impacts -------------------
@pytest.mark.parametrize("mode", ["Online Verified", "Offline Heuristic Fallback"])
def test_result_panel_shows_mode_line(qtbot, mode):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(10, ["r"], mode=mode))
    label = panel._mode_label
    assert label.objectName() == "modeLabel"
    assert label.textFormat() == Qt.TextFormat.PlainText
    assert panel.mode_text() == f"Mode: {mode}"
    assert not label.isHidden()


def test_result_panel_hides_mode_without_mode_and_resets(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(10, ["r"]))
    assert panel.mode_text() == "" and panel._mode_label.isHidden()
    for show in (
        lambda: panel.show_empty(),
        lambda: panel.show_loading(),
        lambda: panel.show_error("x"),
    ):
        panel.show_report(RiskReport(10, ["r"], mode="Online Verified"))
        assert panel.mode_text() == "Mode: Online Verified"
        show()
        assert panel.mode_text() == "" and panel._mode_label.isHidden()
    panel.show_report(RiskReport(10, ["r"], mode="Online Verified"))
    panel.show_report(RiskReport(10, ["r"]))
    assert panel.mode_text() == "" and panel._mode_label.isHidden()


def test_result_panel_renders_impacts_and_keeps_raw_reasons(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(60, ["a", "b", "c"], impacts=[40, None, 20]))
    assert panel.reasons() == ["a", "b", "c"]
    assert panel.reasons_text() == (
        "\u2022 a (+40 pts)\n\u2022 b\n\u2022 c (+20 pts)"
    )


def test_result_panel_mode_and_impacts_are_plain_text(qtbot):
    panel = ResultPanel()
    qtbot.addWidget(panel)
    panel.show_report(RiskReport(10, ["<b>x</b>"], mode="<i>m</i>", impacts=[5]))
    assert panel._mode_label.textFormat() == Qt.TextFormat.PlainText
    assert all(
        lbl.textFormat() == Qt.TextFormat.PlainText
        for lbl in panel._row_widgets[0].findChildren(QLabel)
    )
    assert panel.mode_text() == "Mode: <i>m</i>"
    assert panel.reasons_text() == "\u2022 <b>x</b> (+5 pts)"


# -- DropZone audit additions (task 3.2) ------------------------------
def test_drop_zone_has_strong_focus_and_click_takes_focus(qtbot):
    from PySide6.QtTest import QTest

    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    qtbot.waitExposed(zone)
    assert zone.focusPolicy() == Qt.FocusPolicy.StrongFocus
    assert zone.focusPolicy() & Qt.FocusPolicy.ClickFocus
    QTest.mouseClick(zone, Qt.MouseButton.LeftButton, pos=zone.rect().center())
    qtbot.waitUntil(zone.hasFocus, timeout=3000)


def test_drop_zone_paste_accepts_copied_file_url(qtbot, tmp_path):
    path = _make_png(tmp_path / "copied.png")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    QGuiApplication.clipboard().setMimeData(mime)
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.image_selected):
        zone.paste()
    assert zone.current_source() == path


def test_drop_zone_preview_is_device_pixel_ratio_aware(qtbot, tmp_path, monkeypatch):
    path = _make_png(tmp_path / "big.png")
    big = QImage(400, 200, QImage.Format.Format_RGB32)
    big.fill(0x0000FF)
    assert big.save(str(path))
    class HiDpiZone(DropZone):
        def devicePixelRatioF(self):  # noqa: N802 - Qt name
            return 2.0

    seen = []

    class SpyLabel(QLabel):
        def setPixmap(self, pixmap):  # noqa: N802 - Qt name
            seen.append(QPixmap(pixmap))
            super().setPixmap(pixmap)

    zone = HiDpiZone()
    qtbot.addWidget(zone)
    zone._preview = SpyLabel(zone)
    _drop(zone, path)
    pix = seen[-1]
    assert pix.devicePixelRatio() == 2.0
    assert pix.width() == 2 * dz_module.PREVIEW_MAX
    assert pix.deviceIndependentSize().width() == dz_module.PREVIEW_MAX


def test_drop_zone_preview_updates_on_each_selection(qtbot, tmp_path):
    first = _make_png(tmp_path / "one.png")
    second = tmp_path / "two.png"
    img = QImage(30, 10, QImage.Format.Format_RGB32)
    img.fill(0x123456)
    assert img.save(str(second))
    zone = DropZone()
    qtbot.addWidget(zone)
    _drop(zone, first)
    info1, w1 = zone._info.text(), zone._preview.pixmap().width()
    _drop(zone, second)
    assert zone.current_source() == second
    assert zone._info.text() == "two.png" != info1
    assert zone._preview.pixmap().width() != w1 or zone._preview.pixmap().height() != 8


# -- task 4.12: restyled HistoryTable ---------------------------------
from hypothesis import given, settings, strategies as _st  # noqa: E402
from PySide6.QtGui import QColor  # noqa: E402

from frontend import themes as _theme  # noqa: E402


def _row(level, score=1):
    return {"timestamp": "2024-01-01 10:00", "input_type": "url",
            "input_text": "x", "score": score, "level": level}


def test_history_alternating_rows_and_full_row_selection(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    assert table._view.alternatingRowColors()
    assert table._view.selectionBehavior() == table._view.SelectionBehavior.SelectRows


@pytest.mark.parametrize("level,text", [("Safe", "SAFE"), ("Suspicious", "SUSPICIOUS"),
                                        ("Dangerous", "DANGEROUS")])
def test_history_level_text_and_colour_roles(qtbot, level, text):
    model = HistoryModel()
    model.set_rows([_row(level)])
    idx = model.index(0, 4)
    assert idx.data() == text
    brush = idx.data(Qt.ItemDataRole.ForegroundRole)
    assert brush.color().name() == QColor(_theme.level_colour(level)).name()
    assert model.index(0, 0).data(Qt.ItemDataRole.FontRole).fixedPitch()
    assert model.index(0, 3).data(Qt.ItemDataRole.FontRole).fixedPitch()


def test_history_unknown_level_shows_stored_text_without_colour(qtbot):
    model = HistoryModel()
    model.set_rows([_row("Weird")])
    assert model.index(0, 4).data() == "Weird"
    assert model.index(0, 4).data(Qt.ItemDataRole.ForegroundRole) is None


@settings(max_examples=50, deadline=None)
@given(level=_st.one_of(_st.sampled_from(["Safe", "Suspicious", "Dangerous"]),
                        _st.text(max_size=20)))
def test_property_history_badge_follows_stored_level(qapp, level):
    """Property 29 (badge half): the badge shows the stored level.

    **Validates: Requirements 26.2**
    """
    model = HistoryModel()
    model.set_rows([_row(level)])
    shown = model.index(0, 4).data()
    expected = level.upper() if level in _theme.LEVEL_KEYS else level
    assert shown == expected
    assert shown.casefold() == level.casefold() or level not in _theme.LEVEL_KEYS


def test_history_clear_removes_all_rows(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    table.clear_requested.connect(table.clear)
    table.set_rows([_row("Safe"), _row("Dangerous")])
    table._clear_button.click()
    assert table.row_count() == 0


# -- task 4.13: scan detail dialog -------------------------------------
from frontend.widgets.scan_detail_dialog import ScanDetailDialog  # noqa: E402


def test_history_double_click_opens_detail_with_row_data(qtbot):
    table = HistoryTable()
    qtbot.addWidget(table)
    table.show()
    row = {"timestamp": "2024-01-01 10:00", "input_type": "url",
           "input_text": "http://a.example", "score": 55, "level": "Suspicious"}
    table.set_rows([row])
    index = table._view.model().index(0, 2)
    with qtbot.waitSignal(table.row_activated) as blocker:
        table._view.doubleClicked.emit(index)
    assert blocker.args[0] == row
    dialog = table._detail_dialog
    assert isinstance(dialog, ScanDetailDialog)
    assert dialog.isVisible()
    assert dialog.values() == {"Type": "url", "Risk score": "55", "Level": "SUSPICIOUS",
                               "Input": "http://a.example", "Time": "2024-01-01 10:00"}
    dialog.close()


def test_detail_long_input_is_cut_to_100_characters(qtbot):
    dialog = ScanDetailDialog({**_row("Safe"), "input_text": "a" * 500})
    qtbot.addWidget(dialog)
    assert dialog.values()["Input"] == "a" * 100


@settings(max_examples=50, deadline=None)
@given(text=_st.text(max_size=300), level=_st.text(max_size=20))
def test_property_detail_shows_stored_input_up_to_100(qapp, text, level):
    """Property 29 (detail half): input shown as stored, at most 100 characters.

    **Validates: Requirements 26.3, 26.4**
    """
    dialog = ScanDetailDialog({**_row(level), "input_text": text})
    shown = dialog.values()
    assert len(shown["Input"]) <= 100
    assert shown["Input"] == text[:100]
    expected = level.upper() if level in _theme.LEVEL_KEYS else level
    assert shown["Level"] == expected
    dialog.deleteLater()
