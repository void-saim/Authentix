"""RiskBar tests (task 4.9): readout, pill, ticks, animation, painting."""

import pytest
from PySide6.QtGui import QColor

from backend.core.report import level_for
from frontend import themes as theme
from frontend.widgets import risk_bar as rb
from frontend.widgets.risk_bar import MIN_FILL, RiskBar, fill_width, pill_text_colour

LEVELS = ("Safe", "Suspicious", "Dangerous")


def _bar(qtbot, width=400):
    bar = RiskBar()
    qtbot.addWidget(bar)
    bar.resize(width, bar.minimumHeight())
    return bar


@pytest.mark.parametrize("score", range(0, 101))
def test_readout_and_pill_for_every_score(qtbot, score):
    """Property 27: readout "N / 100" and the upper-case level pill match the score."""
    bar = _bar(qtbot)
    level = level_for(score)
    bar.set_report(score, level)
    assert bar.readout_text() == f"{score} / 100"
    assert bar.pill_text() == level.upper()
    assert bar.level_text() == f"{level} - {score}/100"
    assert bar.fill_fraction() == pytest.approx(score / 100)


def test_fill_width_monotonic_and_bounded():
    widths = [fill_width(s, 300.0) for s in range(101)]
    assert widths == sorted(widths)
    assert widths[0] == MIN_FILL
    assert widths[-1] == 300.0


def test_set_report_validation_and_clear(qtbot):
    bar = _bar(qtbot)
    with pytest.raises(ValueError):
        bar.set_report(80, "Safe")
    with pytest.raises(ValueError):
        bar.set_report(10, "Bogus")
    bar.set_report(75, "Dangerous")
    bar.clear()
    assert bar.score() == 0
    assert bar.level_text() == "No result"
    assert bar.pill_text() == "NO RESULT"
    assert bar.fill_fraction() == 0.0
    assert not bar.animation_running()


def test_motion_off_is_immediate(qtbot):
    bar = _bar(qtbot)
    bar.set_report(80, "Dangerous")
    assert bar.fill_fraction() == pytest.approx(0.8)
    assert not bar.animation_running()


def test_animation_reaches_target_and_restarts_from_current(qtbot):
    theme.set_motion_enabled(True)
    bar = _bar(qtbot)
    bar.set_report(90, "Dangerous")
    assert bar.animation_running()
    qtbot.waitUntil(lambda: bar.fill_fraction() > 0.05, timeout=3000)
    mid = bar.fill_fraction()
    bar.set_report(20, "Safe")
    assert bar.animation_running()
    assert bar._animation.startValue() == pytest.approx(mid, abs=0.2)
    qtbot.waitUntil(lambda: not bar.animation_running(), timeout=3000)
    assert bar.fill_fraction() == pytest.approx(0.2)
    bar.set_report(60, "Suspicious")
    bar.clear()
    assert not bar.animation_running()
    assert bar.fill_fraction() == 0.0
    bar.set_report(50, "Suspicious")
    assert bar._animation.startValue() == 0.0
    qtbot.waitUntil(lambda: not bar.animation_running(), timeout=3000)


def test_ticks_at_30_and_70_percent(qtbot):
    bar = _bar(qtbot, 500)
    t30, t70 = bar.tick_positions()
    track = bar._track_rect()
    assert t30 < t70
    assert abs(t30 - (track.left() + 0.3 * track.width())) <= 1
    assert abs(t70 - (track.left() + 0.7 * track.width())) <= 1
    bar.resize(800, bar.height())
    n30, n70 = bar.tick_positions()
    assert n30 > t30 and n70 > t70


@pytest.mark.parametrize("palette", [theme.LIGHT, theme.DARK], ids=["light", "dark"])
@pytest.mark.parametrize("level", LEVELS)
def test_pill_text_contrast(palette, level):
    fill = theme.level_colour(level, palette)
    assert theme.contrast_ratio(pill_text_colour(level, palette), fill) >= 4.5


def test_min_fill_at_score_zero(qtbot, qapp):
    theme.apply_theme(qapp, "light")
    bar = _bar(qtbot)
    bar.set_report(0, "Safe")
    image = bar.grab().toImage()
    y = rb._TRACK_TOP + rb._TRACK_HEIGHT // 2
    assert QColor(image.pixel(MIN_FILL // 2 + 1, y)).name() == theme.level_colour("Safe")


@pytest.mark.parametrize("mode", ["light", "dark"])
@pytest.mark.parametrize("score,level", [(10, "Safe"), (50, "Suspicious"), (90, "Dangerous")])
def test_fill_pixel_colour_matches_level(qtbot, qapp, mode, score, level):
    theme.apply_theme(qapp, mode)
    bar = _bar(qtbot)
    bar.set_report(score, level)
    image = bar.grab().toImage()
    y = rb._TRACK_TOP + rb._TRACK_HEIGHT // 2
    got = QColor(image.pixel(10, y))
    want = QColor(theme.level_colour(level))
    assert max(abs(got.red() - want.red()), abs(got.green() - want.green()),
               abs(got.blue() - want.blue())) <= 4


def test_theme_change_repaints(qtbot, qapp):
    theme.apply_theme(qapp, "light")
    bar = _bar(qtbot)
    bar.set_report(50, "Suspicious")
    light = bar.grab().toImage()
    theme.apply_theme(qapp, "dark")
    bar.refresh_theme()
    dark = bar.grab().toImage()
    assert light != dark
