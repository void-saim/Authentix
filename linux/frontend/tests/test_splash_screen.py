"""Tests for the splash widget and the startup SplashController."""

import pytest

from frontend.splash import SplashController, StartupContext, StartupStep


def _steps(record, splash_of, count=3):
    def make(i):
        def action():
            ctl = splash_of()
            record.append((i, ctl.splash().isVisible(), ctl.progress().value))

        return StartupStep(label=f"step{i}", progress=20 * (i + 1), action=action)

    return [make(i) for i in range(count)]


def test_steps_run_in_order_while_splash_visible(qtbot):
    record = []
    holder = {}
    ctl = SplashController(_steps(record, lambda: holder["c"]), min_ms=0)
    holder["c"] = ctl
    finished = []
    ctl.finished.connect(lambda: finished.append(True))
    ctl.exec()
    assert [r[0] for r in record] == [0, 1, 2]
    assert all(visible for _, visible, _ in record)
    assert [p for _, _, p in record] == [99, 99, 99]  # min_ms=0, work not done: cap 99
    assert finished == [True]
    assert ctl.is_finished()
    assert ctl.progress().value == 100
    assert not ctl.frame_timer().isActive()
    ctl.dispose()
    ctl.dispose()  # safe twice
    assert ctl.splash() is None


def test_min_time_is_respected_with_fake_clock(qtbot):
    now = {"ms": 0}
    ctl = SplashController([], min_ms=300, clock=lambda: now["ms"])
    # Advance the fake clock on each frame so the loop ends deterministically.
    ctl.frame_timer().timeout.connect(lambda: now.__setitem__("ms", now["ms"] + 100))
    ctl.exec()
    assert ctl.elapsed_ms() >= 300
    ctl.dispose()


def test_skip_before_work_done_closes_after_last_step_and_finishes_once(qtbot):
    holder = {}
    calls = []

    def skip_then_record(i):
        def action():
            holder["c"].splash().skip_requested.emit()
            holder["c"].splash().skip_requested.emit()
            calls.append(i)

        return StartupStep(label="s", progress=10 * (i + 1), action=action)

    ctl = SplashController([skip_then_record(0), skip_then_record(1)], min_ms=60000)
    holder["c"] = ctl
    finished = []
    ctl.finished.connect(lambda: finished.append(True))
    ctl.exec()
    assert calls == [0, 1]
    assert finished == [True]
    assert ctl.elapsed_ms() < 60000
    ctl.splash().skip_requested.emit()  # after finish: no effect
    assert finished == [True]
    ctl.dispose()


def test_non_authentix_step_error_is_reraised(qtbot):
    ran = []

    def boom():
        raise ValueError("bug")

    steps = [
        StartupStep("a", 10, boom),
        StartupStep("b", 20, lambda: ran.append("b")),
    ]
    ctl = SplashController(steps, min_ms=60000)
    ctl.exec()
    assert ctl.is_finished()
    assert ran == []
    ctl.dispose()
    with pytest.raises(ValueError):
        ctl.raise_startup_error()


def test_splash_failure_aborts_and_remaining_steps_still_run(qtbot, monkeypatch):
    from frontend import splash as splash_model

    def broken_step(self):
        raise RuntimeError("draw bug")

    monkeypatch.setattr(splash_model.MatrixRain, "step", broken_step)
    ctx = StartupContext()
    steps = [StartupStep("w", 90, lambda: setattr(ctx, "window", "built"))]
    ctl = SplashController(steps, min_ms=60000)
    ctl.exec()
    assert ctl.is_finished()
    assert ctl.splash().has_failed()
    assert ctx.window == "built"
    ctl.raise_startup_error()  # nothing stored
    ctl.dispose()


# -- Bug condition exploration (splash-close-and-panel-fixes, Property 1) ---
# C1 and C2. These encode the EXPECTED behaviour and fail on unfixed code.

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from frontend.splash import SplashScreen

_PBT = settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
_FRAME_FAKE_MS = 100
_SAFETY_CAP_MS = 1500  # fake ms; stops a run that ignores the close


def _fake_clock_controller(steps, min_ms, safety_cap=None):
    """Controller whose clock advances 100 ms per frame; optional safety cap."""
    now = {"ms": 0}
    ctl = SplashController(steps, min_ms=min_ms, clock=lambda: now["ms"])

    def advance():
        now["ms"] += _FRAME_FAKE_MS
        if safety_cap is not None and now["ms"] >= safety_cap:
            ctl._loop.quit()  # test-only escape so a failing run cannot hang

    ctl.frame_timer().timeout.connect(advance)
    return ctl


@given(
    min_ms=st.integers(1000, 60000),
    count=st.integers(1, 5),
    data=st.data(),
)
@_PBT
def test_c1_window_close_acts_as_skip(qtbot, min_ms, count, data):
    """Property 1 (C1): a window close of an unreleased splash is a Skip_Input.

    **Validates: Requirements 2.1**
    """
    close_at = data.draw(st.integers(0, count - 1))
    holder = {}
    record = []  # (index, visible, elapsed)

    def make(i):
        def action():
            ctl = holder["c"]
            if i == close_at:
                ctl.splash().close()
            record.append((i, ctl.splash().isVisible(), ctl.elapsed_ms()))

        return StartupStep(f"s{i}", 10 * (i + 1), action)

    ctl = _fake_clock_controller([make(i) for i in range(count)], min_ms, _SAFETY_CAP_MS)
    holder["c"] = ctl
    finished = []
    ctl.finished.connect(lambda: finished.append(ctl.elapsed_ms()))
    ctl.exec()
    last_step_elapsed = record[-1][2]
    visible_during_steps = [v for _, v, _ in record]
    ctl.dispose()
    assert len(finished) == 1
    assert finished[0] <= last_step_elapsed + 200, (finished, last_step_elapsed, min_ms)
    assert finished[0] < min_ms
    assert all(visible_during_steps), record


def _record_painted(monkeypatch):
    painted = []
    original = SplashScreen._paint_progress

    def wrapper(self, painter):
        painted.append(self._progress.value)
        return original(self, painter)

    monkeypatch.setattr(SplashScreen, "_paint_progress", wrapper)
    return painted


def _progress_steps(values, holder=None, skip_first=False):
    steps = []
    for i, value in enumerate(values):
        def action(first=(i == 0)):
            if skip_first and first:
                QTest.mouseClick(holder["c"].splash(), Qt.MouseButton.LeftButton)

        steps.append(StartupStep(f"s{i}", value, action))
    return steps


@given(
    values=st.lists(st.integers(1, 99), min_size=0, max_size=5),
    min_ms=st.integers(0, 500),
    skip=st.booleans(),
)
@_PBT
def test_c2_final_paint_is_100(qtbot, monkeypatch, values, min_ms, skip):
    """Property 1 (C2): the last painted progress value before close is 100.

    **Validates: Requirements 2.2**
    """
    with monkeypatch.context() as mp:
        painted = _record_painted(mp)
        holder = {}
        ctl = _fake_clock_controller(
            _progress_steps(values, holder, skip_first=skip and bool(values)), min_ms
        )
        holder["c"] = ctl
        ctl.exec()
        ctl.dispose()
    assert painted and painted[-1] == 100, painted


def test_c2_concrete_min_ms_zero(qtbot, monkeypatch):
    painted = _record_painted(monkeypatch)
    ctl = _fake_clock_controller(_progress_steps([15, 55, 70, 90]), 0)
    ctl.exec()
    ctl.dispose()
    assert painted[-1] == 100, painted


def test_c2_concrete_fake_clock_300(qtbot, monkeypatch):
    painted = _record_painted(monkeypatch)
    ctl = _fake_clock_controller(_progress_steps([15, 55, 70, 90]), 300)
    ctl.exec()
    ctl.dispose()
    assert painted[-1] == 100, painted


# Task 3.6: unit tests for the close, repaint and swallowed-error paths.


def test_close_of_unreleased_splash_emits_skip_and_stays_visible(qtbot):
    ctl = SplashController([], min_ms=0)
    splash = ctl.splash()
    qtbot.addWidget(splash)
    splash.show()
    skips = []
    splash.skip_requested.connect(lambda: skips.append(1))
    splash.close()
    assert skips == [1]
    assert splash.isVisible()
    splash.allow_close()
    splash.close()
    assert skips == [1]
    assert not splash.isVisible()
    ctl.dispose()


def test_dispose_closes_splash_without_skip(qtbot):
    ctl = SplashController([StartupStep("a", 50, lambda: None)], min_ms=0)
    splash = ctl.splash()
    skips = []
    splash.skip_requested.connect(lambda: skips.append(1))
    ctl.exec()
    ctl.dispose()
    assert not splash.isVisible()
    assert skips == []


def test_aborted_finish_does_not_repaint(qtbot, monkeypatch):
    calls = []
    original = SplashScreen.repaint
    monkeypatch.setattr(
        SplashScreen, "repaint", lambda self, *a: (calls.append(1), original(self, *a))
    )

    def boom():
        raise ValueError("boom")

    ctl = SplashController([StartupStep("a", 50, boom)], min_ms=0)
    with pytest.raises(ValueError):
        ctl.exec()
        ctl.raise_startup_error()
    ctl.dispose()
    assert calls == []


def test_swallowed_authentix_error_is_stored(qtbot):
    from backend.exceptions import AuthentixError

    error = AuthentixError("db gone")

    def raiser():
        raise error

    ctl = SplashController([StartupStep("a", 50, raiser)], min_ms=0)
    ctl.exec()
    ctl.dispose()
    assert ctl.swallowed_error() is error
    ctl.raise_startup_error()  # an AuthentixError is not re-raised


# -- splash-progress-smooth: time-driven bar (task 2.2) ----------------------

import random


def _manual_controller(min_ms, steps=None, step_progress=90):
    """Controller on a fake clock; frames are driven by hand, nothing sleeps."""
    now = {"ms": 0}
    steps = steps if steps is not None else [
        StartupStep("a", step_progress, lambda: None),
        StartupStep("b", step_progress, lambda: None),
    ]
    ctl = SplashController(steps, min_ms=min_ms, clock=lambda: now["ms"])
    ctl._started = True  # elapsed_ms() reads the fake clock without exec()
    ctl._start_ms = 0
    return ctl, now


def _frame(ctl, now, ms):
    now["ms"] = ms
    ctl._on_frame()
    return ctl.progress().value


def _finish_work(ctl):
    while not ctl.gate().work_done:
        ctl._run_next_step()


def test_bar_follows_elapsed_time_when_work_is_done(qtbot):
    ctl, now = _manual_controller(4000)
    _finish_work(ctl)
    assert ctl.progress().value == 0
    for pct in (0, 25, 50, 75):
        assert _frame(ctl, now, pct * 40) == pct
    assert not ctl.is_finished()
    assert _frame(ctl, now, 4000) == 100
    assert ctl.is_finished()
    ctl.dispose()


def test_bar_never_decreases_over_random_ticks(qtbot):
    rng = random.Random(1234)
    ctl, now = _manual_controller(4000)
    t = 0
    last = 0
    for i in range(60):
        t += rng.randint(0, 150)
        if i == 30:
            _finish_work(ctl)
        value = _frame(ctl, now, t)
        assert last <= value <= 100
        last = value
        if ctl.is_finished():
            break
    ctl.dispose()


def test_bar_holds_at_99_until_work_is_done(qtbot):
    ctl, now = _manual_controller(4000)
    assert _frame(ctl, now, 3999) == 99
    assert _frame(ctl, now, 10000) == 99
    assert not ctl.is_finished()
    _finish_work(ctl)
    assert ctl.progress().value == 100
    assert ctl.is_finished()
    ctl.dispose()


def test_early_finishing_work_does_not_make_the_bar_jump(qtbot):
    ctl, now = _manual_controller(4000)
    _finish_work(ctl)
    assert _frame(ctl, now, 400) == 10
    ctl.dispose()


def test_step_progress_values_do_not_drive_the_bar(qtbot):
    ctl, now = _manual_controller(4000, step_progress=90)
    ctl._run_next_step()
    ctl._run_next_step()  # both steps with progress 90 have run
    assert ctl.progress().value == 0
    assert _frame(ctl, now, 100) == 2
    ctl.dispose()


def test_skip_then_work_done_jumps_to_100(qtbot):
    ctl, now = _manual_controller(4000)
    ctl.splash().skip_requested.emit()
    assert _frame(ctl, now, 1000) == 25  # work not done: neither closed nor jumped
    assert not ctl.is_finished()
    _finish_work(ctl)
    assert ctl.progress().value == 100
    assert ctl.is_finished()
    ctl.dispose()


def test_abort_jumps_to_100(qtbot):
    ctl, now = _manual_controller(4000)
    assert _frame(ctl, now, 1000) == 25
    ctl._on_splash_failed()
    assert ctl.progress().value == 100
    assert ctl.is_finished()
    ctl.dispose()


def test_min_ms_zero_shows_no_animation(qtbot):
    ctl, now = _manual_controller(0)
    ctl._update_progress()
    assert ctl.progress().value == 99
    assert _frame(ctl, now, 500) == 99
    _finish_work(ctl)
    assert ctl.progress().value == 100
    assert ctl.is_finished()
    ctl.dispose()


def test_regression_bar_not_at_80_percent_after_half_a_second(qtbot):
    ctl, now = _manual_controller(
        4000,
        steps=[StartupStep(f"s{i}", p, lambda: None) for i, p in enumerate((15, 55, 70, 90))],
    )
    now["ms"] = 400
    _finish_work(ctl)  # every step done at t = 0.4 s
    assert _frame(ctl, now, 500) <= 15
    assert _frame(ctl, now, 2000) == 50
    assert _frame(ctl, now, 4000) == 100
    assert ctl.is_finished()
    ctl.dispose()
