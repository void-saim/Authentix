"""Tests for the Qt-free splash progress logic (timed_progress, Progress)."""

from __future__ import annotations

import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from frontend.splash import Progress, timed_progress

MIN_MS = 4000


@pytest.mark.parametrize(
    ("elapsed", "expected"),
    [(0, 0), (1000, 25), (2000, 50), (3000, 75), (4000, 100)],
)
def test_example_values_when_work_done(elapsed: int, expected: int) -> None:
    assert timed_progress(elapsed, MIN_MS, True) == expected


@pytest.mark.parametrize(
    ("elapsed", "expected"),
    [(0, 0), (1000, 25), (2000, 50), (3000, 75), (4000, 99), (9000, 99)],
)
def test_cap_at_99_until_work_done(elapsed: int, expected: int) -> None:
    assert timed_progress(elapsed, MIN_MS, False) == expected


def test_beyond_min_time_stays_at_100_when_done() -> None:
    assert timed_progress(10_000, MIN_MS, True) == 100


@pytest.mark.parametrize("min_ms", [0, -1, -4000])
def test_non_positive_min_ms(min_ms: int) -> None:
    assert timed_progress(500, min_ms, True) == 100
    assert timed_progress(500, min_ms, False) == 99


@pytest.mark.parametrize("elapsed", [-1, -10_000, None, "abc", float("nan"), float("inf")])
@pytest.mark.parametrize("min_ms", [MIN_MS, 0, None, "x", float("nan"), float("inf")])
@pytest.mark.parametrize("work_done", [True, False])
def test_odd_inputs_never_raise(elapsed, min_ms, work_done) -> None:
    value = timed_progress(elapsed, min_ms, work_done)
    assert isinstance(value, int)
    assert 0 <= value <= 100
    if not work_done:
        assert value <= 99


def test_negative_elapsed_is_treated_as_zero() -> None:
    assert timed_progress(-500, MIN_MS, True) == 0


# Feature: splash-progress-smooth, Properties 1 and 2
# **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 2.1, 2.2, 4.1, 4.3**
@settings(max_examples=200)
@given(
    a=st.integers(min_value=0, max_value=100_000),
    b=st.integers(min_value=0, max_value=100_000),
    min_ms=st.integers(min_value=1, max_value=60_000),
    work_done=st.booleans(),
)
def test_property_range_monotonic_and_cap(a: int, b: int, min_ms: int, work_done: bool) -> None:
    low, high = sorted((a, b))
    v_low = timed_progress(low, min_ms, work_done)
    v_high = timed_progress(high, min_ms, work_done)
    assert 0 <= v_low <= v_high <= 100
    if work_done:
        assert v_high == min(100, (100 * high) // min_ms)
    else:
        assert v_high <= 99
        assert v_low != 100 and v_high != 100


# Feature: splash-progress-smooth, Property 3
# **Validates: Requirements 1.5, 2.4**
@pytest.mark.parametrize("seed", range(20))
def test_displayed_value_never_decreases(seed: int) -> None:
    rng = random.Random(seed)
    min_ms = rng.choice([1, 500, 4000, 10_000])
    progress = Progress()
    now = 0
    flip_at = rng.randrange(0, 60)
    previous = 0
    for tick in range(60):
        now += rng.randrange(0, 200)
        work_done = tick >= flip_at
        shown = progress.advance(timed_progress(now, min_ms, work_done))
        assert previous <= shown <= 100
        previous = shown
