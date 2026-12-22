"""Startup splash screen: Qt-free models plus the Qt widget and controller.

The Qt-free part (matrix rain, typewriter boot lines, progress and the close
rule) holds all the state, so the logic can be tested without a display. The
widget only paints that state. It uses the Splash_Colour_Set constants, never
the app palette, so the light, dark and system theme modes do not change it.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from PySide6.QtCore import (
    QElapsedTimer,
    QEventLoop,
    QObject,
    QPointF,
    QRectF,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QFontMetrics,
    QGuiApplication,
    QPainter,
    QPen,
    QRadialGradient,
)
from PySide6.QtWidgets import QApplication, QWidget

from backend.exceptions import AuthentixError
from backend.logging_setup import log_unexpected

# Splash_Colour_Set: black background and cyan blue foregrounds only (no green).
SPLASH_BACKGROUND = "#000000"
RAIN_HEAD = "#a5f3fc"
RAIN_TRAIL = "#22d3ee"
RAIN_DIM = "#0891b2"
GLOW = "#06b6d4"
TITLE = "#22d3ee"
BOOT_TEXT = "#67e8f9"
PROGRESS_FILL = "#22d3ee"
PROGRESS_BORDER = "#0891b2"
SPLASH_FOREGROUND = (
    RAIN_HEAD,
    RAIN_TRAIL,
    RAIN_DIM,
    GLOW,
    TITLE,
    BOOT_TEXT,
    PROGRESS_FILL,
    PROGRESS_BORDER,
)

FRAME_MS = 33  # about 30 frames per second
CHAR_MS = 18  # typewriter speed, milliseconds per character
GLYPHS = "0123456789ABCDEF<>/\\|#$%&*+=:;"  # ASCII only, so every font has them
BOOT_LINES = (
    "> initialising authentix core...",
    "> applying theme...",
    "> loading threat database...",
    "> starting update service...",
    "> building interface...",
    "> ready.",
)

MIN_SPEED = 0.35
MAX_SPEED = 1.0
MIN_TRAIL = 6
MAX_TRAIL = 20
_FLICKER_CHANCE = 0.05  # chance per column per frame that one glyph changes


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


class Progress:
    """Splash progress from 0 to 100 that never goes down."""

    def __init__(self) -> None:
        self.value = 0

    def advance(self, target: int) -> int:
        """Move to ``target`` (clamped to 0-100) unless that would go backwards."""
        self.value = max(self.value, _clamp(int(target), 0, 100))
        return self.value


def timed_progress(elapsed_ms: int, min_ms: int, work_done: bool) -> int:
    """Bar value 0..100 from elapsed time; capped at 99 until the work is done."""
    try:
        elapsed = max(0, int(elapsed_ms))
    except (TypeError, ValueError, OverflowError):
        elapsed = 0
    try:
        total = int(min_ms)
    except (TypeError, ValueError, OverflowError):
        total = 0
    if total <= 0:
        return 100 if work_done else 99
    value = min(100, (100 * elapsed) // total)
    return value if work_done else min(value, 99)


class SplashGate:
    """Decides when the splash may close."""

    def __init__(self, min_ms: int) -> None:
        self.min_ms = max(0, int(min_ms))
        self.work_done = False
        self.skipped = False
        self.aborted = False

    def mark_work_done(self) -> None:
        self.work_done = True

    def request_skip(self) -> None:
        self.skipped = True

    def abort(self) -> None:
        self.aborted = True

    def should_close(self, elapsed_ms: int) -> bool:
        """True when aborted, or when the work is done and skipped or time is up."""
        if self.aborted:
            return True
        return self.work_done and (self.skipped or elapsed_ms >= self.min_ms)


def reveal(lines: Sequence[str], chars: int) -> list[str]:
    """Typewriter: the visible prefix of each started line.

    ``chars`` characters are shared out line by line, so line k starts only
    after lines 0 to k-1 are fully revealed. Lines not yet started are omitted.
    """
    remaining = max(0, int(chars))
    visible: list[str] = []
    for line in lines:
        if remaining <= 0:
            break
        visible.append(line[:remaining])
        remaining -= len(line)
    return visible


@dataclass
class RainColumn:
    """One falling column of glyphs."""

    head: float  # head row; negative means above the top edge
    speed: float  # rows per frame, in [MIN_SPEED, MAX_SPEED]
    trail: int  # trail length in rows, in [MIN_TRAIL, MAX_TRAIL]
    glyphs: list[str] = field(default_factory=list)  # one glyph per row


class MatrixRain:
    """Columns of glyphs falling down a grid of ``cell_w`` x ``cell_h`` cells."""

    def __init__(
        self,
        width: int,
        height: int,
        cell_w: int,
        cell_h: int,
        rng: random.Random | None = None,
    ) -> None:
        if cell_w < 1 or cell_h < 1:
            raise ValueError("cell size must be at least 1")
        self.cell_w = int(cell_w)
        self.cell_h = int(cell_h)
        self._rng = rng if rng is not None else random.Random()
        self.width = 0
        self.height = 0
        self.rows = 0
        self.columns: list[RainColumn] = []
        self.resize(width, height)

    def resize(self, width: int, height: int) -> None:
        """Fit the grid to a new size, keeping existing columns on the left."""
        self.width = max(0, int(width))
        self.height = max(0, int(height))
        self.rows = math.ceil(self.height / self.cell_h)
        for column in self.columns:
            self._fit_glyphs(column)
        count = math.ceil(self.width / self.cell_w)
        if count < len(self.columns):
            del self.columns[count:]
        while len(self.columns) < count:
            self.columns.append(self._new_column(initial=True))

    def step(self) -> None:
        """Advance every column by one frame and wrap columns past the bottom."""
        rng = self._rng
        for index, column in enumerate(self.columns):
            column.head += column.speed
            if column.head - column.trail >= self.rows:
                self.columns[index] = self._new_column(initial=False)
                continue
            if self.rows and rng.random() < _FLICKER_CHANCE:
                column.glyphs[rng.randrange(self.rows)] = rng.choice(GLYPHS)

    def _new_column(self, *, initial: bool) -> RainColumn:
        rng = self._rng
        trail = rng.randint(MIN_TRAIL, MAX_TRAIL)
        if initial:
            # Stagger the first frame so the columns do not fall as one line.
            head = -rng.uniform(0, max(self.rows, trail))
        else:
            head = -rng.uniform(0, trail)
        return RainColumn(
            head=head,
            speed=rng.uniform(MIN_SPEED, MAX_SPEED),
            trail=trail,
            glyphs=[rng.choice(GLYPHS) for _ in range(self.rows)],
        )

    def _fit_glyphs(self, column: RainColumn) -> None:
        missing = self.rows - len(column.glyphs)
        if missing > 0:
            column.glyphs.extend(self._rng.choice(GLYPHS) for _ in range(missing))
        elif missing < 0:
            del column.glyphs[self.rows :]


# --- Qt widget and controller ---

if TYPE_CHECKING:  # imported for type hints only, to keep this module light
    from frontend.main_window import MainWindow
    from backend.services.scan_service import ScanService
    from backend.updater.update_service import UpdateService

SPLASH_MIN_MS = 4000  # Minimum_Display_Time
STARTUP_LOG_CONTEXT = "startup"
SPLASH_WIDTH = 720
SPLASH_HEIGHT = 420
TITLE_TEXT = "Authentix"
LOG_CONTEXT = "splash"

_RAIN_POINT_SIZE = 11
_TITLE_POINT_SIZE = 40
_BOOT_POINT_SIZE = 10
_TITLE_CENTRE_Y = 0.32  # fraction of the height
_MARGIN = 40
_BAR_HEIGHT = 10
_BAR_BOTTOM_GAP = 34


def _monospace(point_size: int, *, bold: bool = False) -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPointSize(point_size)
    font.setBold(bold)
    return font


class SplashScreen(QWidget):
    """Frameless 720x420 splash window that paints the splash models.

    ``skip_requested`` fires on any mouse or key press, and on a window close
    of an unreleased splash (the close is ignored; the controller closes the
    splash itself after ``allow_close()``). ``failed`` fires once
    when ``tick``, ``paintEvent`` or ``resizeEvent`` raises; the error is logged
    with the fixed context "splash" and the widget then paints only black.
    ``failed`` may be emitted from inside ``paintEvent``, so a receiver that
    closes the window should use a queued connection.
    """

    skip_requested = Signal()
    failed = Signal()

    def __init__(self, progress: Progress, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("splashScreen")
        self.setWindowFlags(
            Qt.WindowType.Window
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setWindowTitle(TITLE_TEXT)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFont(_monospace(_BOOT_POINT_SIZE))
        self._rain_font = _monospace(_RAIN_POINT_SIZE)
        self._title_font = _monospace(_TITLE_POINT_SIZE, bold=True)
        self._boot_font = _monospace(_BOOT_POINT_SIZE)

        self._progress = progress
        self._failed = False
        self._close_allowed = False
        self._boot: list[str] = []

        metrics = QFontMetrics(self._rain_font)
        cell_w = max(6, metrics.horizontalAdvance("M"))
        cell_h = max(6, metrics.height())
        self._rain = MatrixRain(SPLASH_WIDTH, SPLASH_HEIGHT, cell_w, cell_h)
        self.setFixedSize(SPLASH_WIDTH, SPLASH_HEIGHT)

    # -- public API -------------------------------------------------------

    def progress(self) -> Progress:
        return self._progress

    def rain(self) -> MatrixRain:
        return self._rain

    def has_failed(self) -> bool:
        """True once the animation or drawing code has raised."""
        return self._failed

    def boot_text(self) -> list[str]:
        """The Boot_Lines visible now (prefixes while typing)."""
        return list(self._boot)

    def title_rect(self) -> QRectF:
        """Rectangle of the "Authentix" title text, in widget coordinates."""
        metrics = QFontMetrics(self._title_font)
        w = metrics.horizontalAdvance(TITLE_TEXT)
        h = metrics.height()
        cx = self.width() / 2
        cy = self.height() * _TITLE_CENTRE_Y
        return QRectF(cx - w / 2, cy - h / 2, w, h)

    def centre_on_primary_screen(self) -> None:
        """Move to the centre of the primary screen's available area."""
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        frame = self.frameGeometry()
        frame.moveCenter(screen.availableGeometry().center())
        self.move(frame.topLeft())

    def allow_close(self) -> None:
        """Release the splash: later closes are normal closes."""
        self._close_allowed = True

    def tick(self, elapsed_ms: int) -> None:
        """Advance one animation frame and type out the boot lines."""
        if self._failed:
            return
        try:
            self._rain.step()
            self._boot = reveal(BOOT_LINES, max(0, int(elapsed_ms)) // CHAR_MS)
            self.update()
        except Exception as exc:  # noqa: BLE001 - never let the splash crash startup
            self._fail(exc)

    # -- Qt overrides -----------------------------------------------------

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        if self._failed:
            return
        try:
            self._rain.resize(self.width(), self.height())
        except Exception as exc:  # noqa: BLE001
            self._fail(exc)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        painter = QPainter(self)
        try:
            painter.fillRect(self.rect(), QColor(SPLASH_BACKGROUND))
            if not self._failed:
                try:
                    painter.save()
                    self._paint_rain(painter)
                    self._paint_glow(painter)
                    self._paint_title(painter)
                    self._paint_boot_lines(painter)
                    self._paint_progress(painter)
                    painter.restore()
                except Exception as exc:  # noqa: BLE001
                    painter.restore()
                    painter.fillRect(self.rect(), QColor(SPLASH_BACKGROUND))
                    self._fail(exc)
        finally:
            painter.end()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        event.accept()
        self.skip_requested.emit()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        event.accept()
        self.skip_requested.emit()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self._close_allowed:
            super().closeEvent(event)
            return
        event.ignore()
        self.skip_requested.emit()

    # -- painting ---------------------------------------------------------

    def _paint_rain(self, painter: QPainter) -> None:
        rain = self._rain
        painter.setFont(self._rain_font)
        head_c = QColor(RAIN_HEAD)
        trail_c = QColor(RAIN_TRAIL)
        dim_c = QColor(RAIN_DIM)
        cw, ch = rain.cell_w, rain.cell_h
        ascent = QFontMetrics(self._rain_font).ascent()
        for x_index, column in enumerate(rain.columns):
            head_row = int(column.head)
            x = x_index * cw
            for offset in range(column.trail + 1):
                row = head_row - offset
                if row < 0 or row >= rain.rows or row >= len(column.glyphs):
                    continue
                if offset == 0:
                    colour = QColor(head_c)
                elif offset <= column.trail // 3:
                    colour = QColor(trail_c)
                else:
                    colour = QColor(dim_c)
                fade = 1.0 - offset / (column.trail + 1)
                colour.setAlphaF(max(0.15, fade) * 0.75)
                painter.setPen(colour)
                painter.drawText(QPointF(x, row * ch + ascent), column.glyphs[row])

    def _paint_glow(self, painter: QPainter) -> None:
        title = self.title_rect()
        centre = title.center()
        radius = max(title.width(), title.height()) * 0.85
        gradient = QRadialGradient(centre, radius)
        inner = QColor(GLOW)
        inner.setAlphaF(0.55)
        middle = QColor(GLOW)
        middle.setAlphaF(0.18)
        outer = QColor(GLOW)
        outer.setAlphaF(0.0)
        gradient.setColorAt(0.0, inner)
        gradient.setColorAt(0.45, middle)
        gradient.setColorAt(1.0, outer)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawEllipse(centre, radius, radius * 0.6)

    def _paint_title(self, painter: QPainter) -> None:
        painter.setFont(self._title_font)
        painter.setPen(QColor(TITLE))
        rect = QRectF(0, self.title_rect().top(), self.width(), self.title_rect().height())
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, TITLE_TEXT)

    def _boot_area(self) -> QRectF:
        metrics = QFontMetrics(self._boot_font)
        line_h = metrics.lineSpacing()
        height = line_h * len(BOOT_LINES) + 12
        bottom = self.height() - _BAR_BOTTOM_GAP - _BAR_HEIGHT - 14
        return QRectF(_MARGIN, bottom - height, self.width() - 2 * _MARGIN, height)

    def _paint_boot_lines(self, painter: QPainter) -> None:
        area = self._boot_area()
        # A dark backing keeps the boot text readable over the rain.
        backing = QColor(SPLASH_BACKGROUND)
        backing.setAlphaF(0.8)
        painter.fillRect(area, backing)
        painter.setFont(self._boot_font)
        painter.setPen(QColor(BOOT_TEXT))
        metrics = QFontMetrics(self._boot_font)
        y = area.top() + 6 + metrics.ascent()
        for line in self._boot:
            # drawText with a plain string never interprets rich text.
            painter.drawText(QPointF(area.left() + 8, y), line)
            y += metrics.lineSpacing()

    def _paint_progress(self, painter: QPainter) -> None:
        top = self.height() - _BAR_BOTTOM_GAP - _BAR_HEIGHT
        outline = QRectF(_MARGIN, top, self.width() - 2 * _MARGIN, _BAR_HEIGHT)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(SPLASH_BACKGROUND))
        painter.drawRect(outline)
        value = max(0, min(100, int(self._progress.value)))
        if value > 0:
            inner = outline.adjusted(2, 2, -2, -2)
            inner.setWidth(inner.width() * value / 100)
            painter.setBrush(QColor(PROGRESS_FILL))
            painter.drawRect(inner)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor(PROGRESS_BORDER), 1))
        painter.drawRect(outline)

    # -- errors -----------------------------------------------------------

    def _fail(self, exc: BaseException) -> None:
        if self._failed:
            return
        self._failed = True
        log_unexpected(exc, context=LOG_CONTEXT)
        self.failed.emit()


# -- startup controller -----------------------------------------------------


@dataclass
class StartupStep:
    """One piece of Startup_Work run while the splash is visible."""

    label: str  # fixed constant, used as the log context
    progress: int  # Splash_Progress_Bar value after the step, 0-100
    action: Callable[[], None]


@dataclass
class StartupContext:
    """Objects built by the startup steps, read by ``application.run``."""

    service: ScanService | None = None
    update_service: UpdateService | None = None
    window: MainWindow | None = None


def _default_clock() -> Callable[[], int]:
    timer = QElapsedTimer()
    timer.start()
    return timer.elapsed


class SplashController(QObject):
    """Runs the startup steps one per event-loop pass while the splash animates.

    ``exec()`` shows the splash and runs a nested ``QEventLoop`` until the
    :class:`SplashGate` allows closing. Each step runs in its own zero-delay
    timer callback, so paint, timer and input events are handled between
    steps. ``finished`` is emitted exactly once.
    """

    finished = Signal()

    def __init__(
        self,
        steps: list[StartupStep],
        min_ms: int = SPLASH_MIN_MS,
        clock: Callable[[], int] | None = None,
    ) -> None:
        super().__init__()
        self._steps = list(steps)
        self._index = 0
        self._clock = clock if clock is not None else _default_clock()
        self._start_ms = 0
        self._started = False
        self._finished = False
        self._disposed = False
        self._error: BaseException | None = None
        self._swallowed: AuthentixError | None = None

        self._progress = Progress()
        self._gate = SplashGate(min_ms)
        self._loop = QEventLoop(self)

        self._splash: SplashScreen | None = SplashScreen(self._progress)
        self._splash.skip_requested.connect(self._on_skip)
        # ``failed`` can fire inside paintEvent: never close during a paint.
        self._splash.failed.connect(
            self._on_splash_failed, Qt.ConnectionType.QueuedConnection
        )

        self._frame_timer = QTimer(self)
        self._frame_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._frame_timer.setInterval(FRAME_MS)
        self._frame_timer.timeout.connect(self._on_frame)

        self._step_timer = QTimer(self)
        self._step_timer.setSingleShot(True)
        self._step_timer.setInterval(0)
        self._step_timer.timeout.connect(self._run_next_step)

    # -- public API -------------------------------------------------------

    def exec(self) -> None:
        """Show the splash, run every step and return when the splash is done."""
        if self._started or self._disposed:
            return
        self._started = True
        splash = self._splash
        self._start_ms = int(self._clock())
        self._update_progress()
        if splash is not None:
            splash.show()
            splash.centre_on_primary_screen()
            splash.raise_()
            splash.activateWindow()
            splash.setFocus()
            splash.tick(0)
        # Paint the first frame before step 1 runs.
        QApplication.processEvents()
        if not self._finished:
            self._frame_timer.start()
            self._step_timer.start()
            self._loop.exec()
        # The splash may finish early (a drawing failure aborts the gate).
        # Any steps left then run back to back without the splash.
        self._run_remaining_steps()

    def is_finished(self) -> bool:
        return self._finished

    def splash(self) -> SplashScreen | None:
        return self._splash

    def progress(self) -> Progress:
        return self._progress

    def gate(self) -> SplashGate:
        return self._gate

    def elapsed_ms(self) -> int:
        """Milliseconds since the splash was shown (0 before ``exec``)."""
        if not self._started:
            return 0
        return max(0, int(self._clock()) - self._start_ms)

    def frame_timer(self) -> QTimer:
        return self._frame_timer

    def startup_error(self) -> BaseException | None:
        return self._error

    def dispose(self) -> None:
        """Stop the timers and close and delete the splash. Safe to call twice."""
        if self._disposed:
            return
        self._disposed = True
        self._frame_timer.stop()
        self._step_timer.stop()
        if self._loop.isRunning():
            self._loop.quit()
        splash = self._splash
        self._splash = None
        if splash is not None:
            for signal, slot in (
                (splash.skip_requested, self._on_skip),
                (splash.failed, self._on_splash_failed),
            ):
                try:
                    signal.disconnect(slot)
                except (RuntimeError, TypeError):
                    pass
            splash.allow_close()
            splash.close()
            splash.deleteLater()

    def raise_startup_error(self) -> None:
        """Re-raise a non-Authentix exception from a startup step, if any."""
        if self._error is not None:
            raise self._error

    def swallowed_error(self) -> AuthentixError | None:
        """The last AuthentixError that escaped a step and was logged."""
        return self._swallowed

    # -- steps ------------------------------------------------------------

    def _run_step(self, step: StartupStep) -> bool:
        """Run one step. Returns False when startup must stop."""
        try:
            step.action()
        except AuthentixError as exc:
            # Steps handle expected errors themselves; log any that escape.
            log_unexpected(exc, context=STARTUP_LOG_CONTEXT)
            self._swallowed = exc
        except Exception as exc:  # noqa: BLE001 - stored and re-raised by run()
            self._error = exc
            return False
        # step.progress is not used for display: the bar follows elapsed time.
        return True

    def _update_progress(self) -> None:
        """Move the bar to the time-based value (capped at 99 until work is done)."""
        self._progress.advance(
            timed_progress(
                self.elapsed_ms(), self._gate.min_ms, self._gate.work_done
            )
        )

    def _run_next_step(self) -> None:
        if self._disposed or self._error is not None:
            return
        if self._index >= len(self._steps):
            self._work_done()
            return
        step = self._steps[self._index]
        self._index += 1
        if not self._run_step(step):
            self._gate.abort()
            self._finish()
            return
        if self._splash is not None:
            self._splash.update()
        if self._index < len(self._steps):
            self._step_timer.start()
        else:
            self._work_done()

    def _run_remaining_steps(self) -> None:
        while self._error is None and self._index < len(self._steps):
            step = self._steps[self._index]
            self._index += 1
            if not self._run_step(step):
                break
        if self._error is None:
            self._gate.mark_work_done()
        self._finish()

    def _work_done(self) -> None:
        self._gate.mark_work_done()
        self._update_progress()
        self._check_close()

    # -- events -----------------------------------------------------------

    def _on_frame(self) -> None:
        self._update_progress()
        splash = self._splash
        if splash is not None:
            splash.tick(self.elapsed_ms())
            if splash.has_failed():
                self._gate.abort()
        self._check_close()

    def _on_skip(self) -> None:
        if self._finished:
            return
        self._gate.request_skip()
        self._check_close()

    def _on_splash_failed(self) -> None:
        if self._finished:
            return
        self._gate.abort()
        self._check_close()

    def _check_close(self) -> None:
        if not self._finished and self._gate.should_close(self.elapsed_ms()):
            self._finish()

    def _finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        self._progress.advance(100)
        self._frame_timer.stop()
        self._step_timer.stop()
        splash = self._splash
        if splash is not None:
            splash.allow_close()
            if not self._gate.aborted and not splash.has_failed() and splash.isVisible():
                splash.repaint()  # paint 100 now; the loop quits next
        self.finished.emit()
        if self._loop.isRunning():
            self._loop.quit()
