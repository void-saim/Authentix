"""Flat risk bar: animated fill, level ticks, score readout and severity pill.

Colour is never the only signal: the readout shows the number and the pill
always shows the level word.
"""

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

from backend.core.report import level_for
from frontend import themes as theme
from frontend.themes import LEVEL_KEYS

_RADIUS = 6
MIN_FILL = 12
TICKS = (30, 70)
ANIMATION_MS = 450
NO_RESULT_PILL = "NO RESULT"
READOUT_POINT_SIZE = 14
TICK_POINT_SIZE = 7

_ROW_HEIGHT = 30
_TRACK_TOP = 36
_TRACK_HEIGHT = 14
_LABEL_HEIGHT = 14
_PILL_HEIGHT = 24
_MIN_HEIGHT = _TRACK_TOP + _TRACK_HEIGHT + 2 + _LABEL_HEIGHT + 2


def fill_width(score: int, inner_width: float) -> float:
    """Width of the level segment: max(MIN_FILL, inner*score/100), capped at inner_width; 0 if inner_width <= 0."""
    if inner_width <= 0:
        return 0.0
    score = max(0, min(100, int(score)))
    return float(min(inner_width, max(MIN_FILL, inner_width * score / 100)))


def pill_text_colour(level: str, palette: dict | None = None) -> str:
    """Return the text colour with the best contrast on the level's pill fill."""
    p = theme.current_palette() if palette is None else palette
    fill = theme.level_colour(level, p)
    candidates = ("#000000", "#ffffff", p["accent_text"], p["card"])
    return max(candidates, key=lambda c: theme.contrast_ratio(c, fill))


class RiskBar(QWidget):
    """Paints a 0-100 track, level ticks, a "78 / 100" readout and a severity pill."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score = 0
        self._level = ""
        self._fraction = 0.0
        self._animation = QPropertyAnimation(self, b"fillFraction", self)
        self._animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.setMinimumHeight(_MIN_HEIGHT)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.clear()

    # -- fill fraction property ------------------------------------
    def _get_fraction(self) -> float:
        return self._fraction

    def _set_fraction(self, value: float) -> None:
        self._fraction = max(0.0, min(1.0, float(value)))
        self.update()

    fillFraction = Property(float, _get_fraction, _set_fraction)  # noqa: N815 - Qt property

    def fill_fraction(self) -> float:
        """Current (possibly mid-animation) fill fraction, 0.0 to 1.0."""
        return self._fraction

    def animation_running(self) -> bool:
        """True while the fill animation is running."""
        return self._animation.state() == QPropertyAnimation.State.Running

    def _animate_to(self, target: float) -> None:
        self._animation.stop()
        duration = theme.animation_duration(ANIMATION_MS)
        if duration <= 0:
            self._set_fraction(target)
            return
        self._animation.setDuration(duration)
        self._animation.setStartValue(self._fraction)
        self._animation.setEndValue(float(target))
        self._animation.start()

    # -- public API -------------------------------------------------
    def set_report(self, score: int, level: str) -> None:
        """Show a score and the level text supplied by the report."""
        if level not in LEVEL_KEYS:
            raise ValueError("unknown level")
        if level_for(max(0, min(100, int(score)))) != level:
            raise ValueError("level does not match score")
        self._score = max(0, min(100, int(score)))
        self._level = level
        self._update_accessibility()
        self._animate_to(self._score / 100)
        self.update()

    def clear(self) -> None:
        """Reset to the empty state."""
        self._animation.stop()
        self._score = 0
        self._level = ""
        self._fraction = 0.0
        self._update_accessibility()
        self.update()

    def score(self) -> int:
        """Current score (0 when cleared)."""
        return self._score

    def level_text(self) -> str:
        """Label text, e.g. "Dangerous - 75/100"; "No result" when cleared."""
        if not self._level:
            return "No result"
        return f"{self._level} - {self._score}/100"

    def pill_text(self) -> str:
        """Severity pill text: SAFE, SUSPICIOUS, DANGEROUS or NO RESULT."""
        return self._level.upper() if self._level else NO_RESULT_PILL

    def readout_text(self) -> str:
        """Large score readout, e.g. "78 / 100"."""
        return f"{self._score} / 100" if self._level else "-- / 100"

    def tick_positions(self) -> tuple[float, float]:
        """X of the 30 and 70 ticks in widget coordinates."""
        track = self._track_rect()
        return tuple(track.left() + track.width() * t / 100 for t in TICKS)

    def refresh_theme(self) -> None:
        """Repaint using the active palette."""
        self.update()

    def _update_accessibility(self) -> None:
        self.setAccessibleName("Risk level")
        self.setAccessibleDescription(self.level_text())

    # -- painting ---------------------------------------------------
    def _track_rect(self) -> QRectF:
        return QRectF(0.5, _TRACK_TOP + 0.5, self.width() - 1, _TRACK_HEIGHT - 1)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        p = theme.current_palette()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        track = self._track_rect()

        # Track.
        painter.setPen(QPen(QColor(p["border"]), 1))
        painter.setBrush(QColor(p["input"]))
        painter.drawRoundedRect(track, _RADIUS, _RADIUS)

        # Fill: level colour, at least MIN_FILL wide once a result exists.
        if self._level:
            width = fill_width(self._fraction * 100, track.width())
            if width > 0:
                fill = QRectF(track)
                fill.setWidth(width)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(theme.level_colour(self._level, p)))
                painter.drawRoundedRect(fill, _RADIUS, _RADIUS)

        # Ticks and their labels.
        tick_font = theme.mono_font()
        tick_font.setPointSize(TICK_POINT_SIZE)
        painter.setFont(tick_font)
        for value, x in zip(TICKS, self.tick_positions()):
            painter.setPen(QPen(QColor(p["muted"]), 1))
            painter.drawLine(
                int(round(x)), int(track.top()), int(round(x)), int(track.bottom())
            )
            label = QRectF(x - 14, track.bottom() + 2, 28, _LABEL_HEIGHT)
            painter.drawText(label, Qt.AlignmentFlag.AlignCenter, str(value))

        # Readout (left).
        readout_font = theme.mono_font()
        readout_font.setPointSize(READOUT_POINT_SIZE)
        readout_font.setBold(True)
        painter.setFont(readout_font)
        painter.setPen(QColor(p["text"]))
        painter.drawText(
            QRectF(0, 0, self.width() / 2, _ROW_HEIGHT),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            self.readout_text(),
        )

        # Severity pill (right).
        pill_font = QFont(self.font())
        pill_font.setBold(True)
        pill_font.setPointSize(9)
        painter.setFont(pill_font)
        text = self.pill_text()
        pill_w = painter.fontMetrics().horizontalAdvance(text) + 20
        pill = QRectF(
            self.width() - pill_w - 0.5, (_ROW_HEIGHT - _PILL_HEIGHT) / 2 + 0.5,
            pill_w, _PILL_HEIGHT,
        )
        if self._level:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.level_colour(self._level, p)))
            painter.drawRoundedRect(pill, _RADIUS, _RADIUS)
            painter.setPen(QColor(pill_text_colour(self._level, p)))
        else:
            painter.setPen(QPen(QColor(p["border"]), 1))
            painter.setBrush(QColor(p["card"]))
            painter.drawRoundedRect(pill, _RADIUS, _RADIUS)
            painter.setPen(QColor(p["muted"]))
        painter.drawText(pill, Qt.AlignmentFlag.AlignCenter, text)
        painter.end()
