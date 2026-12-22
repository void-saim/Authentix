"""Result panel with empty, loading, result, and error states."""

import math

from PySide6.QtCore import Property, QPropertyAnimation, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPainter, QPainterPath
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedLayout,
    QVBoxLayout,
    QWidget,
)

from backend.core.report import RiskReport
from frontend import themes as theme
from frontend.widgets.risk_bar import RiskBar

EMPTY_TEXT = "No scan yet. Choose a tool and run an analysis."
LOADING_TEXT = "Analyzing..."
NO_SIGNALS_TEXT = "No scam signals were found. This is an estimate, not proof."
STRIP_WIDTH = 8
# Mirror QFrame#panel (border: 1px; border-radius: 6px) in frontend/themes.py.
PANEL_BORDER = 1
PANEL_RADIUS = 6

_EMPTY, _LOADING, _RESULT, _ERROR = 0, 1, 2, 3
_STATE_NAMES = {_EMPTY: "empty", _LOADING: "loading", _RESULT: "result", _ERROR: "error"}


def score_text(score: int) -> str:
    """Return the Score_Label text for a score."""
    return f"Risk score: {score}/100"


def reasons_text(reasons: list[str]) -> str:
    """Return one bulleted line per reason, or NO_SIGNALS_TEXT when there are none."""
    if not reasons:
        return NO_SIGNALS_TEXT
    return "\n".join(f"\u2022 {r}" for r in reasons)


def reason_rows(reasons: list[str], impacts: list[int | None] | None = None) -> str:
    """Like reasons_text, appending " (+N pts)" to reasons with a known impact."""
    if not reasons:
        return NO_SIGNALS_TEXT
    rows = []
    for index, reason in enumerate(reasons):
        impact = impacts[index] if impacts and index < len(impacts) else None
        suffix = f" (+{impact} pts)" if impact is not None else ""
        rows.append(f"\u2022 {reason}{suffix}")
    return "\n".join(rows)


ONLINE_PILL_TEXT = "\u25cf Online (GSB + ML)"
OFFLINE_PILL_TEXT = "\u25cf Offline (Local ML)"
OFFLINE_BADGE_TEXT = "Offline Mode (Local ML + Heuristics)"
XAI_HEADING = "Why this score"
QUICK_MARK_STATUSES = ("Safe", "Suspicious", "Dangerous")


def signal_line(title: str, points: int) -> str:
    """One XAI line: signed points then title, e.g. "+85 Lookalike match"."""
    return f"{int(points):+d} {title}"


def signal_lines(signals) -> list[str]:
    """One signed-points line per SignalFactor, in order."""
    return [
        signal_line(str(getattr(s, "title", "")), int(getattr(s, "points", 0) or 0))
        for s in (signals or ())
    ]


def engine_pill_text(engine_mode: str | None) -> str:
    """Engine_Pill text: online maps to GSB + ML, anything else to Local ML."""
    return ONLINE_PILL_TEXT if engine_mode == "online" else OFFLINE_PILL_TEXT


def shows_offline_badge(offline_reason: str | None) -> bool:
    """The extra offline badge appears only when GSB could not be reached."""
    return offline_reason == "gsb_unreachable"


def latency_text(scan_ms) -> str:
    """Scan latency line, or "" when the latency is unknown or invalid."""
    if isinstance(scan_ms, bool) or not isinstance(scan_ms, (int, float)):
        return ""
    if not math.isfinite(scan_ms) or scan_ms < 0:
        return ""
    return f"Scan time: {scan_ms:.1f} ms"


def _plain_label(text: str = "", name: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
    if name:
        label.setObjectName(name)
    return label


class LevelStrip(QWidget):
    """Solid vertical strip painted in the colour of the current level."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("levelStrip")
        self.setFixedWidth(STRIP_WIDTH)
        self._level: str | None = None

    def set_level(self, level: str | None) -> None:
        self._level = level
        self.update()

    def level(self) -> str | None:
        return self._level

    def colour(self) -> str | None:
        """Return the level colour from the active palette, or None without a level."""
        if self._level is None:
            return None
        return theme.level_colour(self._level)

    def paintEvent(self, event) -> None:  # noqa: N802 (Qt override)
        colour = self.colour()
        if colour is None:
            return
        painter = QPainter(self)
        parent = self.parentWidget()
        if parent is None:
            painter.fillRect(self.rect(), QColor(colour))
        else:
            inner = (
                QRectF(parent.rect())
                .adjusted(PANEL_BORDER, PANEL_BORDER, -PANEL_BORDER, -PANEL_BORDER)
                .translated(-self.x(), -self.y())
            )
            radius = PANEL_RADIUS - PANEL_BORDER
            shape = QPainterPath()
            shape.addRoundedRect(inner, radius, radius)
            box = QPainterPath()
            box.addRect(QRectF(self.rect()))
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.fillPath(shape.intersected(box), QColor(colour))
        painter.end()


def summary_text(report: RiskReport) -> str:
    """Plain-text summary of a report: level, score, mode, reasons. Never the scanned input."""
    lines = [f"Level: {report.level}", score_text(report.score)]
    if report.mode:
        lines.append(f"Mode: {report.mode}")
    lines.append("Reasons:")
    if not report.reasons:
        lines.append(NO_SIGNALS_TEXT)
    else:
        impacts = report.impacts
        for index, reason in enumerate(report.reasons):
            impact = impacts[index] if index < len(impacts) else None
            suffix = f" (+{impact} pts)" if isinstance(impact, int) else ""
            lines.append(f"- {reason}{suffix}")
    if report.checks:
        lines.append("Online checks:")
        for name, status in report.checks:
            lines.append(f"  {name}: {status}")
    return "\n".join(lines)


class LoadingIndicator(QWidget):
    """Indeterminate bar: a segment sweeps across; static when motion is off."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("loadingIndicator")
        self.setFixedHeight(6)
        self._phase = 0.0
        self._anim = QPropertyAnimation(self, b"phase", self)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setLoopCount(-1)

    def get_phase(self) -> float:
        return self._phase

    def set_phase(self, value: float) -> None:
        self._phase = float(value)
        self.update()

    phase = Property(float, get_phase, set_phase)

    def start(self) -> None:
        """Start sweeping, unless reduced motion is on (then stay static)."""
        duration = theme.animation_duration(1200)
        if duration <= 0:
            self._anim.stop()
            self.set_phase(0.0)
            return
        self._anim.setDuration(duration)
        if self._anim.state() != QPropertyAnimation.State.Running:
            self._anim.start()

    def stop(self) -> None:
        self._anim.stop()
        self.set_phase(0.0)

    def is_animating(self) -> bool:
        return self._anim.state() == QPropertyAnimation.State.Running

    def paintEvent(self, event) -> None:  # noqa: N802 (Qt override)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.current_palette()
        track = QColor(pal["border"])
        fill = QColor(pal["accent"])
        r = self.height() / 2
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(track)
        painter.drawRoundedRect(QRectF(self.rect()), r, r)
        seg = max(self.width() * 0.3, 12.0)
        x = (self.width() + seg) * self._phase - seg
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(self.rect()), r, r)
        painter.setClipPath(clip)
        painter.setBrush(fill)
        painter.drawRoundedRect(QRectF(x, 0, seg, self.height()), r, r)
        painter.end()


class ResultPanel(QFrame):
    """Shows the outcome of a scan; reason text is always rendered as plain text."""

    dismissed = Signal()
    # "Safe" | "Suspicious" | "Dangerous"; the main window saves the mark and re-scans.
    quick_mark_requested = Signal(str)
    model_metrics_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("panel")
        self.setMinimumSize(320, 160)
        self._reasons: list[str] = []
        self._level_colour = ""
        self._summary = ""

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self._strip = LevelStrip()
        policy = self._strip.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self._strip.setSizePolicy(policy)
        outer.addWidget(self._strip)
        container = QWidget()
        outer.addWidget(container, 1)

        # Margins live on a wrapper layout: QStackedLayout ignores its own.
        wrap = QVBoxLayout(container)
        wrap.setContentsMargins(12, 8, 12, 8)
        self._stack = QStackedLayout()
        wrap.addLayout(self._stack)

        self._empty_label = _plain_label(EMPTY_TEXT, "mutedLabel")
        self._stack.addWidget(self._empty_label)

        loading = QWidget()
        lay = QVBoxLayout(loading)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(_plain_label(LOADING_TEXT))
        self._loading_indicator = LoadingIndicator()
        lay.addWidget(self._loading_indicator)
        lay.addStretch(1)
        self._stack.addWidget(loading)

        result = QWidget()
        lay = QVBoxLayout(result)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self._level_label = _plain_label("", "levelLabel")
        self._score_label = _plain_label()
        self._risk_bar = RiskBar()
        self._mode_label = _plain_label("", "modeLabel")
        self._mode_label.setProperty("variant", "off")
        self._mode_label.setSizePolicy(
            QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred
        )
        self._mode_label.setWordWrap(False)
        self._mode_label.hide()

        self._reasons_scroll = QScrollArea()
        self._reasons_scroll.setObjectName("reasonsScroll")
        self._reasons_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._reasons_scroll.setWidgetResizable(True)
        self._reasons_scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self._reasons_scroll.setAccessibleName("Reasons")
        self._reasons_scroll.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._reasons_body = QWidget()
        self._reasons_body.setObjectName("reasonsBody")
        self._rows_layout = QVBoxLayout(self._reasons_body)
        self._rows_layout.setContentsMargins(0, 0, 0, 0)
        self._rows_layout.setSpacing(6)
        self._rows_layout.addStretch(1)
        self._reasons_scroll.setWidget(self._reasons_body)
        self._row_widgets: list[QWidget] = []
        self._row_data: list[tuple[str, str | None]] = []
        self._no_reasons: QLabel | None = None

        self._checks_box = QWidget()
        self._checks_box.setObjectName("checksBox")
        self._checks_layout = QVBoxLayout(self._checks_box)
        self._checks_layout.setContentsMargins(0, 0, 0, 0)
        self._checks_layout.setSpacing(2)
        self._checks_heading = _plain_label("Online checks", "fieldLabel")
        self._checks_layout.addWidget(self._checks_heading)
        self._check_widgets: list[QLabel] = []
        self._check_data: list[tuple[str, str]] = []
        self._checks_box.hide()

        self._build_url_controls()

        for w in (self._level_label, self._score_label, self._risk_bar):
            lay.addWidget(w)
        lay.addWidget(self._mode_label, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(self._engine_row)
        # The checks sit inside the scroll area so a short panel scrolls them
        # instead of squeezing the rows into overlap.
        self._rows_layout.insertWidget(0, self._checks_box)
        # Reason rows are inserted between the checks box and the XAI box.
        self._rows_layout.insertWidget(1, self._xai_box)
        self._reasons_scroll.setMinimumHeight(72)
        lay.addWidget(self._reasons_scroll, 1)
        self._copy_button = QPushButton("Copy Summary")
        self._copy_button.setObjectName("copySummaryButton")
        self._copy_button.clicked.connect(self.copy_summary)
        lay.addWidget(self._copy_button, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(self._mark_row)
        self._stack.addWidget(result)

        error = QWidget()
        lay = QVBoxLayout(error)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self._error_title = _plain_label("Could not complete the scan", "errorTitle")
        lay.addWidget(self._error_title)
        self._error_label = _plain_label("", "errorLabel")
        self._error_label.setAccessibleName("Error")
        lay.addWidget(self._error_label)
        self._dismiss_button = QPushButton("Dismiss")
        self._dismiss_button.setObjectName("ghostButton")
        self._dismiss_button.clicked.connect(self._dismiss)
        lay.addWidget(self._dismiss_button, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addStretch(1)
        self._stack.addWidget(error)

        self.show_empty()

    def _build_url_controls(self) -> None:
        """Engine_Pill row, XAI breakdown and quick-mark row; hidden until a URL result."""
        self._engine_row = QWidget()
        self._engine_row.setObjectName("engineRow")
        h = QHBoxLayout(self._engine_row)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(8)
        self._engine_pill = _plain_label("", "enginePill")
        self._engine_pill.setWordWrap(False)
        self._engine_pill.setAccessibleName("Engine mode")
        self._offline_badge = _plain_label(OFFLINE_BADGE_TEXT, "offlineBadge")
        self._offline_badge.setWordWrap(False)
        self._latency_label = _plain_label("", "latencyLabel")
        self._latency_label.setWordWrap(False)
        for w in (self._engine_pill, self._offline_badge, self._latency_label):
            w.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
            h.addWidget(w, 0, Qt.AlignmentFlag.AlignVCenter)
        h.addStretch(1)

        self._xai_box = QWidget()
        self._xai_box.setObjectName("xaiBox")
        self._xai_layout = QVBoxLayout(self._xai_box)
        self._xai_layout.setContentsMargins(0, 4, 0, 0)
        self._xai_layout.setSpacing(2)
        self._xai_layout.addWidget(_plain_label(XAI_HEADING, "xaiHeading"))
        self._xai_widgets: list[QLabel] = []
        self._xai_data: list[str] = []

        self._mark_row = QWidget()
        self._mark_row.setObjectName("quickMarkRow")
        h = QHBoxLayout(self._mark_row)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(6)
        mark_label = _plain_label("Mark this website:", "quickMarkLabel")
        mark_label.setWordWrap(False)
        h.addWidget(mark_label, 0)
        self._mark_buttons: dict[str, QPushButton] = {}
        for status in QUICK_MARK_STATUSES:
            button = QPushButton(status)
            button.setObjectName(f"quickMark{status}")
            button.setAccessibleName(f"Mark website as {status}")
            button.clicked.connect(
                lambda _checked=False, s=status: self.quick_mark_requested.emit(s)
            )
            h.addWidget(button, 0)
            self._mark_buttons[status] = button
        h.addStretch(1)
        self._metrics_button = QPushButton("Model Metrics")
        self._metrics_button.setObjectName("modelMetricsButton")
        self._metrics_button.setAccessibleName("Model Metrics")
        self._metrics_button.clicked.connect(self.model_metrics_requested.emit)
        h.addWidget(self._metrics_button, 0)

        self._sync_url_controls(None)

    def _clear_xai(self) -> None:
        for w in self._xai_widgets:
            self._xai_layout.removeWidget(w)
            w.setParent(None)
            w.deleteLater()
        self._xai_widgets = []
        self._xai_data = []

    def _sync_url_controls(self, report: RiskReport | None) -> None:
        """Show the XAI view for URL results (signals set); hide it otherwise."""
        self._clear_xai()
        signals = report.signals if report is not None else None
        is_url = signals is not None
        if is_url:
            self._engine_pill.setText(engine_pill_text(report.engine_mode))
            variant = "on" if report.engine_mode == "online" else "off"
            self._engine_pill.setProperty("variant", variant)
            style = self._engine_pill.style()
            style.unpolish(self._engine_pill)
            style.polish(self._engine_pill)
            self._offline_badge.setVisible(
                shows_offline_badge(getattr(report, "offline_reason", None))
            )
            latency = latency_text(report.scan_ms)
            self._latency_label.setText(latency)
            self._latency_label.setVisible(bool(latency))
            flags = (
                Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )
            for line in signal_lines(signals):
                label = _plain_label(line, "xaiLine")
                label.setTextInteractionFlags(flags)
                self._xai_layout.addWidget(label)
                self._xai_widgets.append(label)
                self._xai_data.append(line)
        else:
            self._engine_pill.setText("")
            self._latency_label.setText("")
        self._engine_row.setVisible(is_url)
        self._xai_box.setVisible(is_url and bool(self._xai_data))
        self._mark_row.setVisible(is_url)

    def url_controls_visible(self) -> bool:
        """True while the Engine_Pill and quick-mark buttons are shown."""
        return not self._engine_row.isHidden() and not self._mark_row.isHidden()

    def engine_text(self) -> str:
        """Engine_Pill text, or "" when no URL result is shown."""
        return self._engine_pill.text() if self.url_controls_visible() else ""

    def offline_badge_visible(self) -> bool:
        """True when the "Offline Mode (Local ML + Heuristics)" badge is shown."""
        return self.url_controls_visible() and not self._offline_badge.isHidden()

    def latency_label_text(self) -> str:
        """Scan latency text, or "" when not shown."""
        return self._latency_label.text() if self.url_controls_visible() else ""

    def xai_lines(self) -> list[str]:
        """Signed-points XAI lines currently shown, in order."""
        return list(self._xai_data)

    def state(self) -> str:
        """Return "empty", "loading", "result", or "error"."""
        return _STATE_NAMES[self._stack.currentIndex()]

    def mode_text(self) -> str:
        """Text of the mode line, or "" when no mode is shown."""
        return self._mode_label.text()

    def _clear_mode(self) -> None:
        self._mode_label.setText("")
        self._mode_label.hide()

    def reason_rows(self) -> list[tuple[str, str | None]]:
        """Return [(reason, impact_text or None)] for the rows currently shown."""
        return list(self._row_data)

    def reasons_text(self) -> str:
        """Plain text of the shown reasons (bullets, "(+N pts)" suffix), or NO_SIGNALS_TEXT."""
        if not self._row_data:
            return NO_SIGNALS_TEXT
        return "\n".join(
            f"\u2022 {r}" + (f" ({tag})" if tag else "") for r, tag in self._row_data
        )

    def _clear_rows(self) -> None:
        for w in self._row_widgets:
            self._rows_layout.removeWidget(w)
            w.setParent(None)
            w.deleteLater()
        self._row_widgets = []
        self._row_data = []
        self._no_reasons = None

    def _build_rows(self, reasons: list[str], impacts: list[int | None]) -> None:
        self._clear_rows()
        flags = (
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        if not reasons:
            label = _plain_label(NO_SIGNALS_TEXT, "noReasons")
            label.setTextInteractionFlags(flags)
            self._rows_layout.insertWidget(1, label)
            self._row_widgets.append(label)
            self._no_reasons = label
            return
        for index, reason in enumerate(reasons):
            impact = impacts[index] if index < len(impacts) else None
            tag_text = f"+{impact} pts" if isinstance(impact, int) else None
            row = QWidget()
            row.setObjectName("reasonRow")
            h = QHBoxLayout(row)
            h.setContentsMargins(0, 0, 0, 0)
            h.setSpacing(8)
            text = _plain_label(reason)
            text.setTextInteractionFlags(flags)
            h.addWidget(text, 1)
            tag = QLabel(tag_text or "")
            tag.setObjectName("impactTag")
            tag.setTextFormat(Qt.TextFormat.PlainText)
            tag.setFont(theme.mono_font())
            tag.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignRight)
            tag.setVisible(tag_text is not None)
            h.addWidget(tag, 0, Qt.AlignmentFlag.AlignTop)
            self._rows_layout.insertWidget(index + 1, row)
            self._row_widgets.append(row)
            self._row_data.append((reason, tag_text))

    def check_rows(self) -> list[tuple[str, str]]:
        """Return [(name, status)] for the online check rows currently shown."""
        return list(self._check_data)

    def _clear_checks(self) -> None:
        for w in self._check_widgets:
            self._checks_layout.removeWidget(w)
            w.setParent(None)
            w.deleteLater()
        self._check_widgets = []
        self._check_data = []
        self._checks_box.hide()

    def _set_checks(self, checks) -> None:
        self._clear_checks()
        if not checks:
            return
        for name, status in checks:
            row = _plain_label(f"{name}: {status}", "checkRow")
            row.setProperty("status", status)
            style = row.style()
            style.unpolish(row)
            style.polish(row)
            self._checks_layout.addWidget(row)
            self._check_widgets.append(row)
            self._check_data.append((name, status))
        self._checks_box.show()

    def _dismiss(self) -> None:
        self.show_empty()
        self.dismissed.emit()

    def _set_mode(self, mode: str | None) -> None:
        if not mode:
            self._clear_mode()
            return
        self._mode_label.setText(f"Mode: {mode}")
        variant = "on" if mode == "Online Verified" else "off"
        self._mode_label.setProperty("variant", variant)
        style = self._mode_label.style()
        style.unpolish(self._mode_label)
        style.polish(self._mode_label)
        self._mode_label.show()

    def summary_text(self) -> str:
        """Plain-text summary of the shown report, or "" when no report is shown."""
        return self._summary if self.state() == "result" else ""

    def copy_summary(self) -> None:
        """Copy the plain-text summary (never the scanned input) to the clipboard."""
        if self._summary:
            QGuiApplication.clipboard().setText(self._summary)

    def loading_animating(self) -> bool:
        """True while the loading indicator is animating."""
        return self._loading_indicator.is_animating()

    def show_empty(self) -> None:
        self._loading_indicator.stop()
        self._summary = ""
        self._reasons = []
        self._clear_rows()
        self._clear_mode()
        self._clear_checks()
        self._sync_url_controls(None)
        self._strip.hide()
        self._stack.setCurrentIndex(_EMPTY)

    def show_loading(self) -> None:
        self._summary = ""
        self._clear_rows()
        self._clear_mode()
        self._clear_checks()
        self._sync_url_controls(None)
        self._strip.hide()
        self._stack.setCurrentIndex(_LOADING)
        self._loading_indicator.start()

    def show_report(self, report: RiskReport) -> None:
        """Render a RiskReport."""
        self._loading_indicator.stop()
        self._summary = summary_text(report)
        self._reasons = report.reasons
        self._level_label.setText(report.level)
        self._score_label.setText(score_text(report.score))
        self._risk_bar.set_report(report.score, report.level)
        self._build_rows(report.reasons, report.impacts)
        self._set_mode(report.mode)
        self._set_checks(report.checks)
        self._sync_url_controls(report)
        self._strip.set_level(report.level)
        self._strip.show()
        self._apply_level_colour()
        self._stack.setCurrentIndex(_RESULT)

    def show_error(self, message: str) -> None:
        """Show a safe user message inline."""
        self._loading_indicator.stop()
        self._summary = ""
        self._reasons = []
        self._clear_rows()
        self._clear_mode()
        self._clear_checks()
        self._sync_url_controls(None)
        self._error_label.setText(message)
        self._strip.set_level("Dangerous")
        self._strip.show()
        self._stack.setCurrentIndex(_ERROR)

    def level_text(self) -> str:
        return self._level_label.text()

    def level_colour_text(self) -> str:
        """Return the hex colour applied to the Level_Label, or "" before any report."""
        return self._level_colour

    def reasons(self) -> list[str]:
        return list(self._reasons)

    def error_text(self) -> str:
        return self._error_label.text()

    def _apply_level_colour(self) -> None:
        # Only palette constants reach the stylesheet string, never report text.
        level = self._strip.level()
        if level is None:
            return
        self._level_colour = theme.level_colour(level)
        self._level_label.setStyleSheet(f"QLabel {{ color: {self._level_colour}; }}")

    def refresh_theme(self) -> None:
        """Repaint the risk bar and strip, and recolour the level word, after a theme change."""
        self._risk_bar.refresh_theme()
        self._strip.update()
        if self.state() == "result":
            self._apply_level_colour()
