"""Header bar: product title, subtitle and the Online Mode status pill."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

TITLE = "Authentix"
SUBTITLE = "Verify Before You Trust"
PILL_ON_TEXT = "Online Check: ON"
PILL_OFF_TEXT = "Offline Fallback"


class _PillButton(QPushButton):
    """Push button that Space and Enter both activate (Qt gives Space only)."""

    def keyPressEvent(self, event) -> None:  # noqa: N802 (Qt override)
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
            event.accept()
            return
        super().keyPressEvent(event)


class HeaderBar(QFrame):
    """Title, subtitle, clickable status pill and a slot for extra controls."""

    online_toggle_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("headerBar")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        self._title = QLabel(TITLE)
        self._title.setObjectName("titleLabel")
        self._title.setTextFormat(Qt.TextFormat.PlainText)
        self._subtitle = QLabel(SUBTITLE)
        self._subtitle.setObjectName("subtitleLabel")
        self._subtitle.setTextFormat(Qt.TextFormat.PlainText)

        left = QVBoxLayout()
        left.setSpacing(0)
        left.addWidget(self._title)
        left.addWidget(self._subtitle)

        self._pill = _PillButton(PILL_OFF_TEXT)
        self._pill.setObjectName("pill")
        self._pill.setCheckable(False)
        self._pill.setFlat(True)
        self._pill.setAutoDefault(False)
        self._pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pill.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._pill.setAccessibleName("Online check status")
        self._pill.setProperty("variant", "off")
        self._pill.clicked.connect(lambda _checked=False: self.online_toggle_requested.emit())

        self._right = QHBoxLayout()
        self._right.setSpacing(8)
        self._right.addWidget(self._pill)

        row = QHBoxLayout(self)
        row.setContentsMargins(12, 8, 12, 8)
        row.addLayout(left)
        row.addStretch(1)
        row.addLayout(self._right)

    def add_right_widget(self, widget: QWidget) -> None:
        """Place a control to the left of the status pill."""
        self._right.insertWidget(self._right.count() - 1, widget)

    def set_online_state(self, online: bool) -> None:
        """Show "Online Check: ON" or "Offline Fallback" and restyle the pill."""
        self._pill.setText(PILL_ON_TEXT if online else PILL_OFF_TEXT)
        self._pill.setProperty("variant", "on" if online else "off")
        style = self._pill.style()
        style.unpolish(self._pill)
        style.polish(self._pill)
        self._pill.update()

    def pill_text(self) -> str:
        """Current pill text."""
        return self._pill.text()

    def pill_variant(self) -> str:
        """Current pill variant, "on" or "off"."""
        return str(self._pill.property("variant"))

    @property
    def pill(self) -> QPushButton:
        """The status pill button."""
        return self._pill
