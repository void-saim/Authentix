"""Card for a text tool: field label, limit hint, live counter, input, buttons."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from backend.core.call_script import MAX_CALL_SCRIPT_LENGTH
from backend.core.message import MAX_MESSAGE_LENGTH
from backend.core.screenshot import MAX_FILE_BYTES
from backend.core.url import MAX_URL_LENGTH
from frontend import themes as theme
from frontend.widgets.drop_zone import DropZone

# key -> (field label, limit, placeholder, monospace input)
CARD_SPECS = {
    "url": (
        "Link to check",
        MAX_URL_LENGTH,
        "Example: http://bank-login.example/verify",
        True,
    ),
    "message": (
        "Message text",
        MAX_MESSAGE_LENGTH,
        "Paste the SMS or chat message you received.",
        False,
    ),
    "call": (
        "What the caller said",
        MAX_CALL_SCRIPT_LENGTH,
        "Write down the words the caller used.",
        False,
    ),
}
ANALYZE_TEXT = "Analyze Risk"
CLEAR_TEXT = "Clear"


def hint_text(limit: int) -> str:
    """Return the limit hint shown under the field label."""
    return f"Up to {limit} characters"


def counter_text(length: int, limit: int) -> str:
    """Return the live counter text."""
    return f"{length} / {limit}"


IMAGE_FIELD_LABELS = {"qr": "QR image", "screenshot": "Screenshot image"}


def image_hint_text() -> str:
    """Hint under the image field label; the limit comes from the analyzer."""
    return f"PNG or JPEG, up to {MAX_FILE_BYTES // (1024 * 1024)} MB"


class ImageToolCard(QFrame):
    """Bordered card holding a DropZone and the Clear and Analyze Risk buttons."""

    def __init__(self, key: str, instruction: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.key = key
        self.setObjectName("card")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        if instruction:
            self.setToolTip(instruction)

        self.field_label = QLabel(IMAGE_FIELD_LABELS[key])
        self.field_label.setObjectName("fieldLabel")
        self.field_label.setTextFormat(Qt.TextFormat.PlainText)
        self.hint_label = QLabel(image_hint_text())
        self.hint_label.setObjectName("hintLabel")
        self.hint_label.setTextFormat(Qt.TextFormat.PlainText)

        self.zone = DropZone()
        self.clear_button = QPushButton(CLEAR_TEXT)
        self.clear_button.setObjectName("clearButton")
        self.clear_button.setAccessibleName(f"Clear {key}")
        self.analyze_button = QPushButton(ANALYZE_TEXT)
        self.analyze_button.setObjectName("primaryButton")
        self.analyze_button.setAccessibleName(f"Analyze {key}")

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.clear_button)
        buttons.addWidget(self.analyze_button)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(8)
        lay.addWidget(self.field_label)
        lay.addWidget(self.hint_label)
        lay.addWidget(self.zone, 1)
        lay.addLayout(buttons)

        QWidget.setTabOrder(self.zone, self.clear_button)
        QWidget.setTabOrder(self.clear_button, self.analyze_button)
        self.clear_button.clicked.connect(self.zone.clear)


class ToolCard(QFrame):
    """Bordered card holding the input and the Clear and Analyze Risk buttons."""

    def __init__(self, key: str, instruction: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        label, limit, placeholder, mono = CARD_SPECS[key]
        self.key = key
        self.limit = limit
        self.setObjectName("card")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        if instruction:
            self.setToolTip(instruction)

        self.field_label = QLabel(label)
        self.field_label.setObjectName("fieldLabel")
        self.field_label.setTextFormat(Qt.TextFormat.PlainText)

        self.hint_label = QLabel(hint_text(limit))
        self.hint_label.setObjectName("hintLabel")
        self.hint_label.setTextFormat(Qt.TextFormat.PlainText)

        self.counter_label = QLabel(counter_text(0, limit))
        self.counter_label.setObjectName("hintLabel")
        self.counter_label.setTextFormat(Qt.TextFormat.PlainText)
        self.counter_label.setFont(theme.mono_font())
        self.counter_label.setProperty("over", False)
        self.counter_label.setAccessibleName(f"{key} character count")

        self.editor = QPlainTextEdit()
        self.editor.setObjectName(f"{key}Input")
        self.editor.setAccessibleName(f"{key} input")
        self.editor.setTabChangesFocus(True)
        self.editor.setPlaceholderText(placeholder)
        if instruction:
            self.editor.setToolTip(instruction)
        if mono:
            self.editor.setFont(theme.mono_font())

        self.clear_button = QPushButton(CLEAR_TEXT)
        self.clear_button.setObjectName("clearButton")
        self.clear_button.setAccessibleName(f"Clear {key}")
        self.analyze_button = QPushButton(ANALYZE_TEXT)
        self.analyze_button.setObjectName("primaryButton")
        self.analyze_button.setAccessibleName(f"Analyze {key}")

        top = QHBoxLayout()
        top.addWidget(self.field_label)
        top.addStretch(1)
        top.addWidget(self.counter_label)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.clear_button)
        buttons.addWidget(self.analyze_button)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(8)
        lay.addLayout(top)
        lay.addWidget(self.hint_label)
        lay.addWidget(self.editor, 1)
        lay.addLayout(buttons)

        QWidget.setTabOrder(self.editor, self.clear_button)
        QWidget.setTabOrder(self.clear_button, self.analyze_button)

        self.editor.textChanged.connect(self._update_counter)
        self.clear_button.clicked.connect(self.editor.clear)

    def _update_counter(self) -> None:
        length = len(self.editor.toPlainText())
        self.counter_label.setText(counter_text(length, self.limit))
        over = length > self.limit
        if self.counter_label.property("over") != over:
            self.counter_label.setProperty("over", over)
            style = self.counter_label.style()
            style.unpolish(self.counter_label)
            style.polish(self.counter_label)
