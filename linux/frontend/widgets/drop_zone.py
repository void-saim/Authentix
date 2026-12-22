"""Image drop zone: drag-drop, Browse, Ctrl+V paste, thumbnail and metadata chips."""

from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt, Signal
from PySide6.QtGui import (
    QFontMetrics,
    QGuiApplication,
    QImage,
    QImageReader,
    QKeySequence,
    QPixmap,
    QShortcut,
)
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

ALLOWED_SUFFIXES = {".png", ".jpg", ".jpeg"}
PREVIEW_MAX = 160
THUMB_PADDING = 6
NAME_CHIP_MAX_WIDTH = 220
REJECT_MESSAGE = "Only png, jpg, or jpeg images are supported."
PROMPT_TEXT = "Drop image here, Browse, or press Ctrl+V"
PASTED_LABEL = "Pasted image"
UNKNOWN_SIZE_TEXT = "unknown size"


def format_size(num_bytes: int) -> str:
    """Return a file size such as "512 B", "12.4 KB" or "1.2 MB"."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def format_dimensions(width: int, height: int) -> str:
    """Return "W x H px", or the unknown-size text for an unreadable image."""
    if width <= 0 or height <= 0:
        return UNKNOWN_SIZE_TEXT
    return f"{width} x {height} px"


class DropZone(QFrame):
    """Collects one image as a Path or in-memory PNG bytes."""

    image_selected = Signal(object)
    image_cleared = Signal()
    rejected = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName("Image drop zone")
        self.setMinimumSize(320, 160)
        self.setProperty("dragActive", False)
        self._source: Path | bytes | None = None

        self._prompt = QLabel(PROMPT_TEXT)
        self._prompt.setTextFormat(Qt.TextFormat.PlainText)
        self._prompt.setWordWrap(True)
        self._prompt.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._prompt.setObjectName("mutedLabel")

        self._thumb_frame = QFrame()
        self._thumb_frame.setObjectName("thumbFrame")
        self._thumb_frame.setVisible(False)
        side = PREVIEW_MAX + 2 * THUMB_PADDING + 2
        self._thumb_frame.setMaximumSize(side, side)
        self._preview = QLabel()
        self._preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._preview.setAccessibleName("Image preview")
        thumb_lay = QVBoxLayout(self._thumb_frame)
        thumb_lay.setContentsMargins(THUMB_PADDING, THUMB_PADDING, THUMB_PADDING, THUMB_PADDING)
        thumb_lay.addWidget(self._preview, 0, Qt.AlignmentFlag.AlignCenter)

        # Chips: name (untrusted, plain text, elided), dimensions, size.
        self._info = self._make_chip()
        self._dims = self._make_chip()
        self._size = self._make_chip()
        self._chip_row = QWidget()
        chips = QHBoxLayout(self._chip_row)
        chips.setContentsMargins(0, 0, 0, 0)
        chips.setSpacing(6)
        chips.addStretch(1)
        for chip in (self._info, self._dims, self._size):
            chips.addWidget(chip)
        chips.addStretch(1)
        self._chip_row.setVisible(False)

        self._browse = QPushButton("Browse")
        self._browse.setObjectName("browseButton")
        self._browse.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._browse.clicked.connect(self.browse)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)
        lay.addStretch(1)
        lay.addWidget(self._prompt)
        lay.addWidget(self._thumb_frame, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(self._chip_row)
        lay.addWidget(self._browse, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addStretch(1)

        self._shortcut = QShortcut(QKeySequence.StandardKey.Paste, self)
        self._shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        self._shortcut.activated.connect(self.paste)

    @staticmethod
    def _make_chip() -> QLabel:
        chip = QLabel()
        chip.setObjectName("chip")
        chip.setTextFormat(Qt.TextFormat.PlainText)
        return chip

    # -- public API ---------------------------------------------------
    def current_source(self) -> Path | bytes | None:
        return self._source

    def clear(self) -> None:
        had_source = self._source is not None
        self._source = None
        self._preview.clear()
        self._thumb_frame.setVisible(False)
        self._info.clear()
        self._info.setToolTip("")
        self._dims.clear()
        self._size.clear()
        self._chip_row.setVisible(False)
        self._prompt.setVisible(True)
        if had_source:
            self.image_cleared.emit()

    def set_image_bytes(self, data: bytes, label: str) -> None:
        """Take in-memory image bytes like a paste (preview, chips, image_selected)."""
        if not self.isEnabled():
            return
        pixmap = QPixmap()
        pixmap.loadFromData(data)
        raw = bytes(data)
        self._set_source(raw, pixmap, label, len(raw), self._bytes_dimensions(raw, pixmap))

    def set_paste_shortcut_enabled(self, enabled: bool) -> None:
        """Turn the built-in Ctrl+V shortcut on or off (a window shortcut may own it)."""
        self._shortcut.setEnabled(enabled)

    def set_enabled(self, enabled: bool) -> None:
        """Enable or disable input (drops, paste, Browse)."""
        self.setEnabled(enabled)
        self.setAcceptDrops(enabled)
        if not enabled:
            self._set_drag_active(False)

    def browse(self) -> None:
        """Ask for an image file."""
        if not self.isEnabled():
            return
        name, _ = QFileDialog.getOpenFileName(
            self, "Select image", "", "Images (*.png *.jpg *.jpeg)"
        )
        if name:
            self._accept_path(Path(name))

    def paste(self) -> None:
        """Take an image or a copied file from the clipboard."""
        if not self.isEnabled():
            return
        mime = QGuiApplication.clipboard().mimeData()
        if mime is None:
            return
        if mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile():
                    self._accept_path(Path(url.toLocalFile()))
                    return
        if mime.hasImage():
            image = QGuiApplication.clipboard().image()
            if not image.isNull():
                self._accept_image(image)
                return
        self.rejected.emit("The clipboard does not contain an image.")

    # -- drag and drop ------------------------------------------------
    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self.isEnabled() and event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._set_drag_active(True)
        else:
            event.ignore()

    def dragLeaveEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._set_drag_active(False)

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._set_drag_active(False)
        urls = [u for u in event.mimeData().urls() if u.isLocalFile()]
        if not self.isEnabled() or not urls:
            self.rejected.emit(REJECT_MESSAGE)
            event.ignore()
            return
        event.acceptProposedAction()
        self._accept_path(Path(urls[0].toLocalFile()))

    # -- internals ----------------------------------------------------
    def _set_drag_active(self, active: bool) -> None:
        if bool(self.property("dragActive")) == active:
            return
        self.setProperty("dragActive", active)
        style = self.style()
        style.unpolish(self)
        style.polish(self)

    @staticmethod
    def _bytes_dimensions(raw: bytes, pixmap: QPixmap) -> str:
        if not pixmap.isNull():
            return format_dimensions(pixmap.width(), pixmap.height())
        return UNKNOWN_SIZE_TEXT

    def _accept_path(self, path: Path) -> None:
        if path.suffix.lower() not in ALLOWED_SUFFIXES or not path.is_file():
            self.rejected.emit(REJECT_MESSAGE)
            return
        pixmap = QPixmap(str(path))
        try:
            size = format_size(path.stat().st_size)
            raw_size = path.stat().st_size
        except OSError:
            raw_size = -1
            size = UNKNOWN_SIZE_TEXT
        reader = QImageReader(str(path))
        dims_size = reader.size()
        dims = format_dimensions(dims_size.width(), dims_size.height())
        if dims == UNKNOWN_SIZE_TEXT and not pixmap.isNull():
            dims = format_dimensions(pixmap.width(), pixmap.height())
        self._set_source(path, pixmap, path.name, raw_size, dims, size_text=size)

    def _accept_image(self, image: QImage) -> None:
        data = QByteArray()
        buf = QBuffer(data)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        ok = image.save(buf, "PNG")
        buf.close()
        if not ok:
            self.rejected.emit("The clipboard image could not be read.")
            return
        raw = bytes(data.data())
        dims = format_dimensions(image.width(), image.height())
        self._set_source(raw, QPixmap.fromImage(image), PASTED_LABEL, len(raw), dims)

    def _set_source(
        self,
        source: Path | bytes,
        pixmap: QPixmap,
        name: str,
        size_bytes: int,
        dims: str,
        size_text: str | None = None,
    ) -> None:
        self._source = source
        if pixmap.isNull():
            self._preview.clear()
            self._thumb_frame.setVisible(False)
        else:
            # Scale to physical pixels, then tag the ratio so the thumbnail is
            # drawn at PREVIEW_MAX logical pixels without blur on HiDPI screens.
            ratio = max(1.0, float(self.devicePixelRatioF()))
            side = round(PREVIEW_MAX * ratio)
            scaled = pixmap.scaled(
                side,
                side,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            scaled.setDevicePixelRatio(ratio)
            self._preview.setPixmap(scaled)
            self._thumb_frame.setVisible(True)
        metrics = QFontMetrics(self._info.font())
        self._info.setText(
            metrics.elidedText(name, Qt.TextElideMode.ElideMiddle, NAME_CHIP_MAX_WIDTH)
        )
        self._info.setToolTip(name)
        self._dims.setText(dims)
        if size_text is None:
            size_text = format_size(size_bytes)
        self._size.setText(size_text)
        self._chip_row.setVisible(True)
        self._prompt.setVisible(False)
        self.image_selected.emit(source)
