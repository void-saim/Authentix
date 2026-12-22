"""Task 4.8: DropZone polish and the image tool cards."""

import pytest
from PySide6.QtCore import QMimeData, QUrl
from PySide6.QtGui import QImage

from backend.core.screenshot import MAX_FILE_BYTES
from frontend.main_window import MainWindow
from frontend.widgets import drop_zone as dz
from frontend.widgets.drop_zone import REJECT_MESSAGE, DropZone, format_size
from frontend.widgets.tool_card import ImageToolCard, image_hint_text


def _png(path, w=8, h=5):
    image = QImage(w, h, QImage.Format.Format_RGB32)
    image.fill(0xFF0000)
    assert image.save(str(path))
    return path


class FakeDrag:
    def __init__(self, mime):
        self._mime = mime
        self.accepted = None

    def mimeData(self):  # noqa: N802
        return self._mime

    def acceptProposedAction(self):  # noqa: N802
        self.accepted = True

    def ignore(self):
        self.accepted = False


def _url_mime(path):
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    return mime


def test_empty_text_exact(qtbot):
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    assert zone._prompt.text() == "Drop image here, Browse, or press Ctrl+V"
    assert zone._prompt.objectName() == "mutedLabel"
    assert zone._prompt.isVisible()
    assert not zone._thumb_frame.isVisible()
    assert not zone._chip_row.isVisible()


def test_drag_active_toggles(qtbot, tmp_path):
    zone = DropZone()
    qtbot.addWidget(zone)
    path = _png(tmp_path / "a.png")
    assert zone.property("dragActive") is False
    zone.dragEnterEvent(FakeDrag(_url_mime(path)))
    assert zone.property("dragActive") is True
    zone.dragLeaveEvent(None)
    assert zone.property("dragActive") is False
    zone.dragEnterEvent(FakeDrag(_url_mime(path)))
    zone.set_enabled(False)
    assert zone.property("dragActive") is False
    zone.set_enabled(True)
    zone.dragEnterEvent(FakeDrag(_url_mime(path)))
    assert zone.property("dragActive") is True
    zone.dropEvent(_DropEvent(_url_mime(path)))
    assert zone.property("dragActive") is False


class _DropEvent:
    def __init__(self, mime):
        self._mime = mime

    def mimeData(self):  # noqa: N802
        return self._mime

    def acceptProposedAction(self):  # noqa: N802
        pass

    def ignore(self):
        pass


def test_drag_enter_rejected_does_not_activate(qtbot):
    zone = DropZone()
    qtbot.addWidget(zone)
    mime = QMimeData()
    mime.setText("x")
    ev = FakeDrag(mime)
    zone.dragEnterEvent(ev)
    assert ev.accepted is False
    assert zone.property("dragActive") is False


@pytest.mark.parametrize(
    ("n", "text"),
    [(0, "0 B"), (1023, "1023 B"), (1024, "1.0 KB"), (12698, "12.4 KB"),
     (1024 * 1024, "1.0 MB"), (int(1.25 * 1024 * 1024), "1.2 MB")],
)
def test_format_size(n, text):
    assert format_size(n) == text


def test_path_chips_and_thumbnail(qtbot, tmp_path):
    path = _png(tmp_path / "shot.png", 40, 30)
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    zone.dropEvent(_DropEvent(_url_mime(path)))
    assert zone._info.text() == "shot.png"
    assert zone._dims.text() == "40 x 30 px"
    assert zone._size.text() == format_size(path.stat().st_size)
    assert zone._thumb_frame.isVisible()
    assert zone._thumb_frame.objectName() == "thumbFrame"
    assert not zone._prompt.isVisible()
    assert zone._chip_row.isVisible()
    assert path.parent.glob("*") is not None
    assert sorted(p.name for p in tmp_path.iterdir()) == ["shot.png"]


def test_bytes_chips_and_dpr(qtbot, tmp_path, monkeypatch):
    path = _png(tmp_path / "b.png", 20, 10)
    data = path.read_bytes()
    zone = DropZone()
    qtbot.addWidget(zone)
    monkeypatch.setattr(DropZone, "devicePixelRatioF", lambda self: 2.0)
    seen = []
    real_set = zone._preview.setPixmap
    zone._preview.setPixmap = lambda p: (seen.append(p), real_set(p))[1]
    zone.set_image_bytes(data, "Demo sample")
    assert zone._info.text() == "Demo sample"
    assert zone._dims.text() == "20 x 10 px"
    assert zone._size.text() == format_size(len(data))
    pix = seen[-1]
    assert pix.devicePixelRatio() == 2.0
    assert max(pix.width(), pix.height()) == round(dz.PREVIEW_MAX * 2.0)


def test_corrupt_file_shows_unknown_size(qtbot, tmp_path):
    bad = tmp_path / "bad.png"
    bad.write_bytes(b"not an image at all")
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    zone.dropEvent(_DropEvent(_url_mime(bad)))
    assert zone.current_source() == bad
    assert zone._dims.text() == "unknown size"
    assert zone._size.text() == "19 B"
    assert not zone._thumb_frame.isVisible()


def test_long_name_elided_with_tooltip(qtbot, tmp_path):
    name = "a" * 40 + "MIDDLE" + "b" * 40 + ".png"
    path = _png(tmp_path / name)
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.dropEvent(_DropEvent(_url_mime(path)))
    assert zone._info.toolTip() == name
    text = zone._info.text()
    assert text != name
    assert "\u2026" in text
    assert text.endswith(".png")


def test_clear_emits_and_resets(qtbot, tmp_path):
    path = _png(tmp_path / "a.png")
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.show()
    zone.dropEvent(_DropEvent(_url_mime(path)))
    with qtbot.waitSignal(zone.image_cleared):
        zone.clear()
    assert zone.current_source() is None
    assert zone._prompt.isVisible()
    assert not zone._chip_row.isVisible()
    assert zone._info.text() == "" and zone._dims.text() == "" and zone._size.text() == ""


def test_rejects_non_image_with_message(qtbot, tmp_path):
    bad = tmp_path / "x.txt"
    bad.write_text("x")
    zone = DropZone()
    qtbot.addWidget(zone)
    with qtbot.waitSignal(zone.rejected) as blocker:
        zone.dropEvent(_DropEvent(_url_mime(bad)))
    assert blocker.args == [REJECT_MESSAGE]


def test_disabled_blocks_browse_and_set_bytes(qtbot, tmp_path, monkeypatch):
    path = _png(tmp_path / "a.png")
    from PySide6.QtWidgets import QFileDialog

    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )
    zone = DropZone()
    qtbot.addWidget(zone)
    zone.set_enabled(False)
    assert not zone._browse.isEnabled()
    zone.browse()
    zone.set_image_bytes(path.read_bytes(), "x")
    assert zone.current_source() is None


def test_hint_uses_max_file_bytes():
    assert image_hint_text() == f"PNG or JPEG, up to {MAX_FILE_BYTES // (1024 * 1024)} MB"
    assert image_hint_text() == "PNG or JPEG, up to 5 MB"


def test_image_card_structure(qtbot):
    card = ImageToolCard("qr")
    qtbot.addWidget(card)
    assert card.objectName() == "card"
    assert card.field_label.text() == "QR image"
    assert card.hint_label.text() == image_hint_text()
    assert card.analyze_button.text() == "Analyze Risk"
    assert card.clear_button.text() == "Clear"
    assert card.analyze_button.accessibleName() == "Analyze qr"
    assert ImageToolCard("screenshot").field_label.text() == "Screenshot image"


def test_window_image_pages_clear_and_busy(qtbot, tmp_path):
    class _Svc:
        def history(self):
            return []

    win = MainWindow(scan_service=_Svc())
    qtbot.addWidget(win)
    for key in ("qr", "screenshot"):
        card = win.image_cards[key]
        assert win.input_widgets[key] is card.zone
        assert win.analyze_buttons[key] is card.analyze_button
        assert not card.analyze_button.isEnabled()
        card.zone.set_image_bytes(_png(tmp_path / f"{key}.png").read_bytes(), key)
        assert card.analyze_button.isEnabled()
        card.clear_button.click()
        assert card.zone.current_source() is None
        assert not card.analyze_button.isEnabled()
        card.zone.set_image_bytes(_png(tmp_path / f"{key}.png").read_bytes(), key)
        win._set_busy(True)
        assert not card.zone.isEnabled()
        assert not card.clear_button.isEnabled()
        assert not card.analyze_button.isEnabled()
        win._set_busy(False)
        assert card.zone.isEnabled() and card.clear_button.isEnabled()
