"""Monochrome vector glyphs for the navigation rail, drawn with QPainter paths."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen, QTransform

GLYPH_KINDS = ("link", "message", "phone", "qr", "image")
STROKE = 1.7


def _link(rect: QRectF) -> QPainterPath:
    path = QPainterPath()
    u = rect.width() / 24.0
    x, y = rect.x(), rect.y()
    # Two rounded links tilted by 45 degrees, drawn as capsules.
    for cx, cy in ((9.0, 15.0), (15.0, 9.0)):
        capsule = QPainterPath()
        capsule.addRoundedRect(QRectF(-6.5 * u, -3.0 * u, 13.0 * u, 6.0 * u), 3.0 * u, 3.0 * u)
        t = QTransform()
        t.translate(x + cx * u, y + cy * u)
        t.rotate(-45)
        path.addPath(t.map(capsule))
    return path


def _message(rect: QRectF) -> QPainterPath:
    u = rect.width() / 24.0
    x, y = rect.x(), rect.y()
    path = QPainterPath()
    path.addRoundedRect(QRectF(x + 3 * u, y + 4 * u, 18 * u, 12 * u), 3 * u, 3 * u)
    tail = QPainterPath()
    tail.moveTo(x + 8 * u, y + 16 * u)
    tail.lineTo(x + 8 * u, y + 21 * u)
    tail.lineTo(x + 13 * u, y + 16 * u)
    path.addPath(tail)
    return path


def _phone(rect: QRectF) -> QPainterPath:
    u = rect.width() / 24.0
    x, y = rect.x(), rect.y()
    path = QPainterPath()
    path.moveTo(x + 5 * u, y + 4 * u)
    path.lineTo(x + 9 * u, y + 4 * u)
    path.lineTo(x + 11 * u, y + 9 * u)
    path.lineTo(x + 8.5 * u, y + 11 * u)
    path.cubicTo(
        x + 10 * u, y + 14 * u, x + 11 * u, y + 15 * u, x + 13 * u, y + 15.5 * u
    )
    path.lineTo(x + 15 * u, y + 13 * u)
    path.lineTo(x + 20 * u, y + 15 * u)
    path.lineTo(x + 20 * u, y + 19 * u)
    path.cubicTo(x + 11 * u, y + 21 * u, x + 3 * u, y + 13 * u, x + 5 * u, y + 4 * u)
    return path


def _qr(rect: QRectF) -> QPainterPath:
    u = rect.width() / 24.0
    x, y = rect.x(), rect.y()
    path = QPainterPath()
    for fx, fy in ((3, 3), (14, 3), (3, 14)):
        path.addRect(QRectF(x + fx * u, y + fy * u, 7 * u, 7 * u))
        path.addRect(QRectF(x + (fx + 2.5) * u, y + (fy + 2.5) * u, 2 * u, 2 * u))
    for dx, dy in ((14, 14), (19, 14), (14, 19), (19, 19)):
        path.addRect(QRectF(x + dx * u, y + dy * u, 2 * u, 2 * u))
    return path


def _image(rect: QRectF) -> QPainterPath:
    u = rect.width() / 24.0
    x, y = rect.x(), rect.y()
    path = QPainterPath()
    path.addRoundedRect(QRectF(x + 3 * u, y + 4 * u, 18 * u, 16 * u), 2 * u, 2 * u)
    mountain = QPainterPath()
    mountain.moveTo(x + 3.5 * u, y + 17 * u)
    mountain.lineTo(x + 9 * u, y + 11 * u)
    mountain.lineTo(x + 13 * u, y + 15 * u)
    mountain.lineTo(x + 16 * u, y + 12.5 * u)
    mountain.lineTo(x + 20.5 * u, y + 17 * u)
    path.addPath(mountain)
    path.addEllipse(QPointF(x + 16.5 * u, y + 8.5 * u), 1.6 * u, 1.6 * u)
    return path


_BUILDERS = {
    "link": _link,
    "message": _message,
    "phone": _phone,
    "qr": _qr,
    "image": _image,
}


def draw_glyph(painter: QPainter, kind: str, rect: QRectF, color: QColor | str) -> None:
    """Stroke glyph ``kind`` inside ``rect`` (a square is used) with ``color``."""
    if kind not in _BUILDERS:
        raise ValueError(f"unknown glyph kind: {kind!r}")
    side = min(rect.width(), rect.height())
    square = QRectF(
        rect.x() + (rect.width() - side) / 2.0,
        rect.y() + (rect.height() - side) / 2.0,
        side,
        side,
    )
    pen = QPen(QColor(color), STROKE)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    pen.setCosmetic(True)
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(_BUILDERS[kind](square))
    painter.restore()
