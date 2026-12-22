"""In-memory image fixtures shared by the QR and screenshot tests."""
from __future__ import annotations

import colorsys
import io
import random

import qrcode
from PIL import Image

EXIF_SOFTWARE_TAG = 0x0131


def to_bytes(image: Image.Image, fmt: str = "PNG", **kwargs: object) -> bytes:
    """Encode an image into memory and return the bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


def qr_image(payload: str) -> Image.Image:
    """Return an RGB Pillow image of a QR code encoding ``payload``."""
    return qrcode.make(payload).get_image().convert("RGB")


def qr_png(payload: str) -> bytes:
    return to_bytes(qr_image(payload))


def two_qr_png(first: str, second: str) -> bytes:
    """Place two QR codes side by side on one white canvas."""
    left, right = qr_image(first), qr_image(second)
    canvas = Image.new(
        "RGB", (left.width + right.width + 40, max(left.height, right.height)), "white"
    )
    canvas.paste(left, (0, 0))
    canvas.paste(right, (left.width + 40, 0))
    return to_bytes(canvas)


def flat_image(size: int = 100) -> Image.Image:
    """A uniform light-grey image: ELA differences are near zero."""
    return Image.new("RGB", (size, size), (240, 240, 240))


def checker_image(size: int = 64) -> Image.Image:
    """A one-pixel red/green checkerboard: JPEG re-save differs strongly."""
    image = Image.new("RGB", (size, size))
    image.putdata(
        [(255, 0, 0) if (x + y) % 2 else (0, 255, 0) for y in range(size) for x in range(size)]
    )
    return image


def noise_bytes(count: int, seed: int = 7) -> bytes:
    return random.Random(seed).randbytes(count)


def jpeg_with_software(software: str, image: Image.Image | None = None) -> bytes:
    """JPEG bytes whose EXIF Software tag is ``software``."""
    image = image or flat_image()
    exif = Image.Exif()
    exif[EXIF_SOFTWARE_TAG] = software
    # quality 100 without chroma subsampling keeps fine detail for ELA tests
    return to_bytes(image, "JPEG", quality=100, subsampling=0, exif=exif.tobytes())


def is_cyan_blue(hex_colour: str) -> bool:
    """True if ``#rrggbb`` has an HSL hue of 185-200 degrees and saturation >= 0.60."""
    value = hex_colour.lstrip("#")
    r, g, b = (int(value[i:i + 2], 16) / 255 for i in (0, 2, 4))
    hue, _lightness, saturation = colorsys.rgb_to_hls(r, g, b)
    return 185 <= hue * 360 <= 200 and saturation >= 0.60
