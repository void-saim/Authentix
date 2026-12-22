"""Generate the demo QR and screenshot sample files into ``assets/pictures/``.

Run from the project root:

    .venv/bin/python frontend/tools/make_demo_samples.py

Uses only the standard library, Pillow and ``qrcode``. ``qrcode`` is a
development dependency (requirements-dev.txt), not a runtime one. No Qt is
imported. The builder functions are also used by frontend/tests/test_demo_inputs.py
so the files and the tests cannot drift apart.
"""
from __future__ import annotations

import io
from pathlib import Path

import qrcode
from PIL import Image

EXIF_SOFTWARE_TAG = 0x0131
EDITED_SOFTWARE = "Adobe Photoshop 25.0"

QR_BAD_URL = "http://jazzcash-verify.tk/x"
QR_SHORTENED_URL = "http://bit.ly/jazzcash-verify"
QR_SAFE_URL = "https://www.jazzcash.com.pk"

OUTPUT_DIR = Path(__file__).resolve().parents[2] / "assets" / "pictures"


def _encode(image: Image.Image, fmt: str, **kwargs: object) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


def qr_png(payload: str) -> bytes:
    """PNG bytes of a QR code encoding ``payload``."""
    image = qrcode.make(payload).get_image().convert("RGB")
    return _encode(image, "PNG")


def _checkerboard(size: int = 64) -> Image.Image:
    """One-pixel red/green checkerboard; JPEG re-compression differs strongly."""
    image = Image.new("RGB", (size, size))
    image.putdata(
        [(255, 0, 0) if (x + y) % 2 else (0, 255, 0) for y in range(size) for x in range(size)]
    )
    return image


def edited_screenshot_jpeg() -> bytes:
    """JPEG tagged as Photoshop with strong ELA signal (scores 60 Suspicious)."""
    exif = Image.Exif()
    exif[EXIF_SOFTWARE_TAG] = EDITED_SOFTWARE
    return _encode(_checkerboard(), "JPEG", quality=100, subsampling=0, exif=exif.tobytes())


def plain_screenshot_png() -> bytes:
    """Uniform grey PNG with no metadata (scores 5 Safe)."""
    return _encode(Image.new("RGB", (100, 100), (240, 240, 240)), "PNG")


def sample_files() -> dict[str, bytes]:
    """Map of output file name to file content."""
    return {
        "qr_bad_url.png": qr_png(QR_BAD_URL),
        "qr_shortened_url.png": qr_png(QR_SHORTENED_URL),
        "qr_safe.png": qr_png(QR_SAFE_URL),
        "screenshot_edited.jpg": edited_screenshot_jpeg(),
        "screenshot_plain.png": plain_screenshot_png(),
    }


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, content in sample_files().items():
        (OUTPUT_DIR / name).write_bytes(content)
        print(f"wrote {OUTPUT_DIR / name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
