"""Exhibition demo samples for the "Load Demo Sample" menu (no Qt, no disk writes).

Text samples are plain strings. Image samples are bytes built in memory with
Pillow. QR images use the optional dev dependency ``qrcode``; when it is
missing the committed files in ``assets/pictures/`` are read instead, and if
those are missing too the QR samples are left out. All domains are fictional
or example-style.
"""
from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path

QR_BAD_URL = "http://jazzcash-verify.tk/x"
QR_SAFE_URL = "https://www.jazzcash.com.pk"
EDITED_SOFTWARE = "Adobe Photoshop 25.0"
_EXIF_SOFTWARE_TAG = 0x0131
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "assets" / "pictures"

BISP_SMS = (
    "Mubarak ho! Aap ne BISP 8171 se Rs 25000 inam jeeta hai. "
    "Abhi click karein http://bisp-8171-inam.xyz aur apna CNIC OTP batain. "
    "NADRA verification zaroori hai."
)
NADRA_CALL = (
    "Hello, I am calling from NADRA. Your CNIC will be blocked today. "
    "Tell me the OTP sent to your phone and install AnyDesk."
)
BENIGN_CALL = "Hello, this is a reminder that your appointment is tomorrow at 10 am. Thank you."

PRESET_OFFICIAL_URL = "https://jazzcash.com.pk"
PRESET_TYPOSQUAT_URL = "https://jazcash.cm.pk/login"
# The capital "I" stands in for the "l" of netflix (homoglyph).
PRESET_HOMOGLYPH_URL = "https://netfIix-account-verify.xyz"
PRESET_PARCEL_SMS = (
    "BISP 8171: Aap ka Rs 25000 parcel post office mein ruka hai. "
    "Delivery fee Rs 150 abhi jama karwayein http://bisp-parcel-fee.top/pay "
    "aur apna CNIC OTP batain warna parcel wapas chala jayega."
)


@dataclass(frozen=True)
class DemoSample:
    """One menu entry: what to load into which tool, and the expected level.

    ``start_scan`` is True only for the Demo-menu presets, which load the
    sample and then run the scan. The "Load Demo Sample" entries keep the
    default False and never start a scan.
    """

    label: str
    tool: str
    payload: str | bytes
    expected_level: str
    start_scan: bool = False


# Demo-menu presets (Requirement 13). Kept apart from ``samples_for`` so the
# "Load Demo Sample" menu and its tests are unchanged. ``expected_level`` is
# the level with the shipped backend/models/ and backend/data/ folders; without the trained
# artifact the homoglyph link scores lower (Suspicious).
DEMO_PRESETS: tuple[DemoSample, ...] = (
    DemoSample("Official Legitimate Site", "url", PRESET_OFFICIAL_URL, "Safe", True),
    DemoSample("Unseen Lookalike Typosquat", "url", PRESET_TYPOSQUAT_URL, "Dangerous", True),
    DemoSample("Zero-Day Homoglyph Phishing", "url", PRESET_HOMOGLYPH_URL, "Dangerous", True),
    DemoSample("Social Engineering SMS Lure", "message", PRESET_PARCEL_SMS, "Dangerous", True),
)


def demo_presets() -> list[DemoSample]:
    """The Demo-menu presets in menu order (a new list each call)."""
    return list(DEMO_PRESETS)


def _import_qrcode():
    """The ``qrcode`` module, or None when it is not installed."""
    try:
        import qrcode
    except ImportError:
        return None
    return qrcode


def _encode(image, fmt: str, **kwargs: object) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


def _qr_bytes(payload: str, file_name: str) -> bytes | None:
    qrcode = _import_qrcode()
    if qrcode is not None:
        try:
            image = qrcode.make(payload).get_image().convert("RGB")
            return _encode(image, "PNG")
        except (OSError, ValueError):
            pass
    try:
        return (SAMPLES_DIR / file_name).read_bytes()
    except OSError:
        return None


def _edited_jpeg() -> bytes | None:
    try:
        from PIL import Image
    except ImportError:
        return None
    size = 64
    image = Image.new("RGB", (size, size))
    image.putdata(
        [(255, 0, 0) if (x + y) % 2 else (0, 255, 0) for y in range(size) for x in range(size)]
    )
    exif = Image.Exif()
    exif[_EXIF_SOFTWARE_TAG] = EDITED_SOFTWARE
    return _encode(image, "JPEG", quality=100, subsampling=0, exif=exif.tobytes())


def _plain_png() -> bytes | None:
    try:
        from PIL import Image
    except ImportError:
        return None
    return _encode(Image.new("RGB", (100, 100), (240, 240, 240)), "PNG")


def samples_for(tool: str) -> list[DemoSample]:
    """Samples for one tool key; unavailable image samples are omitted."""
    if tool == "url":
        return [
            DemoSample("JazzCash lookalike link", tool,
                       "http://jazzcash-verify.xyz/login", "Dangerous"),
            DemoSample("Official domain trap link", tool,
                       "https://bisp.gov.pk.reward-claim.top/8171", "Dangerous"),
            DemoSample("Official JazzCash site", tool,
                       "https://www.jazzcash.com.pk/", "Safe"),
        ]
    if tool == "message":
        return [
            DemoSample("BISP 8171 prize SMS (Roman Urdu)", tool, BISP_SMS, "Dangerous"),
            DemoSample("Genuine OTP notice", tool,
                       "Your OTP is 4821, do not share it", "Safe"),
        ]
    if tool == "call":
        return [
            DemoSample("NADRA CNIC block call", tool, NADRA_CALL, "Dangerous"),
            DemoSample("Appointment reminder call", tool, BENIGN_CALL, "Safe"),
        ]
    out: list[DemoSample] = []
    if tool == "qr":
        for label, url, name, level in (
            ("QR code with a bad link", QR_BAD_URL, "qr_bad_url.png", "Dangerous"),
            ("QR code with the official site", QR_SAFE_URL, "qr_safe.png", "Safe"),
        ):
            data = _qr_bytes(url, name)
            if data is not None:
                out.append(DemoSample(label, tool, data, level))
    elif tool == "screenshot":
        edited = _edited_jpeg()
        if edited is not None:
            out.append(DemoSample("Photoshop-edited screenshot", tool, edited, "Suspicious"))
        plain = _plain_png()
        if plain is not None:
            out.append(DemoSample("Plain screenshot", tool, plain, "Safe"))
    return out
