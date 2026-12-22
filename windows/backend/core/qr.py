"""QR analyzer: decodes a QR image in memory and scores its payload."""
from __future__ import annotations

import io
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PIL import Image, UnidentifiedImageError

from backend.core.base import Analyzer
from backend.core.message import MessageAnalyzer
from backend.core.report import RiskReport
from backend.core.url import URLAnalyzer
from backend.exceptions import (
    AnalysisError,
    InvalidInputError,
    UnsupportedFileError,
)

MAX_QR_FILE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 50_000_000
MAX_REASON_PAYLOAD = 80

ZBAR_MISSING_MESSAGE = "Install zbar: sudo pacman -S zbar"
_BAD_IMAGE_MESSAGE = "Unsupported file. Use a PNG or JPEG image up to 5 MB."
_NO_QR_MESSAGE = "No QR code was found in this image."
_INVALID_MESSAGE = "Provide a QR image file or image bytes."

_URL_START_RE = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}(?:[/?#]\S*)?$",
    re.IGNORECASE,
)


def _load_zbar() -> tuple[Callable[..., Any], Any]:
    """Import pyzbar lazily; return (decode, QRCODE symbol type)."""
    try:
        from pyzbar.pyzbar import ZBarSymbol, decode
    except (ImportError, OSError):
        raise AnalysisError(ZBAR_MISSING_MESSAGE) from None
    return decode, ZBarSymbol.QRCODE


def _truncate(text: str) -> str:
    return text if len(text) <= MAX_REASON_PAYLOAD else text[:MAX_REASON_PAYLOAD] + "..."


def _looks_like_url(payload: str) -> bool:
    text = payload.strip()
    return bool(_URL_START_RE.match(text) or _BARE_DOMAIN_RE.match(text))


_ALPHA_MODES = ("RGBA", "LA", "PA", "RGBa", "La")


def _flatten_alpha(image: Image.Image) -> Image.Image:
    """Composite a transparent image onto white in memory; return others unchanged.

    pyzbar drops alpha when it converts to grayscale, so transparent pixels
    stored as black would hide the quiet zone and light modules.
    """
    if image.mode not in _ALPHA_MODES and "transparency" not in image.info:
        return image
    try:
        rgba = image.convert("RGBA")
        background = Image.new("RGBA", image.size, (255, 255, 255, 255))
        return Image.alpha_composite(background, rgba).convert("RGB")
    except (OSError, ValueError):
        raise UnsupportedFileError(_BAD_IMAGE_MESSAGE) from None


class QRAnalyzer(Analyzer):
    """Decodes a QR image and delegates the payload to the URL or message analyzer."""

    def __init__(
        self,
        url_analyzer: URLAnalyzer | None = None,
        message_analyzer: MessageAnalyzer | None = None,
        is_known_bad: Callable[[str], bool] | None = None,
    ) -> None:
        self._urls = url_analyzer or URLAnalyzer(is_known_bad)
        self._messages = message_analyzer or MessageAnalyzer(self._urls)

    def _validate(self, data: object) -> None:
        if isinstance(data, bytes):
            if not data:
                raise InvalidInputError(_INVALID_MESSAGE)
            if len(data) > MAX_QR_FILE_BYTES:
                raise UnsupportedFileError(_BAD_IMAGE_MESSAGE)
        elif isinstance(data, (str, Path)):
            if not str(data).strip():
                raise InvalidInputError(_INVALID_MESSAGE)
        else:
            raise InvalidInputError(_INVALID_MESSAGE)

    def analyze(self, data: str | Path | bytes) -> RiskReport:
        """Decode the QR code(s) in an image and score the payload."""
        return self.analyze_detailed(data)[0]

    def analyze_detailed(self, data: str | Path | bytes) -> tuple[RiskReport, list[str]]:
        """Like ``analyze`` but also return the decoded payloads scored as URLs.

        The list holds the URL text only (never image data); text payloads are
        not included. Network code stays out of this module: callers decide
        what to do with the URLs.
        """
        self._validate(data)
        raw = self._read_bytes(data)
        payloads = self._decode(_flatten_alpha(self._open_image(raw)))
        if not payloads:
            raise InvalidInputError(_NO_QR_MESSAGE)
        scored = [self._score_payload_detailed(p) for p in payloads]
        best = max((r for r, _ in scored), key=lambda r: r.score)
        urls = [u for _, u in scored if u is not None]
        if len(payloads) > 1:
            reasons = [f"The image has {len(payloads)} QR codes; showing the riskiest."]
            best = RiskReport(
                best.score, reasons + best.reasons, impacts=[None] + best.impacts
            )
        return best, urls

    @staticmethod
    def _read_bytes(data: str | Path | bytes) -> bytes:
        if isinstance(data, bytes):
            return data
        path = Path(data)
        try:
            if path.stat().st_size > MAX_QR_FILE_BYTES:
                raise UnsupportedFileError(_BAD_IMAGE_MESSAGE)
            return path.read_bytes()
        except OSError:
            raise UnsupportedFileError(_BAD_IMAGE_MESSAGE) from None

    @staticmethod
    def _open_image(raw: bytes) -> Image.Image:
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        try:
            image = Image.open(io.BytesIO(raw))
            if image.format not in ("PNG", "JPEG"):
                raise UnsupportedFileError(_BAD_IMAGE_MESSAGE)
            image.load()
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
            raise UnsupportedFileError(_BAD_IMAGE_MESSAGE) from None
        return image

    @staticmethod
    def _decode(image: Image.Image) -> list[str]:
        decode, qr_symbol = _load_zbar()
        try:
            results = decode(image, symbols=[qr_symbol])
        except (OSError, ValueError, TypeError):
            raise AnalysisError("The QR code could not be read.") from None
        return [r.data.decode("utf-8", errors="replace") for r in results]

    def _score_payload(self, payload: str) -> RiskReport:
        return self._score_payload_detailed(payload)[0]

    def _score_payload_detailed(self, payload: str) -> tuple[RiskReport, str | None]:
        """Score one payload; the second item is the URL text when scored as a URL."""
        text = payload.strip()
        if not text:
            raise InvalidInputError(_NO_QR_MESSAGE)
        if _looks_like_url(text):
            try:
                report = self._urls.analyze(text)
            except InvalidInputError:
                # Not a valid web address (e.g. https://localhost/login): score as text.
                return self._score_text(text), None
            host = URLAnalyzer.extract_host(text)
            intro = (
                f"The QR code contains a link to {_truncate(host)}."
                if host else "The QR code contains a link."
            )
            return RiskReport(
                report.score, [intro] + report.reasons, impacts=[None] + report.impacts
            ), text
        return self._score_text(text), None

    def _score_text(self, text: str) -> RiskReport:
        report = self._messages.analyze(text)
        return RiskReport(
            report.score,
            ["The QR code contains text, not a link."] + report.reasons,
            impacts=[None] + report.impacts,
        )
