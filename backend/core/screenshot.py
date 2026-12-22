"""Screenshot analyzer: EXIF editing-software tag, ELA and missing metadata.

Works in memory only. Findings are heuristic and always described as
inconclusive, never as proof that an image was altered.
"""

from __future__ import annotations

import io
import re
import warnings
from pathlib import Path
from typing import Any, NamedTuple

from PIL import Image, ImageChops, ImageStat

from backend.core.base import Analyzer, Rule
from backend.core.patterns import EDITING_SOFTWARE
from backend.core.report import RiskReport
from backend.exceptions import InvalidInputError, UnsupportedFileError

MAX_IMAGE_PIXELS = 50_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

MAX_FILE_BYTES = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = (".png", ".jpg", ".jpeg")
ALLOWED_FORMATS = ("PNG", "JPEG")
EXIF_SOFTWARE_TAG = 0x0131
ELA_MAX_SIDE = 2000  # performance only; thresholds are unchanged

# ELA thresholds
# calibrate on real screenshots before final demo
ELA_HIGH_MEAN = 8
ELA_HIGH_MAX = 150
ELA_MODERATE_MEAN = 4
ELA_QUALITY = 90

# XMP CreatorTool in attribute form (CreatorTool="GIMP") or element form
# (<xmp:CreatorTool>GIMP</xmp:CreatorTool>). Read from the raw XMP text because
# Image.getxmp() needs defusedxml and warns without it.
_CREATOR_TOOL_RE = re.compile(r"CreatorTool\s*(?:=\s*[\"']([^\"']*)[\"']|>\s*([^<]*)<)")
_XMP_INFO_KEYS = ("XML:com.adobe.xmp", "xmp")


def _xmp_creator_tool(image: Image.Image) -> str:
    """Return the XMP CreatorTool value, or "" when there is none."""
    for key in _XMP_INFO_KEYS:
        raw = image.info.get(key)
        if raw is None:
            continue
        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode("utf-8", errors="replace")
        else:
            text = str(raw)
        match = _CREATOR_TOOL_RE.search(text)
        if match is None:
            return ""
        return (match.group(1) or match.group(2) or "").strip()
    return ""


def _metadata_software(image: Image.Image) -> str:
    """Join the software names from EXIF 0x0131, PNG text "Software" and XMP.

    The editing-software rule runs once on the combined string, so a tool
    named in several places still adds its points only once.
    """
    exif_software = str(image.getexif().get(EXIF_SOFTWARE_TAG, "") or "")
    info_software = str(image.info.get("Software", "") or "")
    parts = (exif_software, info_software, _xmp_creator_tool(image))
    return " ".join(part for part in parts if part)


class _Findings(NamedTuple):
    """Facts extracted from one image, consumed by the rules."""

    software: str
    has_exif: bool
    ela_mean: float
    ela_max: float


def _ela_high(f: _Findings) -> bool:
    return f.ela_mean >= ELA_HIGH_MEAN or f.ela_max >= ELA_HIGH_MAX


def _ela_moderate(f: _Findings) -> bool:
    return f.ela_mean >= ELA_MODERATE_MEAN and not _ela_high(f)


def _editing_software(f: _Findings) -> bool:
    name = f.software.casefold()
    return any(tool in name for tool in EDITING_SOFTWARE)


_RULES: tuple[Rule, ...] = (
    Rule(
        40,
        "The image metadata names photo-editing software, so it may have been "
        "processed. This is not proof of changes.",
        _editing_software,
    ),
    Rule(
        20,
        "Compression analysis shows strong uneven patterns. The result is "
        "inconclusive.",
        _ela_high,
    ),
    Rule(
        10,
        "Compression analysis shows some uneven patterns. The result is "
        "inconclusive.",
        _ela_moderate,
    ),
    Rule(
        5,
        "No camera or editing metadata was found, which is common for "
        "screenshots.",
        lambda f: not f.has_exif,
    ),
)


class ScreenshotAnalyzer(Analyzer):
    """Score a PNG/JPEG screenshot given as a path or raw bytes."""

    def analyze(self, data: Any) -> RiskReport:
        self._validate(data)
        raw = self._read_bytes(data)
        image = self._open_image(raw)
        findings = self._extract(image)
        return self._run_rules(findings, _RULES)

    def _validate(self, data: Any) -> None:
        if isinstance(data, (bytes, bytearray)):
            if len(data) == 0:
                raise InvalidInputError("The image is empty.")
        elif isinstance(data, (str, Path)):
            if not str(data).strip():
                raise InvalidInputError("No file was chosen.")
        else:
            raise InvalidInputError("Provide an image file path or image bytes.")

    @staticmethod
    def _read_bytes(data: Any) -> bytes:
        if isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
            if len(raw) > MAX_FILE_BYTES:
                raise UnsupportedFileError()
            return raw
        path = Path(data)
        # The file name does not decide the type; the Pillow header does
        # (see _open_image). ALLOWED_EXTENSIONS is kept only for the GUI hint.
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise UnsupportedFileError()
            with path.open("rb") as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise UnsupportedFileError("The file could not be read.") from exc
        if len(raw) > MAX_FILE_BYTES:
            raise UnsupportedFileError()
        if not raw:
            raise InvalidInputError("The image is empty.")
        return raw

    @staticmethod
    def _open_image(raw: bytes) -> Image.Image:
        """Confirm real PNG/JPEG content, then return a fully loaded image."""
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(raw)) as probe:
                    probe.verify()
                image = Image.open(io.BytesIO(raw))
                if image.format not in ALLOWED_FORMATS:
                    raise UnsupportedFileError()
                image.load()
        except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
            raise UnsupportedFileError("The image is too large to analyze.") from exc
        except (Image.UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
            raise UnsupportedFileError() from exc
        return image

    def _extract(self, image: Image.Image) -> _Findings:
        try:
            exif = image.getexif()
            software = _metadata_software(image)
            has_exif = len(exif) > 0
            mean, peak = self._ela(image)
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            raise UnsupportedFileError() from exc
        return _Findings(software, has_exif, mean, peak)

    @staticmethod
    def _flatten_on_white(image: Image.Image) -> Image.Image:
        """Return an RGB copy; transparent pixels become white, not black.

        Plain ``convert("RGB")`` drops alpha and shows the hidden colour
        (usually black), which would add a false edge to the ELA result.
        """
        has_alpha = image.mode in ("RGBA", "LA", "PA", "La", "RGBa") or (
            image.mode == "P" and "transparency" in image.info
        )
        if not has_alpha:
            return image.convert("RGB")
        rgba = image.convert("RGBA")
        background = Image.new("RGB", rgba.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.getchannel("A"))
        return background

    @staticmethod
    def _ela(image: Image.Image) -> tuple[float, float]:
        """Return (mean, max) per-pixel difference after a JPEG q90 re-save."""
        rgb = ScreenshotAnalyzer._flatten_on_white(image)
        if max(rgb.size) > ELA_MAX_SIDE:
            rgb.thumbnail((ELA_MAX_SIDE, ELA_MAX_SIDE))
        buffer = io.BytesIO()
        rgb.save(buffer, format="JPEG", quality=ELA_QUALITY)
        buffer.seek(0)
        with Image.open(buffer) as resaved:
            diff = ImageChops.difference(rgb, resaved.convert("RGB"))
        means = ImageStat.Stat(diff).mean
        peak = max(high for _low, high in diff.getextrema())
        return sum(means) / len(means), float(peak)
