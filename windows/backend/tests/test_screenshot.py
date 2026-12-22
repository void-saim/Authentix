"""Tests for ScreenshotAnalyzer. All fixtures are built in memory with Pillow."""
from __future__ import annotations

import io

import pytest
from PIL import Image

from backend.core import screenshot as ss
from backend.core.screenshot import MAX_FILE_BYTES, ScreenshotAnalyzer
from backend.exceptions import InvalidInputError, UnsupportedFileError
from backend.tests.helpers import checker_image, flat_image, jpeg_with_software, noise_bytes, to_bytes

MISSING_EXIF = "No camera or editing metadata was found, which is common for screenshots."
EDITING_PREFIX = "The image metadata names photo-editing software"


@pytest.fixture
def analyzer() -> ScreenshotAnalyzer:
    return ScreenshotAnalyzer()


def test_plain_png_is_safe_with_only_missing_exif(analyzer):
    report = analyzer.analyze(to_bytes(flat_image()))
    assert report.score == 5
    assert report.level == "Safe"
    assert report.reasons == [MISSING_EXIF]


@pytest.mark.parametrize(
    "software",
    ["Adobe Photoshop 25.0", "GIMP 2.10", "Canva", "Snapseed 2.0",
     "Adobe Lightroom 7", "Pixlr X", "PHOTOSHOP", "gimp"],
)
def test_editing_software_adds_40(analyzer, software):
    report = analyzer.analyze(jpeg_with_software(software))
    assert report.score == 40
    assert report.reasons[0].startswith(EDITING_PREFIX)
    assert "not proof" in report.reasons[0]


def test_non_editing_software_adds_nothing(analyzer):
    report = analyzer.analyze(jpeg_with_software("Android 14"))
    assert report.score == 0
    assert report.reasons == []


def test_real_ela_high_on_checkerboard(analyzer):
    report = analyzer.analyze(to_bytes(checker_image()))
    assert report.score == 25  # ELA high 20 + missing EXIF 5
    assert any("strong uneven" in r for r in report.reasons)


def test_highest_reachable_score_is_suspicious(analyzer):
    """Editing tag (40) + ELA high (20) = 60. Missing-EXIF cannot co-occur."""
    report = analyzer.analyze(jpeg_with_software("Adobe Photoshop 25.0", checker_image()))
    assert report.score == 60
    assert report.level == "Suspicious"


@pytest.mark.parametrize(
    "high_mean,high_max,moderate_mean,points,marker",
    [
        (0, 0, 0, 20, "strong uneven"),       # everything counts as high
        (1000, 1000, 0, 10, "some uneven"),   # only moderate can fire
        (1000, 1000, 1000, 0, None),          # nothing fires
    ],
)
def test_ela_thresholds_via_constants(
    analyzer, monkeypatch, high_mean, high_max, moderate_mean, points, marker
):
    monkeypatch.setattr(ss, "ELA_HIGH_MEAN", high_mean)
    monkeypatch.setattr(ss, "ELA_HIGH_MAX", high_max)
    monkeypatch.setattr(ss, "ELA_MODERATE_MEAN", moderate_mean)
    report = analyzer.analyze(jpeg_with_software("Android 14"))
    assert report.score == points
    if marker:
        assert len(report.reasons) == 1 and marker in report.reasons[0]
    else:
        assert report.reasons == []


def test_ela_constants_match_spec():
    assert (ss.ELA_HIGH_MEAN, ss.ELA_HIGH_MAX, ss.ELA_MODERATE_MEAN) == (8, 150, 4)
    assert ss.ELA_QUALITY == 90


def test_reason_wording_is_hedged():
    for rule in ss._RULES:
        text = rule.reason.casefold()
        assert "edited" not in text and "tampered" not in text
    ela_reasons = [r.reason for r in ss._RULES if "Compression" in r.reason]
    assert len(ela_reasons) == 2
    assert all("inconclusive" in r for r in ela_reasons)


def test_png_renamed_jpg_is_accepted(analyzer, tmp_path):
    path = tmp_path / "shot.jpg"
    path.write_bytes(to_bytes(flat_image()))
    assert analyzer.analyze(path).score == 5


def test_path_input_png(analyzer, tmp_path):
    path = tmp_path / "shot.PNG"
    path.write_bytes(to_bytes(flat_image()))
    assert analyzer.analyze(str(path)).score == 5


def test_gif_path_unsupported(analyzer, tmp_path):
    path = tmp_path / "anim.gif"
    path.write_bytes(to_bytes(flat_image(), "GIF"))
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


@pytest.mark.parametrize("fmt", ["GIF", "BMP"])
def test_other_format_bytes_unsupported(analyzer, fmt):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(to_bytes(flat_image(), fmt))


def test_gif_renamed_png_unsupported(analyzer, tmp_path):
    path = tmp_path / "anim.png"
    path.write_bytes(to_bytes(flat_image(), "GIF"))
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


def test_text_renamed_png_unsupported(analyzer, tmp_path):
    path = tmp_path / "notes.png"
    path.write_text("this is not an image\n" * 20)
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


def test_junk_bytes_unsupported(analyzer):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(noise_bytes(4096))


def test_missing_file_unsupported(analyzer, tmp_path):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(tmp_path / "missing.png")


def test_oversize_file_unsupported(analyzer, tmp_path):
    path = tmp_path / "big.png"
    path.write_bytes(b"\0" * (MAX_FILE_BYTES + 1))
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


def test_oversize_bytes_unsupported(analyzer):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(b"\0" * (MAX_FILE_BYTES + 1))


@pytest.mark.parametrize("data", [b"", bytearray(), "", "   ", None, 3.5, ["a.png"]])
def test_invalid_input(analyzer, data):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(data)


def test_empty_file_is_invalid(analyzer, tmp_path):
    path = tmp_path / "empty.png"
    path.write_bytes(b"")
    with pytest.raises(InvalidInputError):
        analyzer.analyze(path)


def test_pixel_limit_constant():
    assert ss.MAX_IMAGE_PIXELS == 50_000_000


@pytest.mark.parametrize("limit", [10_000, 30_000])
def test_decompression_bomb_unsupported(analyzer, monkeypatch, limit):
    """Over 2x the limit raises DecompressionBombError; 1x-2x warns. Both rejected."""
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", limit)
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(to_bytes(flat_image(200)))


def test_nothing_written_to_disk(analyzer, tmp_path, monkeypatch):
    path = tmp_path / "shot.png"
    path.write_bytes(to_bytes(checker_image()))
    before = sorted(tmp_path.iterdir())
    targets: list[object] = []
    real_save = Image.Image.save

    def spy_save(self, fp, *args, **kwargs):
        targets.append(fp)
        return real_save(self, fp, *args, **kwargs)

    monkeypatch.setattr(Image.Image, "save", spy_save)
    analyzer.analyze(path)
    assert sorted(tmp_path.iterdir()) == before
    assert targets and all(isinstance(t, io.BytesIO) for t in targets)


# ------------------------------------------- review fixes: bug condition C4
# Exploration tests for bugfix.md 1.5 (design.md Property 4).

import random  # noqa: E402

from PIL.PngImagePlugin import PngInfo  # noqa: E402

from backend.core.patterns import EDITING_SOFTWARE  # noqa: E402


def _xmp_attr(tool: str) -> str:
    return (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
        f'xmp:CreatorTool="{tool}"/></rdf:RDF></x:xmpmeta>'
    )


def _xmp_element(tool: str) -> str:
    return (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
        f"<xmp:CreatorTool>{tool}</xmp:CreatorTool></rdf:Description>"
        "</rdf:RDF></x:xmpmeta>"
    )


def _png(image, text_software=None, xmp=None, exif_software=None) -> bytes:
    info = PngInfo()
    if text_software is not None:
        info.add_text("Software", text_software)
    if xmp is not None:
        info.add_itxt("XML:com.adobe.xmp", xmp)
    kwargs = {"pnginfo": info}
    if exif_software is not None:
        exif = Image.Exif()
        exif[0x0131] = exif_software
        kwargs["exif"] = exif.tobytes()
    return to_bytes(image, "PNG", **kwargs)


def _editing_count(report) -> int:
    return sum(r.startswith(EDITING_PREFIX) for r in report.reasons)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"text_software": "GIMP 2.10.36"},
        {"xmp": _xmp_attr("Adobe Photoshop 25.0")},
        {"xmp": _xmp_element("GIMP 2.10")},
    ],
    ids=["png-text-gimp", "xmp-attr-photoshop", "xmp-element-gimp"],
)
def test_png_metadata_editing_tool_flagged(analyzer, kwargs):
    image = flat_image()
    baseline = analyzer.analyze(_png(image)).score
    report = analyzer.analyze(_png(image, **kwargs))
    assert _editing_count(report) == 1
    assert report.score == baseline + 40


@pytest.mark.parametrize("seed", range(8))
def test_property_editing_tool_sources_counted_once(analyzer, seed):
    """Property 4: editing tool in PNG text or XMP is flagged once.

    **Validates: Requirements 2.5, 3.6**
    """
    rng = random.Random(seed)
    image = flat_image()
    baseline = analyzer.analyze(_png(image)).score

    def tool() -> str:
        name = rng.choice(EDITING_SOFTWARE)
        return rng.choice([name, name.upper(), name.title()]) + f" {rng.randint(1, 30)}.0"

    failures = []
    # EXIF: absent, a non-editing tool, or an editing tool (the last also covers 3.6).
    for exif_kind in ("none", "plain", "tool"):
        sources = rng.choice([("text",), ("xmp",), ("text", "xmp")])
        kwargs = {}
        if "text" in sources:
            kwargs["text_software"] = tool()
        if "xmp" in sources:
            kwargs["xmp"] = rng.choice([_xmp_attr, _xmp_element])(tool())
        if exif_kind == "plain":
            kwargs["exif_software"] = "Android 14"
        elif exif_kind == "tool":
            kwargs["exif_software"] = tool()
        report = analyzer.analyze(_png(image, **kwargs))
        # baseline has the 5-point missing-EXIF rule; an EXIF block removes it
        expected = baseline + 40 - (0 if exif_kind == "none" else 5)
        if _editing_count(report) != 1 or report.score != expected:
            failures.append((kwargs, report.score, expected, _editing_count(report)))
    assert failures == []


# ------------------------------------------- review fixes: preservation (3.5, 3.6)
# Observed on unfixed code.

from backend.tests.helpers import EXIF_SOFTWARE_TAG  # noqa: E402

ELA_STRONG = "Compression analysis shows strong uneven patterns. The result is inconclusive."


@pytest.mark.parametrize(
    "image_fn, points, reasons",
    [(flat_image, 5, [MISSING_EXIF]), (checker_image, 25, [ELA_STRONG, MISSING_EXIF])],
    ids=["flat", "checker"],
)
def test_png_non_editing_tool_keeps_score(analyzer, image_fn, points, reasons):
    """A PNG naming gnome-screenshot keeps its score and missing-EXIF rule.

    **Validates: Requirements 3.5**
    """
    report = analyzer.analyze(_png(image_fn(), text_software="gnome-screenshot"))
    assert (report.score, report.reasons) == (points, reasons)


def test_jpeg_exif_and_xmp_tool_counted_once(analyzer):
    """**Validates: Requirements 3.6**"""
    exif = Image.Exif()
    exif[EXIF_SOFTWARE_TAG] = "Adobe Photoshop 25.0"
    raw = to_bytes(
        flat_image(), "JPEG", quality=100, subsampling=0, exif=exif.tobytes(),
        xmp=_xmp_attr("Adobe Photoshop 25.0").encode("utf-8"),
    )
    with Image.open(io.BytesIO(raw)) as check:
        assert "xmp" in check.info
    report = analyzer.analyze(raw)
    assert report.score == 40
    assert _editing_count(report) == 1
    assert len(report.reasons) == 1


def test_png_metadata_analysis_stays_in_memory(analyzer, tmp_path, monkeypatch):
    """**Validates: Requirements 3.5**"""
    path = tmp_path / "shot.png"
    path.write_bytes(_png(checker_image(), text_software="gnome-screenshot"))
    before = sorted(tmp_path.iterdir())
    targets: list[object] = []
    real_save = Image.Image.save

    def spy_save(self, fp, *args, **kwargs):
        targets.append(fp)
        return real_save(self, fp, *args, **kwargs)

    monkeypatch.setattr(Image.Image, "save", spy_save)
    assert analyzer.analyze(path).score == 25
    assert sorted(tmp_path.iterdir()) == before
    assert targets and all(isinstance(t, io.BytesIO) for t in targets)


# ------------------------------------------- review fixes: _metadata_software (3.3)


def _open(raw: bytes) -> Image.Image:
    image = Image.open(io.BytesIO(raw))
    image.load()
    return image


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        ({}, ""),
        ({"exif_software": "Adobe Photoshop 25.0"}, "Adobe Photoshop 25.0"),
        ({"text_software": "GIMP 2.10.36"}, "GIMP 2.10.36"),
        ({"xmp": _xmp_attr("Adobe Photoshop 25.0")}, "Adobe Photoshop 25.0"),
        ({"xmp": _xmp_element("GIMP 2.10")}, "GIMP 2.10"),
        (
            {"exif_software": "Android 14", "text_software": "GIMP 2.10",
             "xmp": _xmp_attr("Pixlr X")},
            "Android 14 GIMP 2.10 Pixlr X",
        ),
    ],
    ids=["none", "exif", "png-text", "xmp-attr", "xmp-element", "all-sources"],
)
def test_metadata_software_sources(kwargs, expected):
    assert ss._metadata_software(_open(_png(flat_image(), **kwargs))) == expected


@pytest.mark.parametrize("key", ["XML:com.adobe.xmp", "xmp"])
@pytest.mark.parametrize("as_bytes", [False, True], ids=["str", "bytes"])
@pytest.mark.parametrize("form", [_xmp_attr, _xmp_element], ids=["attr", "element"])
def test_xmp_creator_tool_bytes_or_str(key, as_bytes, form):
    image = flat_image()
    text = form("GIMP 2.10")
    image.info[key] = text.encode("utf-8") if as_bytes else text
    assert ss._xmp_creator_tool(image) == "GIMP 2.10"


@pytest.mark.parametrize(
    "key, value",
    [("XML:com.adobe.xmp", _xmp_element("GIMP 2.10")),
     ("xmp", _xmp_attr("GIMP 2.10").encode("utf-8"))],
    ids=["png-str", "jpeg-bytes"],
)
def test_metadata_software_reads_xmp_as_pillow_stores_it(key, value):
    """Pillow stores PNG iTXt XMP as str and JPEG XMP as bytes."""
    image = flat_image()
    image.info[key] = value
    assert ss._metadata_software(image) == "GIMP 2.10"


def test_xmp_without_creator_tool_gives_empty_string():
    image = flat_image()
    image.info["xmp"] = b"<x:xmpmeta>\xff\xfe no tool here</x:xmpmeta>"
    assert ss._xmp_creator_tool(image) == ""


# ------------------------------------------- task 3.3: validation by header, size, errors

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402


@pytest.mark.parametrize("suffix", [".dat", ".txt", "", ".bin"])
@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_valid_image_accepted_under_any_suffix(analyzer, tmp_path, suffix, fmt):
    path = tmp_path / f"shot{suffix}"
    path.write_bytes(to_bytes(flat_image(), fmt))
    assert analyzer.analyze(path).level == "Safe"


@pytest.mark.parametrize("fmt", ["BMP", "TIFF", "WEBP"])
@pytest.mark.parametrize("suffix", [".png", ".jpg"])
def test_other_formats_rejected_by_header_in_files(analyzer, tmp_path, fmt, suffix):
    path = tmp_path / f"x{suffix}"
    path.write_bytes(to_bytes(flat_image(), fmt))
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


def test_truncated_png_unsupported(analyzer):
    raw = to_bytes(checker_image())
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(raw[: len(raw) // 2])


def _padded_png(total: int) -> bytes:
    raw = to_bytes(flat_image())
    return raw + b"\0" * (total - len(raw))  # trailing bytes after IEND


def test_exactly_max_size_accepted_bytes_and_file(analyzer, tmp_path):
    raw = _padded_png(MAX_FILE_BYTES)
    assert len(raw) == MAX_FILE_BYTES
    assert analyzer.analyze(raw).score == 5
    path = tmp_path / "edge.png"
    path.write_bytes(raw)
    assert analyzer.analyze(path).score == 5


def test_one_byte_over_max_rejected_bytes_and_file(analyzer, tmp_path):
    raw = _padded_png(MAX_FILE_BYTES + 1)
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(raw)
    path = tmp_path / "over.png"
    path.write_bytes(raw)
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


def test_directory_path_unsupported_without_path_in_message(analyzer, tmp_path):
    folder = tmp_path / "secret_folder_name.png"
    folder.mkdir()
    with pytest.raises(UnsupportedFileError) as info:
        analyzer.analyze(folder)
    assert "secret_folder_name" not in info.value.user_message
    assert str(tmp_path) not in info.value.user_message


def test_missing_file_message_has_no_path(analyzer, tmp_path):
    with pytest.raises(UnsupportedFileError) as info:
        analyzer.analyze(tmp_path / "ghost_file.png")
    assert "ghost_file" not in info.value.user_message


def test_unreadable_file_unsupported_without_path(analyzer, tmp_path, monkeypatch):
    path = tmp_path / "locked_file.png"
    path.write_bytes(to_bytes(flat_image()))
    real_open = type(path).open

    def deny(self, *args, **kwargs):
        if self.name == "locked_file.png":
            raise PermissionError(13, "denied", str(self))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(type(path), "open", deny)
    with pytest.raises(UnsupportedFileError) as info:
        analyzer.analyze(path)
    assert "locked_file" not in info.value.user_message


def test_pixel_limit_is_shared_with_qr_module():
    from backend.core import qr

    assert qr.MAX_IMAGE_PIXELS == ss.MAX_IMAGE_PIXELS == 50_000_000
    assert Image.MAX_IMAGE_PIXELS == 50_000_000


@settings(max_examples=100, deadline=None)
@given(
    suffix=st.sampled_from(["", ".png", ".jpg", ".jpeg", ".gif", ".dat", ".TXT"]),
    kind=st.sampled_from(["PNG", "JPEG", "GIF", "BMP", "junk", "truncated"]),
)
def test_property_file_type_is_decided_by_content(tmp_path_factory, suffix, kind):
    """Feature: authentix-upgrade, Property 20: File type is decided by content

    **Validates: Requirements 18.1, 18.2, 18.3**
    """
    if kind in ("PNG", "JPEG", "GIF", "BMP"):
        raw = to_bytes(flat_image(), kind)
    elif kind == "junk":
        raw = noise_bytes(512)
    else:
        raw = to_bytes(flat_image())[:30]
    path = tmp_path_factory.mktemp("p20") / f"f{suffix}"
    path.write_bytes(raw)
    analyzer = ScreenshotAnalyzer()
    if kind in ("PNG", "JPEG"):
        assert analyzer.analyze(path).level in ("Safe", "Suspicious", "Dangerous")
    else:
        with pytest.raises(UnsupportedFileError):
            analyzer.analyze(path)


# ------------------------------------------- task 3.4: metadata and ELA audit

import re  # noqa: E402
from pathlib import Path  # noqa: E402


def _transparent_mock(mode: str = "RGBA", hidden=(0, 0, 0)) -> Image.Image:
    """Light UI-like panel with fully transparent margins."""
    from PIL import ImageDraw

    image = Image.new("RGBA", (120, 90), (*hidden, 0))
    draw = ImageDraw.Draw(image)
    draw.rectangle((15, 15, 105, 75), fill=(245, 247, 250, 255))
    draw.rectangle((20, 20, 100, 30), fill=(225, 230, 240, 255))
    if mode == "LA":
        return image.convert("LA")
    if mode == "P":
        return image.convert("P")
    return image


def _white_composite(image: Image.Image) -> Image.Image:
    rgba = image.convert("RGBA")
    white = Image.new("RGB", rgba.size, (255, 255, 255))
    white.paste(rgba, mask=rgba.getchannel("A"))
    return white


def test_calibrate_comment_sits_on_or_above_ela_constants():
    source = Path(ss.__file__).read_text(encoding="utf-8").splitlines()
    index = next(i for i, line in enumerate(source) if line.startswith("ELA_HIGH_MEAN"))
    window = source[max(0, index - 2): index + 1]
    assert any("# calibrate on real screenshots before final demo" in line for line in window)


@pytest.mark.parametrize("mode", ["RGBA", "LA"])
def test_ela_composites_transparency_on_white(mode):
    image = _transparent_mock(mode)
    assert ScreenshotAnalyzer._ela(image) == ScreenshotAnalyzer._ela(_white_composite(image))
    assert ScreenshotAnalyzer._flatten_on_white(image).getpixel((0, 0)) == (255, 255, 255)


def test_ela_composites_palette_transparency_on_white():
    palette = Image.new("P", (40, 40), 0)
    palette.putpalette([0, 0, 0, 200, 200, 200] + [0] * 762)
    palette.info["transparency"] = 0
    assert ScreenshotAnalyzer._flatten_on_white(palette).getpixel((0, 0)) == (255, 255, 255)


def test_ela_opaque_palette_image_unchanged():
    image = flat_image(40).convert("P")
    assert ScreenshotAnalyzer._flatten_on_white(image).size == (40, 40)


def test_transparent_png_is_not_flagged_by_ela(analyzer):
    report = analyzer.analyze(to_bytes(_transparent_mock()))
    assert not any("uneven" in r for r in report.reasons)


def test_ela_downscales_large_images_only_for_ela(analyzer, monkeypatch):
    monkeypatch.setattr(ss, "ELA_MAX_SIDE", 50)
    raw = to_bytes(flat_image(200))
    sizes: list[tuple[int, int]] = []
    real_save = Image.Image.save

    def spy(self, fp, *args, **kwargs):
        if isinstance(fp, io.BytesIO):
            sizes.append(self.size)
        return real_save(self, fp, *args, **kwargs)

    monkeypatch.setattr(Image.Image, "save", spy)
    assert analyzer.analyze(raw).score == 5
    assert sizes and max(max(s) for s in sizes) <= 50


@pytest.mark.parametrize("name", ["Adobe Lightroom", "SNAPSEED", "canva", "Pixlr"])
def test_png_exif_software_case_insensitive(analyzer, name):
    report = analyzer.analyze(_png(flat_image(), exif_software=name))
    assert report.score == 40 and _editing_count(report) == 1


@settings(max_examples=100, deadline=None)
@given(
    tool=st.sampled_from(list(EDITING_SOFTWARE)),
    sources=st.sets(st.sampled_from(["exif", "text", "xmp"]), min_size=1),
)
def test_property_editing_software_penalty_applies_once(tool, sources):
    """Feature: authentix-upgrade, Property 21: The editing-software penalty applies once

    **Validates: Requirements 18.5**
    """
    analyzer = ScreenshotAnalyzer()
    image = flat_image()
    baseline = analyzer.analyze(_png(image)).score  # includes missing-EXIF 5
    kwargs = {}
    if "exif" in sources:
        kwargs["exif_software"] = tool
    if "text" in sources:
        kwargs["text_software"] = tool
    if "xmp" in sources:
        kwargs["xmp"] = _xmp_attr(tool)
    report = analyzer.analyze(_png(image, **kwargs))
    assert _editing_count(report) == 1
    assert report.score == baseline + 40 - (5 if "exif" in sources else 0)


@settings(max_examples=100, deadline=None)
@given(
    width=st.integers(4, 90),
    height=st.integers(4, 90),
    hidden=st.tuples(*[st.integers(0, 255)] * 3),
    mode=st.sampled_from(["RGBA", "LA"]),
)
def test_property_ela_uses_white_background(width, height, hidden, mode):
    """Feature: authentix-upgrade, Property 22: ELA uses a white background and honest wording

    **Validates: Requirements 18.7, 18.9**
    """
    image = Image.new("RGBA", (width, height), (*hidden, 0))
    if mode == "LA":
        image = image.convert("LA")
    white = Image.new("RGB", (width, height), (255, 255, 255))
    assert ScreenshotAnalyzer._ela(image) == ScreenshotAnalyzer._ela(white)
    assert not re.search(r"edited|tampered", " ".join(r.reason for r in ss._RULES), re.I)
    assert all("inconclusive" in r.reason for r in ss._RULES if "Compression" in r.reason)
