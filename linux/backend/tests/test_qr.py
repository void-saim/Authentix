"""Tests for QRAnalyzer. QR fixtures are generated in memory with qrcode."""
from __future__ import annotations

import io

import pytest
from PIL import Image

from backend.core import qr as qr_module
from backend.core.qr import MAX_QR_FILE_BYTES, ZBAR_MISSING_MESSAGE, QRAnalyzer
from backend.exceptions import AnalysisError, InvalidInputError, UnsupportedFileError
from backend.tests.helpers import noise_bytes, qr_png, to_bytes, two_qr_png

SHORTENER_REASON = "The link uses a URL shortener, so its destination is hidden."


@pytest.fixture
def analyzer() -> QRAnalyzer:
    return QRAnalyzer()


def test_official_url_is_safe(analyzer):
    report = analyzer.analyze(qr_png("https://www.jazzcash.com.pk"))
    assert report.score == 0
    assert report.level == "Safe"
    assert report.reasons == ["The QR code contains a link to www.jazzcash.com.pk."]


def test_lookalike_url_is_dangerous(analyzer):
    report = analyzer.analyze(qr_png("http://jazzcash-verify.xyz/login"))
    assert report.level == "Dangerous"
    assert report.score >= 70


def test_shortened_known_bad_url_is_dangerous():
    analyzer = QRAnalyzer(is_known_bad=lambda host: host == "bit.ly")
    report = analyzer.analyze(qr_png("http://bit.ly/abc"))
    assert SHORTENER_REASON in report.reasons
    assert report.level == "Dangerous"


def test_shortened_url_without_db_hit_flags_shortener(analyzer):
    report = analyzer.analyze(qr_png("http://bit.ly/abc"))
    assert SHORTENER_REASON in report.reasons
    assert report.score == 35  # shortener 20 + no HTTPS 15


def test_file_path_input(analyzer, tmp_path):
    path = tmp_path / "code.png"
    path.write_bytes(qr_png("https://www.jazzcash.com.pk"))
    assert analyzer.analyze(path).level == "Safe"
    assert analyzer.analyze(str(path)).level == "Safe"


@pytest.mark.parametrize(
    "payload,score",
    [
        ("hello there friend", 0),
        ("Aap ne BISP 8171 inam jeeta hai, abhi click karein", 40),
    ],
)
def test_text_payload_routes_to_message_analyzer(analyzer, payload, score):
    report = analyzer.analyze(qr_png(payload))
    assert report.reasons[0] == "The QR code contains text, not a link."
    assert report.score == score


def test_multiple_codes_keep_the_riskiest(analyzer):
    report = analyzer.analyze(
        two_qr_png("https://www.jazzcash.com.pk", "http://jazzcash-verify.xyz/login")
    )
    assert report.reasons[0] == "The image has 2 QR codes; showing the riskiest."
    assert report.reasons[1] == "The QR code contains a link to jazzcash-verify.xyz."
    assert report.level == "Dangerous"


def test_payload_not_echoed_beyond_host(analyzer):
    secret = "SECRETTOKEN123"
    report = analyzer.analyze(qr_png(f"http://jazzcash-verify.xyz/login?t={secret}"))
    text = " ".join(report.reasons)
    assert secret not in text
    assert "/login" not in text
    report = analyzer.analyze(qr_png(f"my pin is {secret}"))
    assert secret not in " ".join(report.reasons)


def test_long_host_is_truncated(analyzer):
    host = "a" * 60 + "." + "b" * 60 + ".com"
    report = analyzer.analyze(qr_png(f"https://{host}/"))
    intro = report.reasons[0]
    assert host not in intro
    assert intro.endswith("....")  # 80 chars + "..." + sentence period
    assert len(intro) <= len("The QR code contains a link to .") + 83


def test_blank_image_has_no_qr(analyzer):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(to_bytes(Image.new("RGB", (200, 200), "white")))


def test_junk_bytes_unsupported(analyzer):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(noise_bytes(2048))


def test_missing_file_unsupported(analyzer, tmp_path):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(tmp_path / "missing.png")


@pytest.mark.parametrize("data", [b"", "", "   ", None, 12, ["a.png"], bytearray(b"x")])
def test_invalid_input(analyzer, data):
    with pytest.raises(InvalidInputError):
        analyzer.analyze(data)


def test_oversize_bytes_unsupported(analyzer):
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(b"\0" * (MAX_QR_FILE_BYTES + 1))


def test_oversize_file_unsupported(analyzer, tmp_path):
    path = tmp_path / "big.png"
    path.write_bytes(b"\0" * (MAX_QR_FILE_BYTES + 1))
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(path)


@pytest.mark.parametrize("error", [ImportError, OSError])
def test_missing_zbar_raises_analysis_error(analyzer, monkeypatch, error):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("pyzbar"):
            raise error("zbar shared library not found")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(AnalysisError) as info:
        analyzer.analyze(qr_png("https://www.jazzcash.com.pk"))
    assert info.value.user_message == ZBAR_MISSING_MESSAGE
    assert ZBAR_MISSING_MESSAGE == "Install zbar: sudo pacman -S zbar"


def test_load_zbar_patched_loader(analyzer, monkeypatch):
    def broken():
        raise AnalysisError(ZBAR_MISSING_MESSAGE)

    monkeypatch.setattr(qr_module, "_load_zbar", broken)
    with pytest.raises(AnalysisError) as info:
        analyzer.analyze(qr_png("hello"))
    assert info.value.user_message == "Install zbar: sudo pacman -S zbar"


def test_nothing_written_to_disk(analyzer, tmp_path, monkeypatch):
    path = tmp_path / "code.png"
    path.write_bytes(qr_png("http://jazzcash-verify.xyz/login"))
    before = sorted(tmp_path.iterdir())
    targets: list[object] = []
    real_save = Image.Image.save

    def spy_save(self, fp, *args, **kwargs):
        targets.append(fp)
        return real_save(self, fp, *args, **kwargs)

    monkeypatch.setattr(Image.Image, "save", spy_save)
    analyzer.analyze(path)
    assert sorted(tmp_path.iterdir()) == before
    assert all(isinstance(t, io.BytesIO) for t in targets)


# ------------------------------------------- review fixes: bug condition C3
# Exploration tests for bugfix.md 1.4 (design.md Property 3).

import random  # noqa: E402

from backend.tests.helpers import qr_image  # noqa: E402


def _transparent_qr(payload: str, mode: str) -> bytes:
    """QR PNG whose light pixels are fully transparent black."""
    gray = qr_image(payload).convert("L")
    alpha = gray.point(lambda v: 255 if v < 128 else 0)  # opaque on dark modules
    zero = Image.new("L", gray.size, 0)
    if mode == "RGBA":
        return to_bytes(Image.merge("RGBA", (zero, zero, zero, alpha)))
    if mode == "LA":
        return to_bytes(Image.merge("LA", (zero, alpha)))
    # P: index 0 = transparent black background, index 1 = opaque black module
    indices = alpha.point(lambda v: 1 if v else 0)
    image = Image.frombytes("P", gray.size, indices.tobytes())
    image.putpalette([0, 0, 0, 0, 0, 0] + [0, 0, 0] * 254)
    return to_bytes(image, transparency=0)


@pytest.mark.parametrize("mode", ["RGBA", "LA", "P"])
def test_transparent_qr_decodes(analyzer, mode):
    payload = "http://jazzcash-verify.xyz/login"
    raw = _transparent_qr(payload, mode)
    with Image.open(io.BytesIO(raw)) as check:
        assert check.mode == mode
        assert mode != "P" or "transparency" in check.info
    report = analyzer.analyze(raw)
    assert report.score == 95  # 75 + lure 20
    assert report.level == "Dangerous"
    assert report.to_dict() == analyzer.analyze(qr_png(payload)).to_dict()


@pytest.mark.parametrize("seed", range(4))
def test_property_transparent_qr_matches_opaque(analyzer, seed):
    """Property 3: transparent QR codes decode like the opaque image.

    **Validates: Requirements 2.4**
    """
    rng = random.Random(seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    host = "".join(rng.choice(letters) for _ in range(rng.randint(3, 10)))
    payload = f"{rng.choice(['http', 'https'])}://{host}.{rng.choice(['com', 'xyz', 'pk'])}/p"
    expected = analyzer.analyze(qr_png(payload)).to_dict()
    for mode in ("RGBA", "LA", "P"):
        assert analyzer.analyze(_transparent_qr(payload, mode)).to_dict() == expected, mode


# ------------------------------------------- review fixes: preservation (3.4)
# Observed on unfixed code: opaque RGB and L QR images decode to these reports.

_LINK = "The QR code contains a link to {}."
_OPAQUE_CASES = [
    ("https://www.jazzcash.com.pk", 0, [_LINK.format("www.jazzcash.com.pk")]),
    ("http://jazzcash-verify.xyz/login", 95, [
        _LINK.format("jazzcash-verify.xyz"),
        "The domain imitates JazzCash but is not an official domain.",
        "The domain ends in an extension often used by throwaway scam sites.",
        "The link does not use HTTPS, so the connection is not encrypted.",
        "The address contains a word often used in scam links, "
        "such as login, verify, claim or prize.",
    ]),
    ("http://bit.ly/abc", 35, [
        _LINK.format("bit.ly"), SHORTENER_REASON,
        "The link does not use HTTPS, so the connection is not encrypted.",
    ]),
    ("https://example.tk/x", 20, [
        _LINK.format("example.tk"),
        "The domain ends in an extension often used by throwaway scam sites.",
    ]),
    ("hello there friend", 0, ["The QR code contains text, not a link."]),
]


@pytest.mark.parametrize("mode", ["RGB", "L"])
@pytest.mark.parametrize("payload, points, reasons", _OPAQUE_CASES)
def test_opaque_qr_reports_unchanged(analyzer, mode, payload, points, reasons):
    """**Validates: Requirements 3.4**"""
    raw = to_bytes(qr_image(payload).convert(mode))
    with Image.open(io.BytesIO(raw)) as check:
        assert check.mode == mode and "transparency" not in check.info
    report = analyzer.analyze(raw)
    assert (report.score, report.reasons) == (points, reasons)


@pytest.mark.parametrize("seed", range(4))
def test_property_opaque_qr_matches_url_analyzer(analyzer, seed):
    """Property 9 (QR part): opaque QR link reports equal the URL report plus the intro.

    **Validates: Requirements 3.4**
    """
    from backend.core.url import URLAnalyzer

    rng = random.Random(1000 + seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    host = "".join(rng.choice(letters) for _ in range(rng.randint(3, 10)))
    host += "." + rng.choice(["com", "xyz", "pk", "tk"])
    payload = f"{rng.choice(['http', 'https'])}://{host}/p"
    url_report = URLAnalyzer().analyze(payload)
    for mode in ("RGB", "L"):
        report = analyzer.analyze(to_bytes(qr_image(payload).convert(mode)))
        assert report.score == url_report.score
        assert report.reasons == [_LINK.format(host), *url_report.reasons]


def test_blank_image_still_has_no_qr_message(analyzer):
    """**Validates: Requirements 3.4**"""
    with pytest.raises(InvalidInputError) as info:
        analyzer.analyze(to_bytes(Image.new("L", (200, 200), 255)))
    assert info.value.user_message == "No QR code was found in this image."


@pytest.mark.parametrize("mode", ["RGB", "L", "1"])
def test_flatten_alpha_returns_opaque_image_unchanged(mode):
    """Opaque images reach pyzbar as the same object. **Validates: Requirements 3.4**"""
    image = qr_image("https://www.jazzcash.com.pk").convert(mode)
    assert "transparency" not in image.info
    assert qr_module._flatten_alpha(image) is image


def test_localhost_link_payload_is_scored_as_text(analyzer):
    """A link that is not a valid web address falls back to the message path.

    **Validates: Requirements 2.4**
    """
    from backend.core.message import MessageAnalyzer

    payload = "https://localhost/login"
    report = analyzer.analyze(qr_png(payload))
    expected = MessageAnalyzer().analyze(payload)
    assert report.reasons[0] == "The QR code contains text, not a link."
    assert report.reasons[1:] == expected.reasons
    assert report.score == expected.score


# ------------------------------------------- authentix-upgrade 3.1: audit gaps
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402


def test_importing_qr_module_does_not_import_pyzbar():
    """zbar is loaded lazily: import (and construction) never touch pyzbar.

    **Validates: Requirements 17.6**
    """
    code = (
        "import sys\n"
        "from backend.core.qr import QRAnalyzer\n"
        "QRAnalyzer()\n"
        "import backend.services.scan_service\n"
        "sys.exit(1 if any(m.split('.')[0] == 'pyzbar' for m in sys.modules) else 0)\n"
    )
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=root, timeout=60, capture_output=True
    )
    assert result.returncode == 0, result.stderr.decode()


def test_gif_bytes_unsupported(analyzer):
    """**Validates: Requirements 17.1**"""
    raw = to_bytes(Image.new("RGB", (50, 50), "white"), fmt="GIF")
    with pytest.raises(UnsupportedFileError):
        analyzer.analyze(raw)


_input_text = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789-./: ", min_size=1, max_size=30
).filter(lambda s: s.strip() != "")


@settings(max_examples=25, deadline=None)
@given(payload=_input_text)
def test_property_input_forms_equivalent(tmp_path_factory, payload):
    """Feature: authentix-upgrade, Property 19: Image input forms are equivalent.

    **Validates: Requirements 17.1**
    """
    analyzer = QRAnalyzer()
    raw = qr_png(payload.strip())
    path = tmp_path_factory.mktemp("qr") / "code.png"
    path.write_bytes(raw)
    try:
        expected = analyzer.analyze(raw).to_dict()
    except (InvalidInputError, UnsupportedFileError, AnalysisError) as error:
        expected_error = type(error)
        for form in (path, str(path)):
            with pytest.raises(expected_error):
                analyzer.analyze(form)
        return
    assert analyzer.analyze(path).to_dict() == expected
    assert analyzer.analyze(str(path)).to_dict() == expected
