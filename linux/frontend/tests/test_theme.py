"""Theme tests: palettes, contrast, QSS, persistence, mode resolution."""

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QGuiApplication

from frontend import themes as theme
from frontend.main_window import MainWindow

PALETTES = [("light", theme.LIGHT), ("dark", theme.DARK)]


def test_palettes_have_same_keys():
    assert set(theme.LIGHT) == set(theme.DARK)


def test_contrast_ratio_known_values():
    assert theme.contrast_ratio("#000000", "#ffffff") == pytest.approx(21.0)
    assert theme.contrast_ratio("#ffffff", "#000000") == pytest.approx(21.0)
    assert theme.contrast_ratio("#336699", "#336699") == pytest.approx(1.0)


@pytest.mark.parametrize("name,p", PALETTES)
@pytest.mark.parametrize("bg", ["window", "surface", "input"])
def test_text_contrast(name, p, bg):
    """Validates: Requirements 16.5"""
    assert theme.contrast_ratio(p["text"], p[bg]) >= 4.5


@pytest.mark.parametrize("name,p", PALETTES)
def test_muted_accent_and_risk_contrast(name, p):
    """Validates: Requirements 16.5"""
    assert theme.contrast_ratio(p["muted"], p["surface"]) >= 4.5
    assert theme.contrast_ratio(p["accent_text"], p["accent"]) >= 4.5
    for key in ("safe", "suspicious", "dangerous"):
        assert theme.contrast_ratio(p[key], p["surface"]) >= 3


@pytest.mark.parametrize("name,p", PALETTES)
def test_qss_has_no_gradient_or_shadow(name, p):
    qss = theme.build_qss(p).lower()
    assert "gradient" not in qss
    assert "shadow" not in qss


def test_save_and_load_round_trip():
    for mode in theme.MODES:
        theme.save_mode(mode)
        assert theme.load_saved_mode() == mode


def test_invalid_mode_not_saved_and_invalid_stored_falls_back():
    theme.save_mode("dark")
    theme.save_mode("neon")
    assert theme.load_saved_mode() == "dark"
    settings = QSettings("Authentix", "Authentix")
    settings.setValue(theme.SETTINGS_KEY, "neon")
    settings.sync()
    assert theme.load_saved_mode() == "system"


def test_default_mode_is_system():
    assert theme.load_saved_mode() == "system"


@pytest.mark.parametrize(
    "scheme,expected",
    [(Qt.ColorScheme.Dark, "dark"), (Qt.ColorScheme.Light, "light")],
)
def test_resolve_system_mode(monkeypatch, scheme, expected):
    class Hints:
        def colorScheme(self):  # noqa: N802
            return scheme

    monkeypatch.setattr(QGuiApplication, "styleHints", staticmethod(lambda: Hints()))
    assert theme.resolve_mode("system") == expected
    assert theme.resolve_mode("dark") == "dark"
    assert theme.resolve_mode("light") == "light"


def test_apply_theme_changes_stylesheet(qapp):
    assert theme.apply_theme(qapp, "light") == "light"
    light_qss = qapp.styleSheet()
    assert theme.current_palette() is theme.LIGHT
    assert theme.apply_theme(qapp, "dark") == "dark"
    assert qapp.styleSheet() != light_qss
    assert theme.current_palette() is theme.DARK


def test_view_menu_actions_apply_and_persist(qtbot, qapp):
    window = MainWindow()
    qtbot.addWidget(window)
    assert window.theme_actions["system"].isChecked()

    window.theme_actions["dark"].trigger()
    assert theme.current_palette() is theme.DARK
    assert theme.load_saved_mode() == "dark"
    assert window.theme_actions["dark"].isChecked()
    dark_qss = qapp.styleSheet()

    window.theme_actions["light"].trigger()
    assert qapp.styleSheet() != dark_qss
    assert theme.load_saved_mode() == "light"
    assert theme.current_palette() is theme.LIGHT


def test_set_theme_ignores_unknown_mode(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)
    window.set_theme("neon")
    assert theme.load_saved_mode() == "system"


def test_window_restores_saved_mode_in_menu(qtbot):
    theme.save_mode("dark")
    window = MainWindow()
    qtbot.addWidget(window)
    assert window.theme_actions["dark"].isChecked()


# ---- Task 4.2: tonal surfaces and one teal accent ----

import colorsys

from hypothesis import given, settings
from hypothesis import strategies as st

TEXT_PAIRS = [
    ("text", "sidebar"), ("text", "canvas"), ("text", "card"), ("text", "input"),
    ("muted", "sidebar"), ("muted", "canvas"), ("muted", "card"),
    ("accent_ink", "canvas"), ("accent_ink", "card"),
    ("accent_text", "accent"), ("selection_text", "selection"),
    ("safe", "card"), ("safe", "canvas"),
    ("suspicious", "card"), ("suspicious", "canvas"),
    ("dangerous", "card"), ("dangerous", "canvas"),
]
NON_TEXT_PAIRS = [("focus", "canvas"), ("focus", "card"), ("accent", "card")]
NON_TEXT_PAIRS_FULL = NON_TEXT_PAIRS + [("border", "canvas")]


def _hue(hex_color):
    v = hex_color.lstrip("#")
    r, g, b = (int(v[i:i + 2], 16) / 255 for i in (0, 2, 4))
    return colorsys.rgb_to_hsv(r, g, b)[0] * 360


def _floor(fg):
    return 3.0 if fg in ("safe", "suspicious", "dangerous", "focus", "accent", "border") else 4.5


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(TEXT_PAIRS + NON_TEXT_PAIRS), st.sampled_from(PALETTES))
def test_property_25_palettes_meet_contrast_floor(pair, named):
    """Feature: authentix-upgrade, Property 25: Palettes meet the contrast floor.

    Validates: Requirements 21.5
    """
    fg, bg = pair
    _, p = named
    assert theme.contrast_ratio(p[fg], p[bg]) >= _floor(fg)


@pytest.mark.parametrize("name,p", PALETTES)
def test_new_keys_present_and_legacy_aliases(name, p):
    for key in ("sidebar", "canvas", "card", "accent_ink", "accent_text"):
        assert key in p
    assert p["window"] == p["canvas"]
    assert p["surface"] == p["card"]


@pytest.mark.parametrize("name,p", PALETTES)
def test_three_surfaces_distinct_and_card_has_border(name, p):
    assert len({p["sidebar"], p["canvas"], p["card"]}) == 3
    assert p["border"] not in (p["canvas"], p["card"], p["sidebar"])
    assert theme.contrast_ratio(p["border"], p["canvas"]) >= 1.5


def test_accent_values():
    assert theme.LIGHT["accent"].lower() == "#0d9488"
    assert theme.DARK["accent"].lower() == "#14b8a6"


@pytest.mark.parametrize("name,p", PALETTES)
def test_single_teal_accent_family(name, p):
    for key in ("accent", "accent_ink", "focus", "selection"):
        assert 160 <= _hue(p[key]) <= 180, key
    assert p["selection"] == p["accent"]


@pytest.mark.parametrize("name,p", PALETTES)
def test_qss_has_no_gradient_in_new_palette(name, p):
    assert "gradient" not in theme.build_qss(p).lower()


# ---- Task 4.3: QSS rebuild, fonts, motion switch ----

import re

REQUIRED_SELECTORS = [
    "QFrame#card", "QFrame#panel", "QFrame#dropZone", "QFrame#historyFrame",
    "QListWidget#toolList", "QListWidget#navRail", "QPushButton#primaryButton",
    "QPushButton#ghostButton", "QLabel#titleLabel", "QLabel#subtitleLabel",
    "QLabel#fieldLabel", "QLabel#hintLabel", "QLabel#mutedLabel",
    "QLabel#errorLabel", "QLabel#levelLabel", "QLabel#modeLabel",
    "QLabel#pill", "QLabel#chip", "QTableView", "QHeaderView::section",
    "QScrollBar", "QToolTip", "QMenu", "QStatusBar", "QProgressBar",
]


@pytest.mark.parametrize("name,p", PALETTES)
def test_qss_has_no_forbidden_effects_or_emoji(name, p):
    qss = theme.build_qss(p).lower()
    for word in ("gradient", "shadow", "glow"):
        assert word not in qss
    assert not re.search(r"[\U0001F000-\U0001FFFF\u2600-\u27BF]", qss)


@pytest.mark.parametrize("name,p", PALETTES)
def test_qss_has_required_selectors_and_palette_values(name, p):
    qss = theme.build_qss(p)
    for selector in REQUIRED_SELECTORS:
        assert selector in qss, selector
    for key in ("sidebar", "canvas", "card", "accent"):
        assert p[key] in qss
    for variant in ("on", "off", "safe", "suspicious", "dangerous"):
        assert f'[variant="{variant}"]' in qss
    assert "font-family" not in qss
    assert all(int(n) <= 14 for n in re.findall(r"font-size:\s*(\d+)pt", qss))


def test_light_and_dark_qss_differ():
    assert theme.build_qss(theme.LIGHT) != theme.build_qss(theme.DARK)


def test_mono_font_is_fixed_pitch(qapp):
    font = theme.mono_font()
    assert font.fixedPitch()
    assert isinstance(theme.FONT_NOTE, str) and theme.FONT_NOTE


def test_motion_switch():
    assert theme.motion_enabled() is False  # conftest fixture disables it
    assert theme.animation_duration(300) == 0
    theme.set_motion_enabled(True)
    assert theme.motion_enabled() is True
    assert theme.animation_duration(300) == 300
