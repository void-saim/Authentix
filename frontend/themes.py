"""Light and dark themes: palettes, QSS generation, fonts, motion and persisted mode."""

import os

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication
from PySide6.QtWidgets import QApplication, QWidget

MODES = ("light", "dark", "system")
SETTINGS_KEY = "theme/mode"
DEFAULT_MODE = "system"

# Text uses the system sans-serif (no family is set anywhere). URLs, scores and
# timestamps use the system fixed font through mono_font().
FONT_NOTE = "System sans-serif for text; system fixed-pitch font (mono_font) for URLs, scores and times."

LIGHT = {
    "sidebar": "#e6ecec",
    "canvas": "#f4f6f6",
    "card": "#ffffff",
    "window": "#f4f6f6",
    "surface": "#ffffff",
    "input": "#ffffff",
    "border": "#aab4b8",
    "text": "#1b2528",
    "muted": "#4f5d62",
    "accent": "#0d9488",
    "accent_ink": "#0f766e",
    "accent_text": "#021a17",
    "focus": "#0d9488",
    "selection": "#0d9488",
    "selection_text": "#021a17",
    "disabled": "#6b7780",
    "safe": "#15803d",
    "suspicious": "#b45309",
    "dangerous": "#b91c1c",
}

DARK = {
    "sidebar": "#0f1416",
    "canvas": "#14191b",
    "card": "#1c2326",
    "window": "#14191b",
    "surface": "#1c2326",
    "input": "#11171a",
    "border": "#4a575c",
    "text": "#e6edef",
    "muted": "#a3b1b6",
    "accent": "#14b8a6",
    "accent_ink": "#14b8a6",
    "accent_text": "#021a17",
    "focus": "#5eead4",
    "selection": "#14b8a6",
    "selection_text": "#021a17",
    "disabled": "#7d8b91",
    "safe": "#4ade80",
    "suspicious": "#fbbf24",
    "dangerous": "#f87171",
}

LEVEL_KEYS = {"Safe": "safe", "Suspicious": "suspicious", "Dangerous": "dangerous"}

# Slightly darker/lighter accent for primary-button hover (flat colours only).
_HOVER = {"light": "#0b7f74", "dark": "#2dd4bf"}

_active_palette = LIGHT

# ---- motion switch ----
_motion_enabled = os.environ.get("AUTHENTIX_REDUCED_MOTION", "") != "1"


def motion_enabled() -> bool:
    """Return True when animations may run."""
    return _motion_enabled


def set_motion_enabled(enabled: bool) -> None:
    """Turn animations on or off (off makes every duration 0)."""
    global _motion_enabled
    _motion_enabled = bool(enabled)


def animation_duration(ms: int) -> int:
    """Return ms, or 0 when motion is disabled."""
    return int(ms) if _motion_enabled else 0


def mono_font() -> QFont:
    """Return the system fixed-pitch font at the application's point size."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    size = QGuiApplication.font().pointSizeF()
    if size > 0:
        font.setPointSizeF(size)
    font.setFixedPitch(True)
    return font


def _luminance(hex_color: str) -> float:
    """Return the WCAG relative luminance of a #rrggbb color."""
    value = hex_color.lstrip("#")
    channels = []
    for i in (0, 2, 4):
        c = int(value[i:i + 2], 16) / 255
        channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    r, g, b = channels
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Return the WCAG contrast ratio between two #rrggbb colors."""
    a, b = _luminance(fg_hex), _luminance(bg_hex)
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)


def build_qss(p: dict) -> str:
    """Generate the application stylesheet from a palette dict."""
    hover = _HOVER["dark"] if p["card"] == DARK["card"] else _HOVER["light"]
    return f"""
QMainWindow, QDialog {{ background: {p['canvas']}; color: {p['text']}; }}
QWidget {{ color: {p['text']}; }}
QMainWindow > QWidget {{ background: {p['canvas']}; }}
QStackedWidget {{ background: {p['canvas']}; }}
QWidget#canvas {{ background: {p['canvas']}; }}
QWidget#sidebar {{ background: {p['sidebar']}; }}
QSplitter::handle {{ background: transparent; }}
QWidget#header, QWidget#headerBar {{ background: {p['sidebar']}; border-bottom: 1px solid {p['border']}; }}
QFrame#card, QFrame#panel {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 8px; }}
QFrame#dropZone {{ background: {p['card']}; border: 1px dashed {p['border']}; border-radius: 8px; }}
QFrame#dropZone:focus {{ border: 2px solid {p['focus']}; }}
QFrame#dropZone[dragActive="true"] {{ border: 2px dashed {p['accent']}; }}
QFrame#thumbFrame {{ background: {p['input']}; border: 1px solid {p['border']}; border-radius: 6px; }}
QPushButton#browseButton {{ color: {p['accent_ink']}; border: 1px solid {p['accent']}; font-weight: bold; padding: 6px 20px; }}
QPushButton#browseButton:focus {{ border: 2px solid {p['focus']}; }}
QLabel {{ background: transparent; }}
QLabel#titleLabel {{ font-size: 14pt; font-weight: bold; }}
QLabel#subtitleLabel {{ color: {p['muted']}; font-size: 9pt; }}
QLabel#fieldLabel, QLabel#xaiHeading {{ color: {p['muted']}; font-size: 9pt; font-weight: bold; }}
QLabel#hintLabel {{ color: {p['muted']}; font-size: 9pt; }}
QLabel#hintLabel[over="true"] {{ color: {p['dangerous']}; }}
QLabel#mutedLabel {{ color: {p['muted']}; }}
QLabel#errorLabel {{ color: {p['dangerous']}; }}
QLabel#levelLabel {{ font-size: 14pt; font-weight: bold; }}
QLabel#errorTitle {{ font-size: 12pt; font-weight: bold; }}
QLabel#checkRow {{ color: {p['muted']}; font-size: 9pt; }}
QLabel#checkRow[status="flagged"], QLabel#checkRow[status="denied"] {{ color: {p['dangerous']}; }}
QLabel#checkRow[status="not reached"], QLabel#checkRow[status="not verified"], QLabel#checkRow[status="problem found"] {{ color: {p['suspicious']}; }}
QLabel#checkRow[status="no match"], QLabel#checkRow[status="verified"], QLabel#checkRow[status="ok"] {{ color: {p['safe']}; }}
QLabel#checkRow[status="no key"], QLabel#checkRow[status="skipped"] {{ color: {p['muted']}; }}
QLabel#modeLabel {{ background: {p['card']}; color: {p['muted']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 1px 8px; font-size: 9pt; font-weight: bold; }}
QLabel#modeLabel[variant="on"] {{ color: {p['accent_ink']}; border-color: {p['accent']}; }}
QLabel#modeLabel[variant="off"] {{ color: {p['muted']}; border-color: {p['border']}; }}
QLabel#enginePill {{ background: {p['card']}; color: {p['muted']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 1px 8px; font-size: 9pt; font-weight: bold; }}
QLabel#enginePill[variant="on"] {{ color: {p['accent_ink']}; border-color: {p['accent']}; }}
QLabel#offlineBadge {{ background: {p['card']}; color: {p['suspicious']}; border: 1px solid {p['suspicious']}; border-radius: 6px; padding: 1px 8px; font-size: 9pt; font-weight: bold; }}
QLabel#latencyLabel, QLabel#quickMarkLabel {{ color: {p['muted']}; font-size: 9pt; }}
#reasonsScroll, #reasonsBody, #reasonRow {{ background: transparent; border: none; }}
QLabel#impactTag {{ background: {p['canvas']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 0px 6px; font-size: 9pt; }}
QLabel#pill {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 999px; padding: 2px 8px; font-size: 9pt; font-weight: bold; }}
QLabel#pill[variant="on"] {{ color: {p['accent_ink']}; border-color: {p['accent']}; }}
QLabel#pill[variant="off"] {{ color: {p['muted']}; border-color: {p['border']}; }}
QLabel#pill[variant="safe"] {{ color: {p['safe']}; border-color: {p['safe']}; }}
QLabel#pill[variant="suspicious"] {{ color: {p['suspicious']}; border-color: {p['suspicious']}; }}
QLabel#pill[variant="dangerous"] {{ color: {p['dangerous']}; border-color: {p['dangerous']}; }}
QPushButton#pill {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 8px; padding: 2px 10px; font-size: 9pt; font-weight: bold; }}
QPushButton#pill[variant="on"] {{ color: {p['accent_ink']}; border-color: {p['accent']}; }}
QPushButton#pill[variant="off"] {{ color: {p['muted']}; border-color: {p['border']}; }}
QPushButton#pill:hover {{ border-color: {p['accent']}; }}
QPushButton#pill:focus {{ border: 2px solid {p['focus']}; }}
QLabel#chip {{ background: {p['card']}; color: {p['muted']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 1px 6px; font-size: 9pt; }}
QMenuBar {{ background: {p['sidebar']}; color: {p['text']}; padding: 4px; }}
QMenuBar::item {{ padding: 4px 8px; border-radius: 6px; background: transparent; }}
QMenuBar::item:selected {{ background: {p['selection']}; color: {p['selection_text']}; }}
QMenu {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 4px; }}
QMenu::item {{ padding: 4px 8px; border: 2px solid transparent; border-radius: 6px; }}
QMenu::item:selected {{ background: {p['selection']}; color: {p['selection_text']}; border: 2px solid {p['focus']}; }}
QMenu::item:disabled {{ color: {p['disabled']}; }}
QStatusBar {{ background: {p['sidebar']}; color: {p['muted']}; border-top: 1px solid {p['border']}; }}
QListWidget, QPlainTextEdit, QLineEdit, QComboBox, QTableView {{
    background: {p['input']}; color: {p['text']}; border: 1px solid {p['border']};
    border-radius: 6px; padding: 4px; selection-background-color: {p['selection']};
    selection-color: {p['selection_text']};
}}
QListWidget::item {{ padding: 4px 8px; border-radius: 6px; }}
QListWidget::item:selected {{ background: {p['accent']}; color: {p['accent_text']}; }}
QListWidget:focus, QPlainTextEdit:focus, QLineEdit:focus, QComboBox:focus, QTableView:focus {{
    border: 2px solid {p['focus']};
}}
QListWidget#toolList, QListWidget#navRail {{ background: {p['sidebar']}; border: none; border-right: 1px solid {p['border']}; border-radius: 0; padding: 8px 4px; outline: none; }}
QListWidget#toolList:focus, QListWidget#navRail:focus {{ border: none; border-right: 2px solid {p['focus']}; }}
QListWidget#toolList::item, QListWidget#navRail::item {{ padding: 10px 12px; border-left: 3px solid transparent; border-radius: 6px; color: {p['text']}; background: transparent; }}
QListWidget#toolList::item:hover, QListWidget#navRail::item:hover {{ background: {p['canvas']}; }}
QListWidget#toolList::item:selected, QListWidget#navRail::item:selected {{ background: {p['card']}; color: {p['text']}; font-weight: bold; border-left: 3px solid {p['accent']}; }}
QListWidget#toolList::item:selected:focus, QListWidget#navRail::item:selected:focus {{ border: 2px solid {p['focus']}; border-left: 3px solid {p['accent']}; }}
QComboBox QAbstractItemView {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; selection-background-color: {p['selection']}; selection-color: {p['selection_text']}; }}
QPushButton {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 4px 12px; }}
QPushButton:hover {{ border-color: {p['accent']}; }}
QPushButton:focus {{ border: 2px solid {p['focus']}; }}
QPushButton:disabled {{ color: {p['disabled']}; border-color: {p['border']}; }}
QPushButton#primaryButton, QPushButton:default {{ background: {p['accent']}; color: {p['accent_text']}; border: 1px solid {p['accent']}; font-weight: bold; }}
QPushButton#primaryButton:hover, QPushButton:default:hover {{ background: {hover}; border-color: {hover}; }}
QPushButton#primaryButton:focus, QPushButton:default:focus {{ border: 2px solid {p['focus']}; }}
QPushButton#primaryButton:disabled, QPushButton:default:disabled {{ background: {p['card']}; color: {p['disabled']}; border: 1px solid {p['border']}; }}
QPushButton#ghostButton {{ background: transparent; color: {p['accent_ink']}; border: 1px solid transparent; padding: 2px 6px; }}
QPushButton#ghostButton:hover {{ background: {p['sidebar']}; border-color: {p['border']}; }}
QPushButton#ghostButton:focus {{ border: 2px solid {p['focus']}; }}
QPushButton#ghostButton:disabled {{ color: {p['disabled']}; }}
QPushButton#modelMetricsButton {{ background: transparent; color: {p['accent_ink']}; border: 1px solid transparent; padding: 2px 6px; }}
QPushButton#modelMetricsButton:hover {{ background: {p['sidebar']}; border-color: {p['border']}; }}
QPushButton#modelMetricsButton:focus {{ border: 2px solid {p['focus']}; }}
QHeaderView::section {{ background: {p['card']}; color: {p['text']}; border: none; border-bottom: 1px solid {p['border']}; padding: 4px 8px; }}
QTableView {{ gridline-color: {p['border']}; alternate-background-color: {p['card']}; }}
QFrame#historyFrame {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 8px; }}
QScrollBar:vertical {{ background: {p['canvas']}; width: 12px; border: none; }}
QScrollBar:horizontal {{ background: {p['canvas']}; height: 12px; border: none; }}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{ background: {p['border']}; border-radius: 6px; min-height: 24px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QProgressBar {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 6px; text-align: center; color: {p['text']}; }}
QProgressBar::chunk {{ background: {p['accent']}; border-radius: 5px; }}
QToolTip {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; padding: 4px; }}
"""


def resolve_mode(mode: str) -> str:
    """Map "light", "dark" or "system" to "light" or "dark"."""
    if mode == "dark":
        return "dark"
    if mode == "system":
        scheme = QGuiApplication.styleHints().colorScheme()
        return "dark" if scheme == Qt.ColorScheme.Dark else "light"
    return "light"


def current_palette() -> dict:
    """Return the palette most recently applied."""
    return _active_palette


def level_colour(level: str, palette: dict | None = None) -> str:
    """Return the hex colour for a level from palette (default: current_palette())."""
    if level not in LEVEL_KEYS:
        raise ValueError(f"unknown level: {level!r}")
    p = current_palette() if palette is None else palette
    return p[LEVEL_KEYS[level]]


def apply_theme(target: QApplication | QWidget, mode: str) -> str:
    """Apply Fusion plus the stylesheet for mode; return the resolved mode."""
    global _active_palette
    resolved = resolve_mode(mode)
    _active_palette = DARK if resolved == "dark" else LIGHT
    QApplication.setStyle("Fusion")
    target.setStyleSheet(build_qss(_active_palette))
    return resolved


def load_saved_mode() -> str:
    """Return the saved mode, or "system" if missing or invalid."""
    value = QSettings("Authentix", "Authentix").value(SETTINGS_KEY, DEFAULT_MODE)
    return value if value in MODES else DEFAULT_MODE


def save_mode(mode: str) -> None:
    """Persist a valid mode; ignore anything else."""
    if mode in MODES:
        settings = QSettings("Authentix", "Authentix")
        settings.setValue(SETTINGS_KEY, mode)
        settings.sync()
