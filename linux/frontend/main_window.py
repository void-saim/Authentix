"""Main application window: menus, tool pages, result panel, and history."""

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import QAction, QActionGroup, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from backend.core import patterns
from backend.core.url import URLAnalyzer
from backend.exceptions import AuthentixError
from frontend import demo_samples, themes as theme
from frontend.widgets.drop_zone import DropZone
from frontend.widgets.header_bar import HeaderBar
from frontend.widgets.history_table import HistoryTable
from frontend.widgets.model_metrics_dialog import (
    ModelMetricsDialog,
    default_metrics_path,
    load_metrics,
)
from frontend.widgets.nav_rail import NavRail
from frontend.widgets.phrase_review_dialog import PhraseReviewDialog
from frontend.widgets.result_panel import ResultPanel
from frontend.widgets.tool_card import ImageToolCard, ToolCard
from frontend.widgets.trust_marks_dialog import TrustMarksDialog
from frontend.workers import ModelUpdateWorker, ScanWorker
from backend.services.report_export import export_report
from backend.updater.sources import ALLOWED_REDIRECT_HOSTS, SOURCES

MIN_WIDTH = 900
MIN_HEIGHT = 600
FIXED_NOTE = "Scores are risk estimates, not proof."
UPDATER_TIP = "Available after the updater is installed"
NOTICE_KEY = "updates/notice_acknowledged"
NOTICE_FOOTER = (
    "The updater only downloads data and sends none of your scans, files or history. "
    "Separately, the optional online URL check (Tools > Online web check) may send "
    "a web address to Google, as described in its own notice."
)
ONLINE_KEY = "online/enabled"
ONLINE_NOTICE_KEY = "online/notice_acknowledged"
ONLINE_ENABLE_LABEL = "Enable online checks"
ONLINE_STAY_OFFLINE_LABEL = "Stay offline"
ONLINE_NOTICE_TEXT = (
    "Authentix can check suspicious links online. What is sent:\n"
    "  Google Safe Browsing: the address without its query string or fragment.\n"
    "  Google Custom Search: only the registered domain and the brand name.\n"
    "  DNS and TLS check: the host name (a direct connection to that host, "
    "no web page is requested).\n\n"
    "Official domains verified locally, message text, call scripts and images "
    "are never sent.\n\n"
    "API keys come only from the environment variables "
    "GOOGLE_SAFE_BROWSING_API_KEY, GOOGLE_CUSTOM_SEARCH_API_KEY and "
    "GOOGLE_CUSTOM_SEARCH_CX. They are never logged or stored.\n\n"
    "Online Mode can be turned off at any time in the Tools menu "
    "(Online web check)."
)
_LINK_MARKERS = ("http://", "https://", "www.")
ABOUT_TEXT = "Fraud and scam risk scoring. Scores are heuristic estimates."

# (key, list label, instruction) in display order.
TOOLS = (
    ("url", "URL", "Paste a link to check."),
    ("message", "Message", "Paste an SMS or chat message to check."),
    ("call", "Call script", "Paste the words the caller used."),
    ("qr", "QR code", "Drop a QR code image to check."),
    ("screenshot", "Screenshot", "Drop a screenshot (png, jpg) to check."),
)
TOOL_GLYPHS = {
    "url": "link",
    "message": "message",
    "call": "phone",
    "qr": "qr",
    "screenshot": "image",
}
TEXT_TOOLS = ("url", "message", "call")
IMAGE_TOOLS = ("qr", "screenshot")
_THEME_LABELS = (("light", "Light"), ("dark", "Dark"), ("system", "System"))

# Hybrid engine settings (Requirement 11.2): both default ON.
ONLINE_CHECK_KEY = "engine/online_check"
ADVANCE_MODE_KEY = "engine/advance_mode"
ONLINE_CHECK_LABEL = "Online Check (GSB)"
ADVANCE_MODE_LABEL = "Advance Mode (ML)"
UPDATE_MODEL_LABEL = "Update Model"
# Safe/Dangerous status changes of existing marks, counted against one trained_at.
MARK_CHANGES_KEY = "engine/mark_changes"
MARK_CHANGES_BASE_KEY = "engine/mark_changes_base"
RETRAIN_MAX_AGE = timedelta(hours=24)
RETRAIN_MARK_THRESHOLD = 5
_RETRAIN_STATUSES = ("Safe", "Dangerous")
MARK_STATUSES = ("Safe", "Suspicious", "Dangerous")
# Edit menu labels with mnemonics (File F, Edit E, View V, Tools T, Help H).
MARK_ACTION_LABELS = {
    "Safe": "Mark Current Website as &Safe",
    "Suspicious": "Mark Current Website as S&uspicious",
    "Dangerous": "Mark Current Website as &Dangerous",
}
MANAGE_MARKS_LABEL = "&Manage Saved Website Marks..."
RETRAIN_LABEL = "Update Threat Intel && &Retrain Model..."
UPDATE_TITLE = "Update Model"


def _parse_time(value: object) -> datetime | None:
    """ISO 8601 text to an aware datetime (naive means UTC), or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=timezone.utc)


def count_new_marks(marks: Iterable[object], trained_at: str | None) -> int:
    """Safe/Dangerous marks added after ``trained_at`` (all of them when it is unknown)."""
    base = _parse_time(trained_at)
    count = 0
    for mark in marks:
        if getattr(mark, "status", None) not in _RETRAIN_STATUSES:
            continue
        added = _parse_time(getattr(mark, "date_added", None))
        if base is None or added is None or added > base:
            count += 1
    return count


def should_auto_retrain(
    online: bool, trained_at: str | None, mark_changes: int, now: datetime | None = None
) -> bool:
    """Startup trigger (Requirements 11.9-11.12).

    True only when Online Mode is on and the model is stale: no or unreadable
    ``trained_at``, ``trained_at`` more than 24 hours before ``now``, or at
    least 5 Safe/Dangerous marks added or changed since then.
    """
    if not online:
        return False
    stamp = _parse_time(trained_at)
    if stamp is None:
        return True
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now - stamp > RETRAIN_MAX_AGE or mark_changes >= RETRAIN_MARK_THRESHOLD


def format_update_summary(result) -> str:
    """Summary of an accepted retrain (Requirement 11.5)."""
    metrics = result.metrics()
    accuracy = float(metrics.get("accuracy") or 0.0)
    return (
        f"New Threats Learned: {metrics.get('new_threats_count', 0)}\n"
        f"Total Samples: {metrics.get('total_samples', 0)}\n"
        f"Validation Accuracy: {accuracy * 100:.2f}%\n"
        f"Updated: {metrics.get('trained_at') or 'unknown'}"
    )


def format_rejected_message(result) -> str:
    """Message for a model the Validation_Gate rejected (Requirement 11.6)."""
    accuracy = result.rejected_accuracy
    if accuracy is None:
        accuracy = float(getattr(result, "accuracy", 0.0) or 0.0)
    gate = float(getattr(result, "gate", 0.94) or 0.94)
    return (
        f"The new model reached {accuracy * 100:.2f}% validation accuracy, below the "
        f"{gate * 100:.0f}% required. The previous model was kept."
    )


def mark_domain_for(url: str) -> str | None:
    """Domain a mark for ``url`` is saved under, or None when there is no host.

    This is the registrable domain (``www.jazzcash.com.pk`` gives
    ``jazzcash.com.pk``). When the host has other labels in front of it, the
    host itself is used, so marking ``jazcash.cm.pk`` or ``foo.github.io``
    never marks every site under ``cm.pk`` or ``github.io``. The engine looks
    marks up by host first, then by registrable domain.
    """
    host = URLAnalyzer.extract_host(url) if isinstance(url, str) else None
    if not host:
        return None
    host = host.rstrip(".").casefold()
    registrable = patterns.registered_domain(host)
    if registrable and host == f"www.{registrable}":
        return registrable
    return host


class MainWindow(QMainWindow):
    """Top-level window for Authentix Desktop."""

    update_progress = Signal(str)

    def __init__(
        self,
        scan_service=None,
        parent: QWidget | None = None,
        update_service=None,
        *,
        model_update_factory: Callable[[object], ScanWorker] | None = None,
        metrics_path: Path | None = None,
    ) -> None:
        """``model_update_factory(service)`` builds the retrain worker (default
        ``ModelUpdateWorker``); ``metrics_path`` overrides the metrics file.
        No retrain starts on construction: the app calls
        ``maybe_start_auto_retrain()`` once the window is shown."""
        super().__init__(parent)
        self.setWindowTitle("Authentix")
        self.setMinimumSize(MIN_WIDTH, MIN_HEIGHT)
        self._service = scan_service
        self._update_service = update_service
        self._updating = False
        self._workers: set[ScanWorker] = set()
        self._busy = False
        self.last_report = None
        self.last_tool: str | None = None
        self.current_url: str | None = None
        self._online_notice_dismissed = False
        self._model_update_factory = model_update_factory or ModelUpdateWorker
        self._metrics_path = Path(metrics_path) if metrics_path is not None else None
        self._retraining = False
        self.preset_actions: list[QAction] = []
        self.mark_actions: dict[str, QAction] = {}

        self.tool_cards: dict[str, ToolCard] = {}
        self.image_cards: dict[str, ImageToolCard] = {}
        self.analyze_buttons: dict[str, QPushButton] = {}
        self.input_widgets: dict[str, QWidget] = {}
        self.theme_actions: dict[str, QAction] = {}

        self._build_central()
        self._build_menus()
        self._build_status_bar()
        self._wire()
        self._sync_analyze_state()
        self.refresh_history()
        self._init_updater_ui()
        self._sync_service_online()
        self._sync_engine_settings()
        self._sync_engine_actions()

    # -- construction -------------------------------------------------
    def _build_central(self) -> None:
        self.tool_list = NavRail([(label, TOOL_GLYPHS[key]) for key, label, _h in TOOLS])

        self.stack = QStackedWidget()
        for key, _label, hint in TOOLS:
            self.stack.addWidget(self._build_page(key, hint))

        self.result_panel = ResultPanel()
        self.history_table = HistoryTable()

        # Sidebar surface: the rail sits on its own panel at a fixed width.
        self.sidebar = QWidget()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        side = QVBoxLayout(self.sidebar)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(0)
        side.addWidget(self.tool_list)

        # Canvas surface: workspace and result card side by side (splitter), with
        # the history card below (splitter). Children never collapse to zero.
        self.top_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.top_splitter.setChildrenCollapsible(False)
        self.top_splitter.setHandleWidth(8)
        self.top_splitter.addWidget(self.stack)
        self.top_splitter.addWidget(self.result_panel)
        self.top_splitter.setStretchFactor(0, 3)
        self.top_splitter.setStretchFactor(1, 2)

        self.body_splitter = QSplitter(Qt.Orientation.Vertical)
        self.body_splitter.setChildrenCollapsible(False)
        self.body_splitter.setHandleWidth(8)
        self.body_splitter.addWidget(self.top_splitter)
        self.body_splitter.addWidget(self.history_table)
        self.body_splitter.setStretchFactor(0, 3)
        self.body_splitter.setStretchFactor(1, 2)

        self.canvas = QWidget()
        self.canvas.setObjectName("canvas")
        self.canvas.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        canvas_lay = QVBoxLayout(self.canvas)
        canvas_lay.setContentsMargins(8, 8, 8, 8)
        canvas_lay.setSpacing(0)
        canvas_lay.addWidget(self.body_splitter)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self.sidebar)
        body.addWidget(self.canvas, 1)
        body_widget = QWidget()
        body_widget.setLayout(body)

        self.header_bar = HeaderBar()
        self.header_bar.online_toggle_requested.connect(self._on_online_toggle_requested)
        self.demo_button = QPushButton("Load Demo Sample")
        self.demo_button.setObjectName("demoButton")
        self.demo_button.setAccessibleName("Load Demo Sample")
        self.demo_menu = QMenu(self.demo_button)
        self.demo_menu.aboutToShow.connect(self._rebuild_demo_menu)
        self.demo_button.setMenu(self.demo_menu)
        self.header_bar.add_right_widget(self.demo_button)
        outer = QVBoxLayout()
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self.header_bar)
        outer.addWidget(body_widget, 1)
        central = QWidget()
        central.setLayout(outer)
        self.setCentralWidget(central)

        self.tool_list.setCurrentRow(0)
        self.setTabOrder(self.tool_list, self.stack)
        self._rebuild_demo_menu()

    def _build_page(self, key: str, hint: str) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        if key in TEXT_TOOLS:
            card = ToolCard(key, hint)
            self.tool_cards[key] = card
            self.input_widgets[key] = card.editor
            self.analyze_buttons[key] = card.analyze_button
            lay.addWidget(card, 1)
            for seq in ("Ctrl+Return", "Ctrl+Enter"):
                shortcut = QShortcut(QKeySequence(seq), page)
                shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
                shortcut.activated.connect(card.analyze_button.click)
            return page
        image_card = ImageToolCard(key, hint)
        self.image_cards[key] = image_card
        self.input_widgets[key] = image_card.zone
        self.analyze_buttons[key] = image_card.analyze_button
        lay.addWidget(image_card, 1)
        return page

    def _build_menus(self) -> None:
        bar = self.menuBar()

        file_menu = bar.addMenu("&File")
        self.export_action = file_menu.addAction("&Export report...")
        self.export_action.setEnabled(False)
        self.export_action.triggered.connect(self.export_current_report)
        file_menu.addSeparator()
        self.quit_action = file_menu.addAction("&Quit")
        self.quit_action.setShortcut(QKeySequence("Ctrl+Q"))
        self.quit_action.triggered.connect(self.close)

        edit_menu = bar.addMenu("&Edit")
        for status in MARK_STATUSES:
            action = edit_menu.addAction(MARK_ACTION_LABELS[status])
            action.triggered.connect(lambda _checked=False, s=status: self._mark_current(s))
            self.mark_actions[status] = action
        edit_menu.addSeparator()
        self.manage_marks_action = edit_menu.addAction(MANAGE_MARKS_LABEL)
        self.manage_marks_action.triggered.connect(
            lambda _checked=False: self.manage_trust_marks()
        )
        edit_menu.addSeparator()
        self.retrain_action = edit_menu.addAction(RETRAIN_LABEL)
        self.retrain_action.triggered.connect(lambda _checked=False: self.start_model_update())
        self.edit_menu = edit_menu

        view_menu = bar.addMenu("&View")
        group = QActionGroup(self)
        group.setExclusive(True)
        saved = theme.load_saved_mode()
        for mode, label in _THEME_LABELS:
            action = view_menu.addAction(label)
            action.setCheckable(True)
            action.setChecked(mode == saved)
            group.addAction(action)
            action.triggered.connect(lambda _checked=False, m=mode: self.set_theme(m))
            self.theme_actions[mode] = action
        self.theme_group = group
        view_menu.addSeparator()
        self.demo_presets_menu = view_menu.addMenu("&Demo Presets")
        for sample in demo_samples.demo_presets():
            action = self.demo_presets_menu.addAction(sample.label)
            action.triggered.connect(
                lambda _checked=False, s=sample: self.load_demo_sample_and_scan(s)
            )
            self.preset_actions.append(action)
        self.metrics_action = view_menu.addAction("Model &Metrics...")
        self.metrics_action.triggered.connect(lambda _checked=False: self.show_model_metrics())

        tools_menu = bar.addMenu("&Tools")
        self.update_action = tools_menu.addAction("Check for &updates...")
        self.phrases_action = tools_menu.addAction("&Review suggested phrases...")
        for action in (self.update_action, self.phrases_action):
            action.setEnabled(False)
            action.setStatusTip(UPDATER_TIP)
        tools_menu.addSeparator()
        self.online_action = tools_menu.addAction("Online web check")
        self.online_action.setCheckable(True)
        self.online_action.setChecked(self.online_enabled())
        self.online_action.triggered.connect(
            lambda checked=False: self.set_online_enabled(bool(checked))
        )
        self.update_action.triggered.connect(lambda _checked=False: self.check_for_updates())
        self.phrases_action.triggered.connect(lambda _checked=False: self.review_phrases())

        help_menu = bar.addMenu("&Help")
        self.about_action = help_menu.addAction("&About")
        self.about_action.triggered.connect(self.show_about)

    def _build_status_bar(self) -> None:
        bar = self.statusBar()
        self.updated_label = QLabel("Threat data updated: never")
        self.updated_label.setObjectName("updatedLabel")
        self.note_label = QLabel(FIXED_NOTE)
        self.note_label.setObjectName("noteLabel")
        bar.addWidget(self.updated_label)
        settings = QSettings("Authentix", "Authentix")
        self.online_check_box = QCheckBox(ONLINE_CHECK_LABEL)
        self.online_check_box.setObjectName("onlineCheckToggle")
        self.online_check_box.setChecked(
            bool(settings.value(ONLINE_CHECK_KEY, True, type=bool))
        )
        self.online_check_box.setToolTip(
            "Ask Google Safe Browsing about URLs (needs Online Mode)"
        )
        self.online_check_box.toggled.connect(self.set_online_check)
        self.advance_mode_box = QCheckBox(ADVANCE_MODE_LABEL)
        self.advance_mode_box.setObjectName("advanceModeToggle")
        self.advance_mode_box.setChecked(
            bool(settings.value(ADVANCE_MODE_KEY, True, type=bool))
        )
        self.advance_mode_box.setToolTip("Use the local machine-learning URL score")
        self.advance_mode_box.toggled.connect(self.set_advance_mode)
        self.update_model_button = QPushButton(UPDATE_MODEL_LABEL)
        self.update_model_button.setObjectName("updateModelButton")
        self.update_model_button.setAccessibleName(UPDATE_MODEL_LABEL)
        self.update_model_button.setAutoDefault(False)
        self.update_model_button.clicked.connect(
            lambda _checked=False: self.start_model_update()
        )
        for widget in (self.online_check_box, self.advance_mode_box, self.update_model_button):
            bar.addPermanentWidget(widget)
        bar.addPermanentWidget(self.note_label)

    def _wire(self) -> None:
        self.tool_list.currentRowChanged.connect(self._on_tool_changed)
        for key in IMAGE_TOOLS:
            zone = self.input_widgets[key]
            zone.image_selected.connect(self._sync_analyze_state)
            zone.image_cleared.connect(self._sync_analyze_state)
            zone.rejected.connect(self.statusBar().showMessage)
        self.history_table.clear_requested.connect(self.clear_history)
        self.result_panel.quick_mark_requested.connect(self._mark_current)
        self.result_panel.model_metrics_requested.connect(self.show_model_metrics)
        self.result_panel.dismissed.connect(self._on_result_dismissed)
        for key, button in self.analyze_buttons.items():
            button.clicked.connect(lambda _checked=False, k=key: self.run_scan(k))
        # One window-level paste shortcut avoids focus-dependent scope gaps.
        for key in IMAGE_TOOLS:
            self.input_widgets[key].set_paste_shortcut_enabled(False)
        self._paste_shortcut = QShortcut(QKeySequence.StandardKey.Paste, self)
        self._paste_shortcut.setContext(Qt.ShortcutContext.WindowShortcut)
        self._paste_shortcut.activated.connect(self._paste_into_current)
        self.update_progress.connect(self.statusBar().showMessage)
        # A bound method of this QObject makes the window the receiver, so Qt
        # drops the connection when the window is destroyed.
        QGuiApplication.styleHints().colorSchemeChanged.connect(
            self._on_color_scheme_changed
        )

    @Slot()
    def _on_color_scheme_changed(self, *_args) -> None:
        """Re-apply the theme on an OS light/dark change when the mode is "system"."""
        if theme.load_saved_mode() != "system":
            return
        app = QApplication.instance()
        if app is not None:
            theme.apply_theme(app, "system")
        self.result_panel.refresh_theme()
        self.tool_list.viewport().update()
        self.update()

    # -- public API ---------------------------------------------------
    @property
    def scan_service(self):
        """The injected ScanService-like object, or None."""
        return self._service

    def current_tool(self) -> str:
        """Key of the tool whose page is showing."""
        return TOOLS[self.stack.currentIndex()][0]

    def set_threat_data_updated(self, text: str) -> None:
        """Set the date shown in the "Threat data updated" label."""
        self.updated_label.setText(f"Threat data updated: {text}")

    def set_theme(self, mode: str) -> None:
        """Apply, save, and reflect a theme mode, then repaint custom widgets."""
        if mode not in theme.MODES:
            return
        app = QApplication.instance()
        if app is not None:
            theme.apply_theme(app, mode)
        theme.save_mode(mode)
        self.theme_actions[mode].setChecked(True)
        self.result_panel.refresh_theme()
        self.tool_list.viewport().update()
        self.update()

    # -- online mode --------------------------------------------------
    def online_enabled(self) -> bool:
        """The saved Online Mode setting (default ON)."""
        return bool(QSettings("Authentix", "Authentix").value(ONLINE_KEY, True, type=bool))

    def online_notice_acknowledged(self) -> bool:
        """True once the user chose "Enable online checks"."""
        return bool(
            QSettings("Authentix", "Authentix").value(ONLINE_NOTICE_KEY, False, type=bool)
        )

    def set_online_enabled(self, enabled: bool) -> None:
        """Save Online Mode and push it to the service (offline until acknowledged)."""
        settings = QSettings("Authentix", "Authentix")
        settings.setValue(ONLINE_KEY, bool(enabled))
        settings.sync()
        if hasattr(self, "online_action") and self.online_action.isChecked() != bool(enabled):
            self.online_action.setChecked(bool(enabled))
        self._sync_service_online()

    def _sync_service_online(self) -> None:
        setter = getattr(self._service, "set_online_enabled", None)
        if setter is not None:
            setter(self.online_enabled() and self.online_notice_acknowledged())
        self._refresh_online_widgets()

    def pill_online(self) -> bool:
        """True when the pill shows ON: enabled, acknowledged, verifier present."""
        return (
            self.online_enabled()
            and self.online_notice_acknowledged()
            and bool(getattr(self._service, "has_web_verifier", False))
        )

    def _refresh_online_widgets(self) -> None:
        """Keep the header pill and the Tools menu action in sync."""
        if hasattr(self, "header_bar"):
            self.header_bar.set_online_state(self.pill_online())
        if hasattr(self, "online_action") and self.online_action.isChecked() != self.online_enabled():
            self.online_action.setChecked(self.online_enabled())
        if hasattr(self, "online_check_box"):
            # Safe Browsing runs only under Online Mode, so the toggle follows it.
            self.online_check_box.setEnabled(self.online_enabled())

    def _on_online_toggle_requested(self) -> None:
        """Pill click: turn Online Mode off, or on (showing the notice if needed)."""
        if self.pill_online():
            self.set_online_enabled(False)
            return
        if not self.online_enabled():
            self.set_online_enabled(True)
        if self.online_notice_acknowledged() or not getattr(
            self._service, "has_web_verifier", False
        ):
            self._refresh_online_widgets()
            return
        self._apply_notice_choice(self._show_online_notice())
        self._online_notice_dismissed = True

    def _apply_notice_choice(self, choice: str) -> None:
        if choice == "enable":
            settings = QSettings("Authentix", "Authentix")
            settings.setValue(ONLINE_NOTICE_KEY, True)
            settings.sync()
            self._sync_service_online()
        elif choice == "offline":
            self.set_online_enabled(False)
        else:
            self._refresh_online_widgets()

    def _show_online_notice(self) -> str:
        """Show the modal notice. Returns "enable", "offline" or "cancel"."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.NoIcon)
        box.setWindowTitle("Online URL check")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(ONLINE_NOTICE_TEXT)
        enable = box.addButton(ONLINE_ENABLE_LABEL, QMessageBox.ButtonRole.AcceptRole)
        stay = box.addButton(ONLINE_STAY_OFFLINE_LABEL, QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is enable:
            return "enable"
        if clicked is stay:
            return "offline"
        return "cancel"

    def _scan_may_go_online(self, key: str, value: object) -> bool:
        if not getattr(self._service, "has_web_verifier", False):
            return False
        if key in ("url", "qr"):
            return True
        if key == "message":
            text = str(value).lower()
            return any(marker in text for marker in _LINK_MARKERS)
        return False

    def _ensure_online_notice(self, key: str, value: object) -> None:
        """Show the first-use notice before a scan that could go online."""
        if (
            self._online_notice_dismissed
            or not self.online_enabled()
            or self.online_notice_acknowledged()
            or not self._scan_may_go_online(key, value)
        ):
            return
        self._online_notice_dismissed = True
        self._apply_notice_choice(self._show_online_notice())

    # -- hybrid engine settings ---------------------------------------
    def online_check_enabled(self) -> bool:
        """The saved "Online Check (GSB)" setting (default ON)."""
        return bool(QSettings("Authentix", "Authentix").value(ONLINE_CHECK_KEY, True, type=bool))

    def advance_mode_enabled(self) -> bool:
        """The saved "Advance Mode (ML)" setting (default ON)."""
        return bool(QSettings("Authentix", "Authentix").value(ADVANCE_MODE_KEY, True, type=bool))

    def set_online_check(self, enabled: bool) -> None:
        """Save "Online Check (GSB)" and push it to the service."""
        self._save_engine_setting(ONLINE_CHECK_KEY, enabled, self.online_check_box)

    def set_advance_mode(self, enabled: bool) -> None:
        """Save "Advance Mode (ML)" and push it to the service."""
        self._save_engine_setting(ADVANCE_MODE_KEY, enabled, self.advance_mode_box)

    def _save_engine_setting(self, key: str, enabled: bool, box: QCheckBox) -> None:
        settings = QSettings("Authentix", "Authentix")
        settings.setValue(key, bool(enabled))
        settings.sync()
        if box.isChecked() != bool(enabled):
            box.setChecked(bool(enabled))
        self._sync_engine_settings()

    def _sync_engine_settings(self) -> None:
        """Push both toggles to a service that supports them."""
        service = self._service
        if service is None:
            return
        for name, value in (
            ("online_check", self.online_check_enabled()),
            ("advance_mode", self.advance_mode_enabled()),
        ):
            if hasattr(service, name):
                setattr(service, name, value)

    def online_mode_active(self) -> bool:
        """Online Mode as the service sees it: enabled and its notice accepted."""
        return self.online_enabled() and self.online_notice_acknowledged()

    def _trust_marks(self):
        """The service's TrustMarkRepository, or None."""
        return getattr(self._service, "trust_marks", None) if self._service is not None else None

    def _can_retrain(self) -> bool:
        return (
            self._trust_marks() is not None
            and callable(getattr(self._service, "reload_advance_model", None))
        )

    def _sync_engine_actions(self) -> None:
        """Enable mark, retrain and preset controls for the current state."""
        if not hasattr(self, "update_model_button"):
            return
        ready = self._service is not None and not self._busy
        can_mark = ready and self.current_url is not None and self._trust_marks() is not None
        for action in self.mark_actions.values():
            action.setEnabled(can_mark)
        self.manage_marks_action.setEnabled(self._trust_marks() is not None)
        can_retrain = self._can_retrain() and not self._retraining
        self.retrain_action.setEnabled(can_retrain)
        self.update_model_button.setEnabled(can_retrain)
        for action in self.preset_actions:
            action.setEnabled(ready)

    # -- trust marks --------------------------------------------------
    def _mark_current(self, status: str) -> None:
        """Save a mark for the displayed URL's domain, then re-scan that URL."""
        repo = self._trust_marks()
        url = self.current_url
        if repo is None or url is None or self._busy or status not in MARK_STATUSES:
            return
        domain = mark_domain_for(url)
        if domain is None:
            return
        previous = repo.get(domain)
        try:
            repo.add_or_update(domain, status)
        except AuthentixError as exc:
            self.statusBar().showMessage(exc.user_message)
            return
        except (OSError, ValueError):
            self.statusBar().showMessage("The website mark could not be saved.")
            return
        if previous is not None and previous.status != status and status in _RETRAIN_STATUSES:
            self._record_mark_change()
        self.statusBar().showMessage(f"Saved: {domain} marked as {status}.")
        self._rescan_current_url()

    def manage_trust_marks(self) -> None:
        """Open the saved-marks dialog; re-scan the shown URL after any change."""
        repo = self._trust_marks()
        if repo is None:
            return
        state = {"before": self._mark_statuses(repo), "changed": False}

        def changed() -> None:
            now = self._mark_statuses(repo)
            for domain, status in now.items():
                old = state["before"].get(domain)
                if old is not None and old != status and status in _RETRAIN_STATUSES:
                    self._record_mark_change()
            state["before"] = now
            state["changed"] = True

        dialog = TrustMarksDialog(repo, self)
        dialog.marks_changed.connect(changed)
        dialog.exec()
        if state["changed"]:
            self._rescan_current_url()

    @staticmethod
    def _mark_statuses(repo) -> dict[str, str]:
        try:
            return {m.domain: m.status for m in repo.list()}
        except (AuthentixError, OSError):
            return {}

    def _on_result_dismissed(self) -> None:
        """No URL result is shown after the card is dismissed."""
        self.current_url = None
        self._sync_engine_actions()

    def _rescan_current_url(self) -> None:
        if self.current_url is not None and self._service is not None and not self._busy:
            self._start_scan("url", self.current_url)

    def show_model_metrics(self) -> None:
        """Show the values in the metrics file (or the no-metrics message)."""
        ModelMetricsDialog(self._metrics_path, self).exec()

    # -- model update -------------------------------------------------
    def _metrics_file(self) -> Path:
        return self._metrics_path if self._metrics_path is not None else default_metrics_path()

    def _trained_at(self) -> str | None:
        metrics = load_metrics(self._metrics_file())
        value = metrics.get("trained_at") if isinstance(metrics, dict) else None
        return value if isinstance(value, str) and value else None

    def _record_mark_change(self) -> None:
        """Count one Safe/Dangerous status change against the current trained_at."""
        base = self._trained_at() or ""
        settings = QSettings("Authentix", "Authentix")
        count = self._mark_changes_since(base)
        settings.setValue(MARK_CHANGES_BASE_KEY, base)
        settings.setValue(MARK_CHANGES_KEY, count + 1)
        settings.sync()

    def _mark_changes_since(self, trained_at: str | None) -> int:
        settings = QSettings("Authentix", "Authentix")
        if str(settings.value(MARK_CHANGES_BASE_KEY, "")) != (trained_at or ""):
            return 0
        return int(settings.value(MARK_CHANGES_KEY, 0, type=int))

    def _reset_mark_changes(self, trained_at: str) -> None:
        settings = QSettings("Authentix", "Authentix")
        settings.setValue(MARK_CHANGES_BASE_KEY, trained_at or "")
        settings.setValue(MARK_CHANGES_KEY, 0)
        settings.sync()

    def maybe_start_auto_retrain(self, now: datetime | None = None) -> bool:
        """Start one background retrain when the startup trigger fires.

        Called once by the application after the window is shown; never from
        the constructor. Returns True when a retrain was started.
        """
        repo = self._trust_marks()
        if repo is None or not self._can_retrain() or self._retraining:
            return False
        trained_at = self._trained_at()
        try:
            marks = repo.list()
        except (AuthentixError, OSError):
            marks = []
        changes = count_new_marks(marks, trained_at) + self._mark_changes_since(trained_at)
        if not should_auto_retrain(self.online_mode_active(), trained_at, changes, now):
            return False
        return self.start_model_update(auto=True)

    def start_model_update(self, auto: bool = False) -> bool:
        """Retrain in a background worker. Returns True when one was started."""
        if self._retraining or not self._can_retrain():
            return False
        worker = self._model_update_factory(self._service)
        self._retraining = True
        self._sync_engine_actions()
        self._workers.add(worker)
        self.statusBar().showMessage("Updating threat intel and retraining the model...")

        def done(result: object) -> None:
            self._workers.discard(worker)
            self._retraining = False
            self._sync_engine_actions()
            self._on_model_update_finished(result, auto)

        def failed(message: str) -> None:
            self._workers.discard(worker)
            self._retraining = False
            self._sync_engine_actions()
            self.statusBar().showMessage(message)
            if not auto:
                QMessageBox.warning(self, UPDATE_TITLE, message)

        progress = getattr(worker.signals, "progress", None)
        if progress is not None:
            progress.connect(self.statusBar().showMessage)
        worker.signals.finished.connect(done)
        worker.signals.error.connect(failed)
        QThreadPool.globalInstance().start(worker)
        return True

    def _on_model_update_finished(self, result: object, auto: bool) -> None:
        if getattr(result, "accepted", False):
            self._reset_mark_changes(str(getattr(result, "trained_at", "") or ""))
            text = format_update_summary(result)
            title = "Model updated"
        else:
            text = format_rejected_message(result)
            title = "Previous model kept"
        self.statusBar().showMessage(text.replace("\n", "  |  "))
        if not auto:
            QMessageBox.information(self, title, text)

    def export_current_report(self) -> None:
        """Ask for a file and save the last report (.json or .txt)."""
        if self.last_report is None or self.last_tool is None:
            return
        path, selected = QFileDialog.getSaveFileName(
            self,
            "Export report",
            "authentix-report.json",
            "JSON (*.json);;Text (*.txt)",
        )
        if not path:
            return
        if not Path(path).suffix:
            path += ".txt" if selected.startswith("Text") else ".json"
        try:
            export_report(path, self.last_report, self.last_tool)
        except AuthentixError as exc:
            self.statusBar().showMessage(exc.user_message)
            return
        self.statusBar().showMessage("Report saved.")

    def show_about(self) -> None:
        """Show the About box."""
        QMessageBox.about(self, "About Authentix", f"Authentix\n\n{ABOUT_TEXT}")

    def refresh_history(self) -> None:
        """Reload the history table from the service, if there is one."""
        if self._service is None:
            self.history_table.clear()
            return
        try:
            self.history_table.set_rows(self._service.history())
        except AuthentixError as exc:
            self.statusBar().showMessage(exc.user_message)

    def clear_history(self) -> None:
        """Delete saved scans through the service and reload the table."""
        if self._service is None:
            return
        try:
            self._service.clear_history()
        except AuthentixError as exc:
            self.statusBar().showMessage(exc.user_message)
            return
        self.refresh_history()

    def start_worker(
        self,
        fn: Callable[[], object],
        on_finished: Callable[[object], None],
        on_error: Callable[[str], None],
    ) -> ScanWorker:
        """Run ``fn`` on the global thread pool; callbacks run on the GUI thread."""
        worker = ScanWorker(fn)
        self._workers.add(worker)

        def done(result: object) -> None:
            self._workers.discard(worker)
            on_finished(result)

        def failed(message: str) -> None:
            self._workers.discard(worker)
            on_error(message)

        worker.signals.finished.connect(done)
        worker.signals.error.connect(failed)
        QThreadPool.globalInstance().start(worker)
        return worker

    # -- internals ----------------------------------------------------
    def _on_tool_changed(self, row: int) -> None:
        if 0 <= row < self.stack.count():
            self.stack.setCurrentIndex(row)
            self._rebuild_demo_menu()

    def _rebuild_demo_menu(self) -> None:
        """List the demo samples of the active tool."""
        if not hasattr(self, "demo_menu") or not hasattr(self, "stack"):
            return
        self.demo_menu.clear()
        samples = demo_samples.samples_for(self.current_tool())
        for sample in samples:
            action = self.demo_menu.addAction(sample.label)
            action.triggered.connect(
                lambda _checked=False, s=sample: self.load_demo_sample(s)
            )
        if not samples:
            empty = self.demo_menu.addAction("No samples available")
            empty.setEnabled(False)

    def load_demo_sample_and_scan(self, sample) -> None:
        """Demo preset: switch to the sample's tool, load it, then run Analyze."""
        keys = [key for key, _label, _hint in TOOLS]
        if self._service is None or self._busy or sample.tool not in keys:
            return
        self.tool_list.setCurrentRow(keys.index(sample.tool))
        self.load_demo_sample(sample)
        if getattr(sample, "start_scan", False):
            self.run_scan(sample.tool)

    def load_demo_sample(self, sample) -> None:
        """Fill the active tool with a sample. Never starts a scan."""
        if self._service is None or self._busy or sample.tool != self.current_tool():
            return
        widget = self.input_widgets[sample.tool]
        if sample.tool in TEXT_TOOLS:
            widget.setPlainText(str(sample.payload))
        else:
            widget.set_image_bytes(bytes(sample.payload), sample.label)
        self._sync_analyze_state()

    def _sync_analyze_state(self, *_args) -> None:
        """Enable Analyze only with a service, no running scan, and an input."""
        ready = self._service is not None and not self._busy
        if hasattr(self, "demo_button"):
            self.demo_button.setEnabled(ready)
        for key in TEXT_TOOLS:
            self.analyze_buttons[key].setEnabled(ready)
            self.tool_cards[key].clear_button.setEnabled(not self._busy)
        for key in IMAGE_TOOLS:
            selected = self.input_widgets[key].current_source() is not None
            self.analyze_buttons[key].setEnabled(ready and selected)
            self.image_cards[key].clear_button.setEnabled(not self._busy)
        self._sync_engine_actions()

    def _paste_into_current(self) -> None:
        """Paste a clipboard image into the active image tool page."""
        key = self.current_tool()
        if key in IMAGE_TOOLS and not self._busy:
            self.input_widgets[key].paste()

    def _set_busy(self, busy: bool) -> None:
        """Lock or unlock every input and Analyze button."""
        self._busy = busy
        for key in TEXT_TOOLS:
            self.input_widgets[key].setEnabled(not busy)
        for key in IMAGE_TOOLS:
            self.input_widgets[key].set_enabled(not busy)
        self._sync_analyze_state()

    def run_scan(self, key: str) -> None:
        """Start a background scan for tool ``key`` using its current input."""
        if self._service is None or self._busy:
            return
        widget = self.input_widgets[key]
        # Capture inputs on the GUI thread; the worker never touches widgets.
        if key in TEXT_TOOLS:
            value = widget.toPlainText()
        else:
            value = widget.current_source()
            if value is None:
                return
        self._start_scan(key, value)

    def _start_scan(self, key: str, value: object) -> None:
        """Scan ``value`` with tool ``key`` on a worker and show the result."""
        service = self._service
        calls = {
            "url": service.scan_url,
            "message": service.scan_message,
            "call": service.scan_call,
            "qr": service.scan_qr,
            "screenshot": service.scan_screenshot,
        }
        scan = calls[key]
        self._ensure_online_notice(key, value)
        self._set_busy(True)
        self.result_panel.show_loading()

        def finished(report: object) -> None:
            self.last_report = report
            self.last_tool = key
            # "Current website": the URL of the URL-tool result on display.
            self.current_url = str(value).strip() if key == "url" else None
            self.export_action.setEnabled(True)
            self.result_panel.show_report(report)
            self._set_busy(False)
            self.refresh_history()

        def failed(message: str) -> None:
            self.current_url = None
            self.result_panel.show_error(message)
            self._set_busy(False)

        self.start_worker(lambda: scan(value), finished, failed)

    # -- updater ------------------------------------------------------
    def _database(self):
        """The threat database from the update or scan service, if any."""
        for svc in (self._update_service, self._service):
            db = getattr(svc, "db", None)
            if db is not None:
                return db
        return None

    def _init_updater_ui(self) -> None:
        if self._update_service is not None:
            self.update_action.setEnabled(True)
            self.update_action.setStatusTip("Download the latest threat data")
        self._refresh_updated_label()
        self._sync_phrases_action()

    def _refresh_updated_label(self) -> None:
        db = self._database()
        if db is None:
            return
        try:
            stamp = db.last_update()
        except AuthentixError as exc:
            self.statusBar().showMessage(exc.user_message)
            return
        self.set_threat_data_updated(stamp[:10] if stamp else "never")

    def _sync_phrases_action(self) -> None:
        """Enable review when suggestions or approved phrases exist."""
        db = self._database()
        pending = getattr(self._update_service, "last_candidates", None) or []
        approved = False
        if db is not None:
            try:
                approved = bool(db.list_custom_phrases())
            except AuthentixError:
                approved = False
        enabled = bool(pending) or approved
        self.phrases_action.setEnabled(enabled)
        self.phrases_action.setStatusTip(
            "Review suggested and approved phrases" if enabled else UPDATER_TIP
        )

    def notice_acknowledged(self) -> bool:
        """True once the user has accepted the first-use update notice."""
        return bool(QSettings("Authentix", "Authentix").value(NOTICE_KEY, False, type=bool))

    def _notice_text(self) -> str:
        sources = getattr(self._update_service, "sources", SOURCES)
        lines = ["Sources contacted:"]
        shown: set[str] = set()
        for src in sources:
            host = src.url.split("/")[2]
            shown.add(host)
            lines.append(f"  {src.name} ({host})")
        for host in sorted(ALLOWED_REDIRECT_HOSTS - shown):
            lines.append(f"  {host} (redirect target)")
        lines += ["", NOTICE_FOOTER]
        return "\n".join(lines)

    def _confirm_update_notice(self) -> bool:
        """Show the one-time notice; store the acknowledgement on OK only."""
        if self.notice_acknowledged():
            return True
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.NoIcon)
        box.setWindowTitle("Check for updates")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(self._notice_text())
        box.setStandardButtons(
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel
        )
        if box.exec() != QMessageBox.StandardButton.Ok:
            return False
        settings = QSettings("Authentix", "Authentix")
        settings.setValue(NOTICE_KEY, True)
        settings.sync()
        return True

    def check_for_updates(self) -> None:
        """Run the threat-data update in a worker (first click shows a notice)."""
        if self._update_service is None or self._updating:
            return
        if not self._confirm_update_notice():
            return
        service = self._update_service
        self._updating = True
        self.update_action.setEnabled(False)
        self.statusBar().showMessage("Checking for updates...")
        emit = self.update_progress.emit

        def finished(result: object) -> None:
            self._updating = False
            self.update_action.setEnabled(True)
            self._refresh_updated_label()
            self._sync_phrases_action()
            hosts = result.hosts_added
            phrases = result.candidate_phrases
            phrase_word = "phrase suggestion" if phrases == 1 else "phrase suggestions"
            text = (
                f"Threat data updated: {hosts} new {'host' if hosts == 1 else 'hosts'}, "
                f"{phrases} {phrase_word}."
            )
            if result.messages:
                text += " " + " ".join(result.messages)
            if phrases:
                text += f" {phrases} {phrase_word} to review."
            self.statusBar().showMessage(text)

        def failed(message: str) -> None:
            self._updating = False
            self.update_action.setEnabled(True)
            self.statusBar().showMessage(message)

        self.start_worker(lambda: service.check_for_updates(progress=emit), finished, failed)

    def review_phrases(self) -> None:
        """Open the phrase review dialog."""
        db = self._database()
        if db is None:
            return
        svc = self._update_service
        if svc is not None:
            approve = svc.approve_phrase
        else:
            def approve(phrase: str, category: str) -> bool:
                return db.add_custom_phrase(phrase, category, "update")
        pending = list(getattr(svc, "last_candidates", []) or [])
        dialog = PhraseReviewDialog(
            pending, approve, db.list_custom_phrases, db.delete_custom_phrase, self
        )
        dialog.exec()
        if svc is not None:
            svc.last_candidates = dialog.pending()
        self._sync_phrases_action()
