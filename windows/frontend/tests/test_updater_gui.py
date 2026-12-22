"""GUI tests for the updater hooks: notice, update worker, status text, review dialog.

A fake fetcher feeds the real UpdateService; QSettings is the isolated one from
conftest, the database is in memory, and QMessageBox is replaced so any
unexpected dialog is recorded (and fails the test).
"""

from __future__ import annotations

import threading

import pytest
from PySide6.QtCore import QSettings, Qt, QThreadPool
from PySide6.QtWidgets import QLabel, QMessageBox

from backend.storage.threat_db import ThreatDatabase
from backend.exceptions import DatabaseError, UpdateError
from frontend import main_window as mw_module
from frontend.main_window import NOTICE_FOOTER, NOTICE_KEY, MainWindow
from frontend.widgets.phrase_review_dialog import (
    DUPLICATE_TEXT,
    INVALID_TEXT,
    PhraseReviewDialog,
)
from backend.services.scan_service import ScanService
from backend.updater.sources import KIND_ADVISORY, KIND_FEED, SOURCES, Source
from backend.updater.update_service import NO_SOURCE_MESSAGE, Candidate, UpdateService
from backend.tests.netguard import block_network  # noqa: F401  (autouse fixture)

FEED_SRC = Source("TestFeed", "https://feed.test/feed.txt", KIND_FEED)
ADV_SRC = Source("TestAdvisory", "https://advisory.test/page", KIND_ADVISORY)
FEED_TEXT = "https://jazzcash-login.xyz/a\nhttps://plain-scam.example/b"
ADVISORY_TEXT = "<p>Never share your OTP with anyone.</p><p>You have won a prize today!</p>"
OK = QMessageBox.StandardButton.Ok
CANCEL = QMessageBox.StandardButton.Cancel


class FakeFetcher:
    """Canned pages by URL; optional gate blocks fetches until released."""

    def __init__(self, pages, gate: threading.Event | None = None):
        self.pages = pages
        self.gate = gate
        self.requested: list[str] = []

    def fetch_text(self, url):
        self.requested.append(url)
        if self.gate is not None:
            assert self.gate.wait(10), "gate was never released"
        page = self.pages[url]
        if isinstance(page, BaseException):
            raise page
        return page


@pytest.fixture(autouse=True)
def quiet_updater_logging(monkeypatch):
    from backend.updater import update_service as module

    monkeypatch.setattr(module, "log_unexpected", lambda exc, context=None: None)


@pytest.fixture(autouse=True)
def drain_thread_pool():
    yield
    QThreadPool.globalInstance().waitForDone(5000)


@pytest.fixture
def db():
    database = ThreatDatabase(":memory:")
    yield database
    database.close()


class Boxes:
    def __init__(self):
        self.answers: list = []
        self.texts: list[str] = []
        self.formats: list = []
        self.unexpected = 0


@pytest.fixture
def boxes(monkeypatch):
    record = Boxes()

    class FakeBox(QMessageBox):
        def exec(self):
            record.texts.append(self.text())
            record.formats.append(self.textFormat())
            if not record.answers:
                record.unexpected += 1
                return CANCEL
            return record.answers.pop(0)

        @staticmethod
        def about(*args, **kwargs):
            record.unexpected += 1

        @staticmethod
        def warning(*args, **kwargs):
            record.unexpected += 1

        @staticmethod
        def critical(*args, **kwargs):
            record.unexpected += 1

        @staticmethod
        def information(*args, **kwargs):
            record.unexpected += 1

    monkeypatch.setattr(mw_module, "QMessageBox", FakeBox)
    return record


def acknowledge():
    settings = QSettings("Authentix", "Authentix")
    settings.setValue(NOTICE_KEY, True)
    settings.sync()


def build(qtbot, db, pages, sources=(FEED_SRC, ADV_SRC), gate=None):
    fetcher = FakeFetcher(pages, gate)
    service = UpdateService(db, fetcher=fetcher, sources=sources)
    window = MainWindow(update_service=service)
    qtbot.addWidget(window)
    return window, service, fetcher


def run_update(qtbot, window):
    window.update_action.trigger()
    qtbot.waitUntil(lambda: not window._updating, timeout=5000)


GOOD_PAGES = {FEED_SRC.url: FEED_TEXT, ADV_SRC.url: ADVISORY_TEXT}


# -- availability ------------------------------------------------------------------------
def test_updater_actions_disabled_without_update_service(qtbot, boxes):
    window = MainWindow()
    qtbot.addWidget(window)
    assert not window.update_action.isEnabled()
    assert not window.phrases_action.isEnabled()
    window.check_for_updates()  # no service: nothing happens, no dialog
    assert boxes.texts == [] and boxes.unexpected == 0


def test_update_action_enabled_with_service_and_review_disabled_when_empty(qtbot, db, boxes):
    window, _service, fetcher = build(qtbot, db, GOOD_PAGES)
    assert window.update_action.isEnabled()
    assert not window.phrases_action.isEnabled()
    assert fetcher.requested == []  # never runs at startup


def test_review_enabled_when_only_approved_phrases_exist(qtbot, db, boxes):
    db.add_custom_phrase("approved earlier phrase", "urgency", "test")
    window, _service, _ = build(qtbot, db, GOOD_PAGES)
    assert window.phrases_action.isEnabled()


def test_review_enabled_from_scan_service_database_without_updater(qtbot, db, boxes):
    db.add_custom_phrase("approved earlier phrase", "urgency", "test")
    window = MainWindow(scan_service=ScanService(db))
    qtbot.addWidget(window)
    assert window.phrases_action.isEnabled()
    assert not window.update_action.isEnabled()


# -- first-use notice -----------------------------------------------------------------------
def test_first_click_shows_notice_listing_sources_and_no_upload_statement(qtbot, db, boxes):
    pages = {s.url: "" for s in SOURCES}
    fetcher = FakeFetcher(pages)
    window = MainWindow(update_service=UpdateService(db, fetcher=fetcher))
    qtbot.addWidget(window)
    boxes.answers = [OK]
    run_update(qtbot, window)
    assert len(boxes.texts) == 1
    text = boxes.texts[0]
    for source in SOURCES:
        host = source.url.split("/")[2]
        assert f"{source.name} ({host})" in text
    assert "raw.githubusercontent.com" in text
    assert NOTICE_FOOTER in text
    assert "sends none of your scans, files or history" in text
    assert "never uploaded" not in text
    assert "Online web check" in text
    assert boxes.formats == [Qt.TextFormat.PlainText]


def test_cancel_sets_no_flag_and_makes_no_request_then_notice_returns(qtbot, db, boxes):
    pages = {s.url: "" for s in SOURCES}
    fetcher = FakeFetcher(pages)
    window = MainWindow(update_service=UpdateService(db, fetcher=fetcher))
    qtbot.addWidget(window)
    boxes.answers = [CANCEL, OK]

    window.update_action.trigger()
    assert not window.notice_acknowledged()
    assert fetcher.requested == []
    assert not window._updating and window.update_action.isEnabled()
    assert db.last_update() is None

    run_update(qtbot, window)  # notice appears again; OK this time
    assert len(boxes.texts) == 2
    assert window.notice_acknowledged()
    assert fetcher.requested == [s.url for s in SOURCES]

    run_update(qtbot, window)  # acknowledged: no third notice
    assert len(boxes.texts) == 2
    assert fetcher.requested == [s.url for s in SOURCES] * 2
    assert boxes.unexpected == 0


def test_acknowledgement_is_stored_in_the_isolated_settings_and_persists(
    qtbot, db, boxes, isolated_settings
):
    settings = QSettings("Authentix", "Authentix")
    assert str(isolated_settings) in settings.fileName()
    assert not settings.value(NOTICE_KEY, False, type=bool)
    window, _service, _ = build(qtbot, db, GOOD_PAGES)
    boxes.answers = [OK]
    run_update(qtbot, window)
    assert QSettings("Authentix", "Authentix").value(NOTICE_KEY, False, type=bool) is True
    second_db = ThreatDatabase(":memory:")
    try:
        other, _s2, _f2 = build(qtbot, second_db, GOOD_PAGES)
        assert other.notice_acknowledged()
    finally:
        second_db.close()


# -- running the update ------------------------------------------------------------------------
def test_action_disabled_while_running_and_second_click_ignored(qtbot, db, boxes):
    acknowledge()
    gate = threading.Event()
    window, _service, fetcher = build(qtbot, db, GOOD_PAGES, gate=gate)
    try:
        window.check_for_updates()
        qtbot.waitUntil(lambda: len(fetcher.requested) == 1, timeout=5000)
        assert not window.update_action.isEnabled()
        window.check_for_updates()  # ignored while running
        assert len(fetcher.requested) == 1
    finally:
        gate.set()
    qtbot.waitUntil(lambda: not window._updating, timeout=5000)
    assert window.update_action.isEnabled()
    assert fetcher.requested == [FEED_SRC.url, ADV_SRC.url]


def test_status_bar_shows_counts_and_label_shows_date(qtbot, db, boxes):
    acknowledge()
    window, service, _ = build(qtbot, db, GOOD_PAGES)
    assert window.updated_label.text() == "Threat data updated: never"
    run_update(qtbot, window)
    message = window.statusBar().currentMessage()
    assert message == (
        "Threat data updated: 2 new hosts, 2 phrase suggestions. 2 phrase suggestions to review."
    )
    assert window.updated_label.text() == f"Threat data updated: {db.last_update()[:10]}"
    assert len(service.last_candidates) == 2
    assert window.phrases_action.isEnabled()
    assert boxes.texts == [] and boxes.unexpected == 0


def test_singular_wording(qtbot, db, boxes):
    acknowledge()
    pages = {
        FEED_SRC.url: "https://only-one.example/a",
        ADV_SRC.url: "<p>Never share your OTP with anyone.</p>",
    }
    window, _service, _ = build(qtbot, db, pages)
    run_update(qtbot, window)
    message = window.statusBar().currentMessage()
    assert message == (
        "Threat data updated: 1 new host, 1 phrase suggestion. 1 phrase suggestion to review."
    )
    assert "suggestions" not in message


def test_failed_source_message_is_shown(qtbot, db, boxes):
    acknowledge()
    pages = {FEED_SRC.url: FEED_TEXT, ADV_SRC.url: UpdateError("Could not reach advisory.test.")}
    window, _service, _ = build(qtbot, db, pages)
    run_update(qtbot, window)
    message = window.statusBar().currentMessage()
    assert "TestAdvisory: Could not reach advisory.test." in message
    assert "2 new hosts, 0 phrase suggestions." in message
    assert "to review" not in message
    assert not window.phrases_action.isEnabled()


def test_update_error_shows_user_message_in_status_bar_without_dialog(qtbot, db, boxes):
    acknowledge()
    pages = {FEED_SRC.url: UpdateError("x"), ADV_SRC.url: UpdateError("y")}
    window, _service, _ = build(qtbot, db, pages)
    run_update(qtbot, window)
    assert window.statusBar().currentMessage() == NO_SOURCE_MESSAGE
    assert window.update_action.isEnabled()
    assert window.updated_label.text() == "Threat data updated: never"
    assert boxes.texts == [] and boxes.unexpected == 0


def test_unexpected_worker_error_shows_generic_message(qtbot, db, boxes, monkeypatch):
    acknowledge()
    from frontend import workers

    monkeypatch.setattr(workers, "log_unexpected", lambda exc, context=None: None)
    window, service, _ = build(qtbot, db, GOOD_PAGES)

    def boom(progress=None):
        raise RuntimeError("SECRET-detail")

    service.check_for_updates = boom
    run_update(qtbot, window)
    message = window.statusBar().currentMessage()
    assert message == workers.GENERIC_ERROR
    assert "SECRET" not in message
    assert window.update_action.isEnabled() and boxes.unexpected == 0


# -- review action -----------------------------------------------------------------------------
def test_review_action_opens_dialog_and_updates_state(qtbot, db, boxes, monkeypatch):
    acknowledge()
    window, service, _ = build(qtbot, db, GOOD_PAGES)
    run_update(qtbot, window)
    opened: list[int] = []

    class AutoDialog(PhraseReviewDialog):
        def exec(self):
            opened.append(len(self.pending()))
            self.pending_table.selectRow(0)
            self.approve_selected()
            return 0

    monkeypatch.setattr(mw_module, "PhraseReviewDialog", AutoDialog)
    window.phrases_action.trigger()
    assert opened == [2]
    assert len(service.last_candidates) == 1
    assert [r["phrase"] for r in db.list_custom_phrases()] == ["never share your otp with anyone"]
    assert window.phrases_action.isEnabled()


# -- review dialog ------------------------------------------------------------------------------
def candidates():
    return [
        Candidate("first phrase to review", "authority", "SrcA"),
        Candidate("second phrase to review", "prize_bait", "SrcB"),
    ]


def make_dialog(qtbot, db, cands=None):
    service = UpdateService(db, fetcher=FakeFetcher({}), sources=())
    dialog = PhraseReviewDialog(
        candidates() if cands is None else cands,
        service.approve_phrase,
        db.list_custom_phrases,
        db.delete_custom_phrase,
    )
    qtbot.addWidget(dialog)
    return dialog, service


def set_category(dialog, row, key):
    combo = dialog.pending_table.cellWidget(row, 1)
    combo.setCurrentIndex(combo.findData(key))


def test_dialog_lists_candidates_with_categories_and_sources(qtbot, db):
    dialog, _ = make_dialog(qtbot, db)
    table = dialog.pending_table
    assert table.rowCount() == 2
    assert table.item(0, 0).text() == "first phrase to review"
    assert table.cellWidget(0, 1).currentData() == "authority"
    assert table.cellWidget(1, 1).currentData() == "prize_bait"
    assert table.item(1, 2).text() == "SrcB"
    assert not table.item(1, 2).flags() & Qt.ItemFlag.ItemIsEditable
    assert dialog.approve_button.isEnabled() and not dialog.delete_button.isEnabled()


def test_invalid_edit_shows_inline_error_and_is_not_approved(qtbot, db):
    dialog, _ = make_dialog(qtbot, db)
    dialog.pending_table.item(0, 0).setText("short")
    assert dialog.error_text() == INVALID_TEXT
    dialog.pending_table.selectRow(0)
    dialog.approve_selected()
    assert dialog.error_text() == INVALID_TEXT
    assert db.list_custom_phrases() == []
    assert len(dialog.pending()) == 2
    dialog.pending_table.item(0, 0).setText("a valid phrase text")
    assert dialog.error_text() == ""


def test_overlong_edit_is_invalid(qtbot, db):
    dialog, _ = make_dialog(qtbot, db)
    dialog.pending_table.item(0, 0).setText("x" * 81)
    assert dialog.error_text() == INVALID_TEXT


def test_valid_edit_is_approved_with_the_chosen_category(qtbot, db):
    dialog, _ = make_dialog(qtbot, db)
    dialog.pending_table.item(0, 0).setText("  Edited   PHRASE here;  ")
    set_category(dialog, 0, "urgency")
    dialog.pending_table.selectRow(0)
    dialog.approve_selected()
    (row,) = db.list_custom_phrases()
    assert (row["phrase"], row["category"]) == ("edited phrase here", "urgency")
    assert dialog.error_text() == ""
    assert [c.phrase for c in dialog.pending()] == ["second phrase to review"]
    assert dialog.approved_table.rowCount() == 1
    assert dialog.approved_table.item(0, 0).text() == "edited phrase here"
    assert dialog.approved_table.item(0, 1).text() == "Urgency"
    assert dialog.delete_button.isEnabled()


def test_reject_removes_rows_and_keeps_other_edits(qtbot, db):
    dialog, _ = make_dialog(qtbot, db)
    dialog.pending_table.item(1, 0).setText("edited second phrase")
    set_category(dialog, 1, "call_script")
    dialog.pending_table.selectRow(0)
    dialog.reject_selected()
    (left,) = dialog.pending()
    assert left.phrase == "edited second phrase" and left.category == "call_script"
    assert db.list_custom_phrases() == []
    dialog.pending_table.selectRow(0)
    dialog.reject_selected()
    assert dialog.pending() == []
    assert not dialog.approve_button.isEnabled() and not dialog.reject_button.isEnabled()


def test_approved_phrase_can_be_deleted(qtbot, db):
    dialog, service = make_dialog(qtbot, db, cands=[])
    service.approve_phrase("approved phrase one", "urgency")
    service.approve_phrase("approved phrase two", "authority")
    dialog._fill_approved()
    assert dialog.approved_table.rowCount() == 2
    dialog.approved_table.setCurrentCell(0, 0)
    dialog.delete_selected()
    assert [r["phrase"] for r in db.list_custom_phrases()] == ["approved phrase two"]
    assert dialog.approved_table.rowCount() == 1
    dialog.approved_table.setCurrentCell(0, 0)
    dialog.delete_selected()
    assert db.list_custom_phrases() == []
    assert not dialog.delete_button.isEnabled()


def test_delete_with_nothing_selected_does_nothing(qtbot, db):
    dialog, service = make_dialog(qtbot, db, cands=[])
    service.approve_phrase("approved phrase one", "urgency")
    dialog._fill_approved()
    dialog.approved_table.setCurrentCell(-1, -1)
    dialog.delete_selected()
    assert len(db.list_custom_phrases()) == 1


def test_duplicate_shown_inline(qtbot, db):
    dialog, service = make_dialog(qtbot, db)
    service.approve_phrase("first phrase to review", "authority")
    dialog._fill_approved()
    dialog.pending_table.selectRow(0)
    dialog.approve_selected()
    assert dialog.error_text() == DUPLICATE_TEXT
    assert len(db.list_custom_phrases()) == 1


def test_approve_error_message_is_shown_inline(qtbot, db):
    def failing(phrase, category):
        raise DatabaseError()

    dialog = PhraseReviewDialog(candidates(), failing, db.list_custom_phrases,
                                db.delete_custom_phrase)
    qtbot.addWidget(dialog)
    dialog.pending_table.selectRow(0)
    dialog.approve_selected()
    assert dialog.error_text() == DatabaseError.default_message
    assert len(dialog.pending()) == 2


def test_phrases_are_rendered_as_plain_text(qtbot, db):
    markup = "x <b>bold</b> otp request"
    dialog, _ = make_dialog(qtbot, db, cands=[Candidate(markup, "otp_request", "<i>Src</i>")])
    item = dialog.pending_table.item(0, 0)
    assert item.text() == markup
    assert dialog.pending_table.item(0, 2).text() == "<i>Src</i>"
    dialog.pending_table.selectRow(0)
    dialog.approve_selected()
    assert dialog.approved_table.item(0, 0).text() == markup
    for label in dialog.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText
