"""ScanWorker tests: result, safe AuthentixError message, generic fallback."""

import frontend.workers as workers
from backend.exceptions import InvalidInputError
from frontend.workers import GENERIC_ERROR, ScanWorker

SECRET = "sentinel-secret-text"


def test_worker_emits_finished_with_result(qtbot):
    worker = ScanWorker(lambda: {"ok": 1})
    with qtbot.waitSignal(worker.signals.finished, timeout=2000) as blocker:
        worker.run()
    assert blocker.args == [{"ok": 1}]


def test_worker_emits_user_message_for_authentix_error(qtbot):
    def fail():
        raise InvalidInputError("Bad input.")

    worker = ScanWorker(fail)
    with qtbot.waitSignal(worker.signals.error, timeout=2000) as blocker:
        worker.run()
    assert blocker.args == ["Bad input."]


def test_worker_unexpected_error_is_generic_and_logged(qtbot, monkeypatch):
    logged = []
    monkeypatch.setattr(
        workers, "log_unexpected", lambda exc, context=None: logged.append((exc, context))
    )

    def boom():
        raise RuntimeError(SECRET)

    worker = ScanWorker(boom)
    with qtbot.waitSignal(worker.signals.error, timeout=2000) as blocker:
        worker.run()
    message = blocker.args[0]
    assert message == GENERIC_ERROR
    assert SECRET not in message
    assert "Traceback" not in message
    assert len(logged) == 1
    assert isinstance(logged[0][0], RuntimeError)
    assert logged[0][1] == "worker"


def test_worker_runs_on_thread_pool(qtbot):
    from PySide6.QtCore import QThreadPool

    worker = ScanWorker(lambda: 42)
    with qtbot.waitSignal(worker.signals.finished, timeout=5000) as blocker:
        QThreadPool.globalInstance().start(worker)
    assert blocker.args == [42]


def test_window_start_worker_callbacks(qtbot):
    from frontend.main_window import MainWindow

    window = MainWindow()
    qtbot.addWidget(window)
    results = []
    window.start_worker(lambda: 7, results.append, lambda m: results.append(("err", m)))
    qtbot.waitUntil(lambda: results == [7], timeout=5000)
    assert not window._workers


# ------------------------------------------- review fixes: bug condition C6
# Exploration test for bugfix.md 1.7 (design.md Property 6).

import pytest  # noqa: E402
import shiboken6  # noqa: E402


def _ok():
    return 1


def _auth_fail():
    raise InvalidInputError("Bad input.")


def _value_fail():
    raise ValueError(SECRET)


@pytest.mark.parametrize("fn", [_ok, _auth_fail, _value_fail], ids=["ok", "authentix", "value"])
def test_worker_with_deleted_signals_exits_silently(fn, capsys, monkeypatch):
    # The generic path logs; keep the logger out of stderr so only the emit is tested.
    monkeypatch.setattr(workers, "log_unexpected", lambda exc, context=None: None)
    worker = ScanWorker(fn)
    shiboken6.delete(worker.signals)
    worker.run()
    assert capsys.readouterr().err == ""
