"""Background workers: run a scan or a model retrain off the GUI thread."""

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, Signal

from backend.exceptions import AuthentixError, UpdateError
from backend.logging_setup import log_unexpected

GENERIC_ERROR = "Something went wrong. The details were saved to the log."


class WorkerSignals(QObject):
    """Signals emitted by a ScanWorker."""

    finished = Signal(object)
    error = Signal(str)


class ScanWorker(QRunnable):
    """Runs ``fn`` on a thread-pool thread and reports the outcome by signal.

    The signals object is owned by the worker and auto-delete is off, so the
    owner must keep the worker referenced until a signal has been delivered.
    """

    def __init__(self, fn: Callable[[], object]) -> None:
        super().__init__()
        self.setAutoDelete(False)
        self._fn = fn
        self.signals = WorkerSignals()

    def run(self) -> None:
        """Call ``fn``; emit ``finished(result)`` or ``error(message)``."""
        try:
            result = self._fn()
        except AuthentixError as exc:
            self._emit("error", exc.user_message)
        except Exception as exc:  # noqa: BLE001 - thread boundary: nothing may escape
            log_unexpected(exc, context="worker")
            self._emit("error", GENERIC_ERROR)
        else:
            self._emit("finished", result)

    def _emit(self, signal_name: str, value: object) -> None:
        """Emit ``signals.<signal_name>(value)``, ignoring a deleted signals object."""
        # Thread boundary: at interpreter shutdown the signals QObject can be
        # deleted while this worker is still running, so exit silently.
        try:
            getattr(self.signals, signal_name).emit(value)
        except RuntimeError:
            return


OFFLINE_ERROR = (
    "No threat feed could be reached; the device appears to be offline. "
    "The existing model was kept."
)


class ModelUpdateSignals(WorkerSignals):
    """ScanWorker signals plus ``progress(text)`` for the retrain stages."""

    progress = Signal(str)


class ModelUpdateWorker(ScanWorker):
    """Fetches the feeds, retrains through the Validation_Gate and hot-reloads.

    Emits ``progress(text)`` while running, ``finished(TrainResult)`` when a
    model was trained (check ``result.accepted``: False means the gate
    rejected it and the previous model was kept), or ``error(message)``.
    When every feed is unreachable the run aborts before any file is written
    and ``error`` carries ``OFFLINE_ERROR``.

    ``fetch`` and ``train`` default to ``fetch_training_data`` and
    ``train_and_validate`` from ``backend/scripts/train_url_model.py``, the same code
    path as the command line. They are injectable so tests never use the
    network.
    """

    def __init__(
        self,
        service,
        *,
        session=None,
        fetch: Callable[..., object] | None = None,
        train: Callable[..., object] | None = None,
        gate: float | None = None,
        synthetic: int | None = None,
        models_path: Path | None = None,
        data_path: Path | None = None,
    ) -> None:
        super().__init__(self._update)
        self.signals = ModelUpdateSignals()
        self._service = service
        self._session = session
        self._fetch = fetch
        self._train = train
        self._gate = gate
        self._synthetic = synthetic
        self._models_path = Path(models_path) if models_path is not None else None
        self._data_path = Path(data_path) if data_path is not None else None

    def _report(self, stage: str, percent: int) -> None:
        """Progress callback handed to the trainer (runs on the worker thread)."""
        self._emit("progress", f"{stage.capitalize()} ({percent}%)")

    def _update(self):
        """Fetch, add trust marks and synthetic data, train, then hot-reload."""
        from backend.scripts import train_url_model as trainer  # heavy (sklearn): load on demand

        fetch = self._fetch or trainer.fetch_training_data
        train = self._train or trainer.train_and_validate
        data = fetch(self._session, progress=self._report)
        if data.all_feeds_failed:
            # Fail fast; train_and_validate(require_network=True) would also abort.
            raise UpdateError(OFFLINE_ERROR)
        marks = self._service.trust_marks.list()
        synthetic = {} if self._synthetic is None else {"count": self._synthetic}
        data = trainer.add_trust_marks_and_synthetic(data, marks, **synthetic)
        gate = trainer.DEFAULT_GATE if self._gate is None else self._gate
        result = train(data, self._report, gate, models_path=self._models_path,
                       data_path=self._data_path, require_network=True)
        if result.aborted:
            raise UpdateError(result.message)
        if result.accepted:
            artifact = (self._models_path / trainer.MODEL_FILENAME
                        if self._models_path is not None else None)
            self._service.reload_advance_model(artifact)
        return result
