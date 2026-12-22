"""ModelUpdateWorker: retrain, gate, hot-reload and the offline abort path.

No network: ``fetch`` is a fake built on the offline corpus, and training uses
a small pipeline so each run takes about a second.

**Validates: Requirements 11.3, 11.4, 11.7, 11.13, 14.4**
"""

import functools
import threading

from PySide6.QtCore import QThreadPool

from frontend.workers import OFFLINE_ERROR, ModelUpdateWorker, ScanWorker
from backend.scripts import train_url_model as trainer

MARKED = "my-evil-shop.example"


def fake_fetch(feeds_ok: bool):
    """Offline corpus; ``feeds_ok`` pretends one live feed answered."""

    def fetch(session, progress=None):
        assert session is None  # the test never hands over a real session
        data = trainer.fetch_training_data(offline=True, progress=progress,
                                           fallback_benign=300, fallback_malicious=150)
        data.feed_results = {"openphish": 5 if feeds_ok else 0, "tranco": 0}
        return data

    return fetch


def recording_train(seen: list):
    fast = functools.partial(trainer.train_and_validate,
                             pipeline=trainer.build_pipeline(n_estimators=10))

    def train(data, progress, gate, **kwargs):
        seen.append((data, kwargs))
        return fast(data, progress, gate, **kwargs)

    return train


def make_worker(service, tmp_path, *, feeds_ok=True, gate=0.0, seen=None):
    return ModelUpdateWorker(
        service, fetch=fake_fetch(feeds_ok), train=recording_train([] if seen is None else seen),
        gate=gate, synthetic=200, models_path=tmp_path / "models", data_path=tmp_path / "data",
    )


def test_accepted_run_writes_artifacts_and_hot_reloads(qtbot, service, tmp_path):
    service.trust_marks.add_or_update(MARKED, "Dangerous")
    seen, progress = [], []
    worker = make_worker(service, tmp_path, seen=seen)
    worker.signals.progress.connect(progress.append)
    with qtbot.waitSignal(worker.signals.finished, timeout=60000) as blocker:
        worker.run()
    result = blocker.args[0]
    assert result.accepted and not result.aborted
    artifact = tmp_path / "models" / trainer.MODEL_FILENAME
    assert artifact.is_file() and (tmp_path / "models" / trainer.METRICS_FILENAME).is_file()
    predictor = service.hybrid_engine.predictor
    assert predictor.is_available and predictor.artifact_path == artifact
    # Trust marks were included and the network requirement was passed on.
    data, kwargs = seen[0]
    assert any(s.url == f"http://{MARKED}/" and s.label == 1 for s in data.samples)
    assert kwargs["require_network"] is True
    assert progress and all(isinstance(p, str) and "%" in p for p in progress)


def test_rejected_gate_keeps_previous_model(qtbot, service, tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    old = models / trainer.MODEL_FILENAME
    old.write_bytes(b"previous-model")
    worker = make_worker(service, tmp_path, gate=1.01)
    with qtbot.waitSignal(worker.signals.finished, timeout=60000) as blocker:
        worker.run()
    result = blocker.args[0]
    assert not result.accepted and result.rejected_accuracy is not None
    assert old.read_bytes() == b"previous-model"
    assert not service.hybrid_engine.predictor.is_available  # nothing was hot-reloaded


def test_all_feeds_unreachable_aborts_and_keeps_artifact(qtbot, service, tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    old = models / trainer.MODEL_FILENAME
    old.write_bytes(b"previous-model")
    seen = []
    worker = make_worker(service, tmp_path, feeds_ok=False, seen=seen)
    with qtbot.waitSignal(worker.signals.error, timeout=30000) as blocker:
        worker.run()
    assert blocker.args == [OFFLINE_ERROR]
    assert "appears to be offline" in OFFLINE_ERROR
    assert old.read_bytes() == b"previous-model"
    assert sorted(p.name for p in models.iterdir()) == [trainer.MODEL_FILENAME]
    assert seen == []  # training never started


def test_worker_runs_off_the_gui_thread(qtbot, service, tmp_path):
    threads = []
    worker = make_worker(service, tmp_path, feeds_ok=False)
    worker.signals.progress.connect(lambda _text: None)
    original = worker._update
    worker._fn = lambda: (threads.append(threading.current_thread()), original())[1]
    with qtbot.waitSignal(worker.signals.error, timeout=30000):
        QThreadPool.globalInstance().start(worker)
    assert threads and threads[0] is not threading.main_thread()


def test_url_scan_runs_off_the_gui_thread(qtbot, service):
    """GSB checks happen inside scan_url, which the GUI runs in a ScanWorker."""
    threads = []

    def scan():
        threads.append(threading.current_thread())
        return service.scan_url("https://example.com/")

    worker = ScanWorker(scan)
    with qtbot.waitSignal(worker.signals.finished, timeout=30000) as blocker:
        QThreadPool.globalInstance().start(worker)
    assert blocker.args[0].score >= 0
    assert threads and threads[0] is not threading.main_thread()
