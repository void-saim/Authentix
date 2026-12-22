"""An offline Update Model run through ModelUpdateWorker leaves the existing artifact
byte-for-byte (task 9.1 (e), GUI half).

Moved from backend/tests/test_authentix_core.py because it imports ``frontend.workers``
and uses ``qtbot``. The fixtures and helpers come from that module; no test function
is imported, so nothing runs twice. No real network (``backend.tests.netguard``).

**Validates: Requirements 15.7, 15.8**
"""
from __future__ import annotations

import pytest

from backend.services.scan_service import ScanService
from backend.tests.netguard import block_network  # noqa: F401 - autouse: blocks real network
from backend.tests.test_authentix_core import (  # noqa: F401 - db, existing_artifacts are fixtures
    FailingSession,
    _requests_errors,
    db,
    existing_artifacts,
    snapshot,
)


def test_offline_model_update_worker_keeps_existing_artifact(qtbot, db, existing_artifacts):
    pytest.importorskip("sklearn")
    from frontend.workers import OFFLINE_ERROR, ModelUpdateWorker

    models, data_path = existing_artifacts
    before = snapshot(models, data_path)
    service = ScanService(db)
    trained = []
    worker = ModelUpdateWorker(
        service, session=FailingSession(_requests_errors()["connection"]),
        train=lambda *args, **kwargs: trained.append(args),
        gate=0.0, models_path=models, data_path=data_path)

    with qtbot.waitSignal(worker.signals.error, timeout=60000) as blocker:
        worker.run()

    assert blocker.args == [OFFLINE_ERROR]
    assert trained == []
    assert snapshot(models, data_path) == before
    assert not service.hybrid_engine.predictor.is_available  # nothing was hot-reloaded
