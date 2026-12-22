"""Smoke test: the main window can be created headless."""
from frontend.main_window import MIN_HEIGHT, MIN_WIDTH, MainWindow


def test_main_window_creates(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)

    assert window.windowTitle() == "Authentix"
    assert window.minimumSize().width() == MIN_WIDTH == 900
    assert window.minimumSize().height() == MIN_HEIGHT == 600
