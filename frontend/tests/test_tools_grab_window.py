"""frontend/tools/grab_window.py runs offscreen and writes a light and a dark PNG."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "frontend" / "tools" / "grab_window.py"


def test_grab_window_writes_two_different_screenshots(tmp_path):
    out = tmp_path / "shots"
    home = tmp_path / "home"
    home.mkdir()
    env = dict(os.environ)
    env.update({
        "QT_QPA_PLATFORM": "offscreen",
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / "data"),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_CACHE_HOME": str(home / "cache"),
    })
    result = subprocess.run(
        [sys.executable, str(TOOL), str(out)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    light = out / "main_window_light.png"
    dark = out / "main_window_dark.png"
    assert light.is_file() and dark.is_file()
    assert light.stat().st_size > 10_000
    assert dark.stat().st_size > 10_000
    assert light.read_bytes() != dark.read_bytes()
    assert str(light) in result.stdout and str(dark) in result.stdout
