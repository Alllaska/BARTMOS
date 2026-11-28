"""Launcher for toast action handling (sentinelalert:// protocol).

Windows starts this with the full URI as the only argument. Runs with
pythonw.exe via the registry entry, so no console window appears.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel.response.alert_actions import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
