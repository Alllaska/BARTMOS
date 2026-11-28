"""Launcher for the user-session alert daemon.

Started at logon via HKCU\\...\\Run. Must run with pythonw.exe so no console
window appears. Kept at the project root so the Run entry stays short.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel.ui.alert_daemon import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
