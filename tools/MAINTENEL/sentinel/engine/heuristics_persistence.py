"""Persistence heuristic — scores a single autostart entry.

The ``PersistenceMonitor`` (engine/persistence_monitor.py) reports entries
that are *new or changed* since the last scan. This heuristic turns one such
entry into zero or more `Signal`s: where the entry points (a user-writable
staging folder), how it launches (a system LOLBin, an encoded/hidden command),
and what the target file is (unsigned, or already gone).

Nothing here removes or blocks anything: like every other detector, the
signals flow into the shared scorer and, above the notify threshold, into the
same notify-only alert/toast path the user already decides on.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Callable

from sentinel.engine.scoring import Signal

logger = logging.getLogger(__name__)

# Locations where miners/stealers typically stage their payloads. A new
# autostart entry pointing here is suspicious; in Program Files / System32 it
# is routine, so those paths are never scored as "user path".
_USER_PATH_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\programdata\\",
    "\\users\\public\\",
)

# System binaries frequently abused to launch a payload ("living off the land").
_LOLBIN_RE = re.compile(
    r"\b(powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|"
    r"installutil|msbuild|bitsadmin|certutil|wmic|forfiles|msiexec)\b",
    re.IGNORECASE,
)

# Base64 / encoded command fragments (classic hidden payload).
_ENCODED_RE = re.compile(
    r"(-enc\b|-encodedcommand|frombase64string|/[eE][nN][cC]\b|base64)",
    re.IGNORECASE,
)

# Flags that hide the window or run silently.
_HIDDEN_RE = re.compile(
    r"(-w(indowstyle)?\s+hidden|-nop\b|-noprofile|-sta\b|/silent|/quiet)",
    re.IGNORECASE,
)

_EXEC_EXTS = frozenset(
    {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd",
     ".ps1", ".vbs", ".js", ".hta", ".jar", ".py"}
)


def _is_user_path(path: str | None) -> bool:
    if not path:
        return False
    lower = path.lower()
    return any(marker in lower for marker in _USER_PATH_MARKERS)


def _default_signature_ok(path: str) -> bool:
    """True if the PE has a valid, trusted signature (best-effort)."""
    try:
        from sentinel.engine.authenticode import verify_pe_signature

        verdict = verify_pe_signature(path)
        return bool(verdict.is_signed and verdict.is_valid)
    except Exception:
        # Unsure: do not add an "unsigned" signal on a failed check.
        return True


class PersistenceHeuristic:
    """Turns one `PersistenceEntry` into weighted `Signal`s."""

    def signals_for(
        self,
        entry,
        *,
        signature_ok: Callable[[str], bool] | None = None,
        file_exists: Callable[[str], bool] | None = None,
        include_new: bool = True,
    ) -> list[Signal]:
        """Score a single autorun entry.

        ``signature_ok`` / ``file_exists`` are injectable for tests; when not
        given the real WinTrust check and ``os.path.isfile`` are used.
        """
        sig_ok = signature_ok or _default_signature_ok
        exists = file_exists or os.path.isfile

        subject = f"persist:{entry.key}"
        command = entry.command or ""
        target = entry.target
        signals: list[Signal] = []

        def add(kind: str, reason: str) -> None:
            signals.append(
                Signal(kind=kind, subject=subject, reason=reason, engine="persistence")
            )

        if include_new:
            add(
                "auto_persistence_new",
                f"Появился новый автозапуск: {entry.location} → "
                f"{entry.name} ({command[:120]})".strip(),
            )

        if _is_user_path(target):
            add(
                "auto_persistence_user_path",
                f"Автозапуск указывает в пользовательскую папку: {target}",
            )

        if _LOLBIN_RE.search(command):
            add(
                "auto_persistence_lolbin",
                f"Автозапуск запускается через системную утилиту: {command[:120]}",
            )

        if _ENCODED_RE.search(command):
            add(
                "auto_persistence_encoded",
                "В команде автозапуска есть закодированный (base64) фрагмент",
            )

        if _HIDDEN_RE.search(command):
            add(
                "auto_persistence_hidden",
                "В команде автозапуска задано скрытое окно или тихий режим",
            )

        # Target-file checks — only meaningful when we resolved a path.
        if target:
            if not exists(target):
                add(
                    "auto_persistence_missing_target",
                    f"Целевой файл автозапуска не найден: {target}",
                )
            else:
                suffix = Path(target).suffix.lower()
                # Only flag "unsigned" for user-writable locations: system
                # binaries are often catalog-signed (WinVerifyTrust sees no
                # embedded signature) and would otherwise look unsigned.
                if suffix in _EXEC_EXTS and _is_user_path(target):
                    try:
                        if not sig_ok(target):
                            add(
                                "auto_persistence_unsigned",
                                f"Неподписанный файл в автозапуске: {target}",
                            )
                    except Exception as exc:
                        logger.debug("signature check failed for %s: %s", target, exc)

        return signals
