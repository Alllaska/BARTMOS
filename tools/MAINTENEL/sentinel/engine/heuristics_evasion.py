"""Evasion heuristic: a busy process that vanishes when Task Manager opens.

Miners (and some loaders) watch for Task Manager / Process Explorer and exit
or hide as soon as the window appears. We cannot see window visibility without
extra hooks, but the process exit is observable: sample the process table every
few seconds, remember which processes were consuming CPU, and flag a
high-CPU process that disappears within a short window after a monitoring tool
was first seen.

The signal is intentionally advisory: it never blocks anything by itself. It
carries enough context for the user to decide (the executable is usually still
on disk and can be quarantined from the toast).
"""
from __future__ import annotations

import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from sentinel.engine.scoring import Signal

logger = logging.getLogger(__name__)

SIGNAL_KIND = "evasive_exit"

# Monitoring tools whose appearance often scares off a miner.
MONITOR_NAMES = {
    "taskmgr.exe",
    "systeminformer.exe",
    "processhacker.exe",
    "procexp.exe",
    "procexp64.exe",
}

WINDOWS_DIR = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows"))


@dataclass
class ProcInfo:
    name: str
    exe: str | None
    cpu_seconds: float


@dataclass
class EvasionHit:
    pid: int
    name: str
    exe: str
    signal: Signal
    seconds_after_monitor: float
    avg_cpu_percent: float
    lifetime_seconds: float


@dataclass
class _Tracked:
    info: ProcInfo
    first_seen: float
    last_seen: float
    cpu_base: float
    cpu_last: float

    @property
    def cpu_delta(self) -> float:
        return max(0.0, self.cpu_last - self.cpu_base)


def _psutil_snapshot() -> dict[int, ProcInfo]:
    import psutil

    out: dict[int, ProcInfo] = {}
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = p.info
            pid = int(info["pid"])
            name = info.get("name") or ""
            exe = info.get("exe")
            cpu = p.cpu_times()
            seconds = float(cpu.user + cpu.system)
            out[pid] = ProcInfo(name=name, exe=exe, cpu_seconds=seconds)
        except Exception:
            continue
    return out


def _signed_and_trusted(exe: str) -> bool:
    try:
        from sentinel.engine.authenticode import verify_pe_signature

        v = verify_pe_signature(exe)
        return bool(v.is_valid and v.is_trusted)
    except Exception:
        return False


class TaskmgrEvasionProbe:
    """Detect CPU-heavy processes exiting right after a monitoring tool opens."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        min_cpu_percent: float = 15.0,
        min_lifetime_seconds: float = 20.0,
        min_cpu_seconds: float = 5.0,
        monitor_names: set[str] | None = None,
        snapshot_fn: Callable[[], dict[int, ProcInfo]] | None = None,
        signature_ok: Callable[[str], bool] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.min_cpu_percent = min_cpu_percent
        self.min_lifetime_seconds = min_lifetime_seconds
        self.min_cpu_seconds = min_cpu_seconds
        self.monitor_names = {
            n.lower() for n in (monitor_names or MONITOR_NAMES)
        }
        self.snapshot_fn = snapshot_fn or _psutil_snapshot
        self.signature_ok = signature_ok or _signed_and_trusted
        self._tracked: dict[int, _Tracked] = {}
        self._monitor_seen_at: float | None = None
        self._monitor_was_present = False
        self._own_pid = os.getpid()

    # ------------------------------------------------------------------ #
    def sample(self, now: float | None = None) -> list[EvasionHit]:
        """Take one snapshot and return evasion hits (exited processes)."""
        now = time.time() if now is None else now
        try:
            snap = self.snapshot_fn()
        except Exception as exc:
            logger.debug("evasion snapshot failed: %s", exc)
            return []

        monitor_present = any(
            (p.name or "").lower() in self.monitor_names for p in snap.values()
        )
        if monitor_present and not self._monitor_was_present:
            self._monitor_seen_at = now
            logger.debug("monitoring tool opened at %.1f", now)
        self._monitor_was_present = monitor_present

        hits: list[EvasionHit] = []
        for pid, tracked in list(self._tracked.items()):
            if pid in snap:
                continue
            hit = self._evaluate_exit(pid, tracked, now)
            if hit is not None:
                hits.append(hit)
            self._tracked.pop(pid, None)

        for pid, info in snap.items():
            cur = self._tracked.get(pid)
            if cur is None:
                self._tracked[pid] = _Tracked(
                    info=info,
                    first_seen=now,
                    last_seen=now,
                    cpu_base=info.cpu_seconds,
                    cpu_last=info.cpu_seconds,
                )
            else:
                cur.info = info
                cur.last_seen = now
                cur.cpu_last = info.cpu_seconds

        # Drop state for dead pids even if they were filtered out.
        for pid in list(self._tracked):
            if pid not in snap:
                self._tracked.pop(pid, None)

        return hits

    # ------------------------------------------------------------------ #
    def _evaluate_exit(
        self, pid: int, t: _Tracked, now: float
    ) -> EvasionHit | None:
        if pid == self._own_pid:
            return None
        if self._monitor_seen_at is None:
            return None

        since_monitor = now - self._monitor_seen_at
        if since_monitor < 0 or since_monitor > self.window_seconds:
            return None

        lifetime = max(0.0, t.last_seen - t.first_seen)
        if lifetime < self.min_lifetime_seconds:
            return None

        cpu_delta = t.cpu_delta
        if cpu_delta < self.min_cpu_seconds:
            return None
        avg_cpu = 100.0 * cpu_delta / lifetime
        if avg_cpu < self.min_cpu_percent:
            return None

        name = t.info.name or Path(t.info.exe or "").name or f"pid {pid}"
        exe = t.info.exe or ""
        if not exe:
            return None
        norm_exe = os.path.normcase(exe)
        if norm_exe.startswith(WINDOWS_DIR + os.sep):
            return None
        if norm_exe == os.path.normcase(os.path.abspath(sys.executable)):
            return None
        try:
            if self.signature_ok(exe):
                return None
        except Exception:
            pass

        reason = (
            f"{name} завершился через {since_monitor:.0f} с после открытия "
            f"средства мониторинга (средняя загрузка CPU {avg_cpu:.0f}%, "
            f"прожил {lifetime:.0f} с)"
        )
        sig = Signal(
            kind=SIGNAL_KIND,
            subject=f"file:{exe}",
            reason=reason,
            weight=45.0,
            engine="evasion",
        )
        logger.warning("EVASIVE EXIT: pid=%d %s -> %s", pid, name, reason)
        return EvasionHit(
            pid=pid,
            name=name,
            exe=exe,
            signal=sig,
            seconds_after_monitor=since_monitor,
            avg_cpu_percent=avg_cpu,
            lifetime_seconds=lifetime,
        )
