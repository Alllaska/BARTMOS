"""Quiet export on file changes, independent of the game launcher."""
import ctypes
import json
import re
import time
import os
from pathlib import Path

from mmr import ROOT, atomic_write, export_history, steam_root
from play import launch_plan
from match_stats import refresh as refresh_stats

STOP = ROOT / 'data/background.stop'
STATUS = ROOT / 'data/background-status.json'


def write_status(path, status):
    # A stale file must not masquerade as a live process. Temporary file errors
    # should not kill the exporter; the next iteration retries publication.
    try:
        atomic_write(path, json.dumps({**status, 'updated_at': int(time.time()),
                                     'pid': os.getpid()}, ensure_ascii=False))
    except OSError:
        pass


def update_stats():
    try:
        if stats_allowed():
            return {'state': 'ready', 'records': refresh_stats()}
        return {'state': 'paused', 'reason': 'dashboard not confirmed idle'}
    except Exception as error:
        # HTTP protocol errors (e.g. IncompleteRead) are not all OSError subclasses.
        # Keep the existing cache, record the type and retry on the next interval.
        return {'state': 'waiting', 'error_type': type(error).__name__, 'reason': str(error)}


def stats_allowed():
    """Fail closed unless the bounded console tail confirms an idle dashboard."""
    config = json.loads((ROOT / 'dist/minify/config/minify_config.json').read_text(encoding='utf-8-sig'))
    log = Path(config['output_path']).parent / 'dota/console.log'
    with log.open('rb') as stream:
        stream.seek(0, 2)
        stream.seek(max(0, stream.tell() - 131072))
        tail = stream.read(131072)
    states = re.findall(rb'\[ShowMMR\] base: ui_state=(\d+)', tail)
    idle = re.findall(rb'\[ShowMMR\] base: capture_idle=([01])', tail)
    return bool(states and idle and states[-1] == b'3' and idle[-1] == b'1')


def export_if_changed(previous):
    config = json.loads((ROOT / 'dist/minify/config/minify_config.json').read_text(encoding='utf-8-sig'))
    steam = steam_root()
    account, _ = launch_plan(steam, config)
    source = steam / f'userdata/{account}/570/local/cfg/user_keys_0_slot3.vcfg'
    stat = source.stat()
    signature = (str(source), stat.st_mtime_ns, stat.st_size)
    if signature == previous:
        return previous, None
    count = export_history(steam, account, ROOT / 'data')
    return signature, {'state': 'ready', 'records': count, 'file': str(ROOT / f'data/mmr-{account}.txt')}


def main():
    # One hidden watcher per Windows login session; a second startup exits immediately.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    # Windows background mode lowers CPU, disk I/O and memory scheduling priority.
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.SetPriorityClass(kernel.GetCurrentProcess(), 0x00100000)
    kernel.SetPriorityClass(kernel.GetCurrentProcess(), 0x00000040)  # IDLE_PRIORITY_CLASS
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    mutex = kernel.CreateMutexW(None, False, 'Local\\BARTMOS_DotaMMR_Exporter')
    if not mutex:
        return 1
    if ctypes.get_last_error() == 183:
        kernel.CloseHandle(mutex)
        return 0
    previous, last_status = None, None
    next_stats, next_heartbeat = 0, 0
    try:
        while not STOP.exists():
            if time.monotonic() >= next_stats:
                write_status(ROOT / 'data/stats-status.json', update_stats())
                next_stats = time.monotonic() + 120
            try:
                previous, status = export_if_changed(previous)
            except Exception as error:
                status = {'state': 'waiting', 'error_type': type(error).__name__, 'reason': str(error)}
            if status is not None and status != last_status:
                write_status(STATUS, status)
                last_status = status
            if time.monotonic() >= next_heartbeat:
                write_status(STATUS, last_status or {'state': 'starting'})
                next_heartbeat = time.monotonic() + 60
            time.sleep(3)
        write_status(STATUS, {'state': 'stopped'})
    finally:
        kernel.CloseHandle(mutex)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
