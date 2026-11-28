"""Unit tests for the persistence monitor (baseline + delta detection)."""
from __future__ import annotations

import pytest

from sentinel.engine.persistence_monitor import (
    PersistenceEntry,
    PersistenceMonitor,
    _exe_from_command,
)


def _entry(key: str, command: str, target: str | None = None) -> PersistenceEntry:
    return PersistenceEntry(
        key=key,
        kind="run_key",
        name=key,
        command=command,
        target=target,
        location="test",
    )


def test_first_scan_seeds_baseline_silently(tmp_path):
    baseline = tmp_path / "baseline.json"
    cached = [_entry("k1", "a"), _entry("k2", "b")]
    mon = PersistenceMonitor(baseline, collect_fn=lambda: list(cached))

    assert mon.scan() == []
    assert baseline.exists()

    # Second scan with nothing changed is also silent.
    assert mon.scan() == []


def test_new_entry_is_reported_once(tmp_path):
    baseline = tmp_path / "baseline.json"
    state = {"entries": [_entry("k1", "a")]}
    mon = PersistenceMonitor(baseline, collect_fn=lambda: list(state["entries"]))
    mon.scan()  # seed

    state["entries"] = [_entry("k1", "a"), _entry("k2", r"C:\Temp\miner.exe")]
    findings = mon.scan()
    assert [e.key for e in findings] == ["k2"]

    # The new entry is now part of the baseline: no repeat alerts.
    assert mon.scan() == []


def test_changed_entry_is_reported(tmp_path):
    baseline = tmp_path / "baseline.json"
    state = {"entries": [_entry("k1", "original command")]}
    mon = PersistenceMonitor(baseline, collect_fn=lambda: list(state["entries"]))
    mon.scan()

    state["entries"] = [_entry("k1", "tampered command")]
    findings = mon.scan()
    assert [e.key for e in findings] == ["k1"]


def test_baseline_survives_reload(tmp_path):
    baseline = tmp_path / "baseline.json"
    entries = [_entry("k1", "a")]
    PersistenceMonitor(baseline, collect_fn=lambda: list(entries)).scan()

    # A brand-new monitor instance must not re-alert on the same entries.
    mon2 = PersistenceMonitor(baseline, collect_fn=lambda: list(entries))
    assert mon2.scan() == []


def test_removed_entries_are_forgotten(tmp_path):
    baseline = tmp_path / "baseline.json"
    state = {"entries": [_entry("k1", "a"), _entry("k2", "b")]}
    mon = PersistenceMonitor(baseline, collect_fn=lambda: list(state["entries"]))
    mon.scan()

    state["entries"] = [_entry("k1", "a")]
    assert mon.scan() == []  # k2 removal is not an alert

    # Re-appearing k2 is treated as new again.
    state["entries"] = [_entry("k1", "a"), _entry("k2", "b")]
    assert [e.key for e in mon.scan()] == ["k2"]


def test_alert_existing_on_first_run(tmp_path):
    baseline = tmp_path / "baseline.json"
    cached = [_entry("k1", "a"), _entry("k2", "b")]
    mon = PersistenceMonitor(
        baseline, collect_fn=lambda: list(cached), alert_existing=True
    )
    assert sorted(e.key for e in mon.scan()) == ["k1", "k2"]


def test_exe_from_command_parsing():
    assert _exe_from_command(r'"C:\Program Files\A\a.exe" -arg') == r"C:\Program Files\A\a.exe"
    assert _exe_from_command(r"C:\Temp\x.exe") == r"C:\Temp\x.exe"
    # Bare command names resolve through PATH, so they are not treated as paths.
    assert _exe_from_command("powershell.exe -nop") is None
    assert _exe_from_command("") is None
    assert _exe_from_command(None) is None


_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Users\\Alaska\\AppData\\Local\\Temp\\miner.exe</Command>
      <Arguments>--donate-level 1</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def test_scheduled_task_actions_are_parsed(tmp_path):
    from sentinel.engine.persistence_monitor import _collect_scheduled_tasks

    sub = tmp_path / "SomeFolder"
    sub.mkdir()
    (sub / "MinerTask").write_text(_TASK_XML, encoding="utf-8")

    entries = _collect_scheduled_tasks(tasks_dir=tmp_path)
    assert len(entries) == 1
    e = entries[0]
    assert e.kind == "scheduled_task"
    assert e.name == "SomeFolder\\MinerTask"
    assert e.target == r"C:\Users\Alaska\AppData\Local\Temp\miner.exe"
    assert "--donate-level 1" in e.command


def test_scheduled_tasks_com_preferred_with_xml_fallback(monkeypatch):
    from sentinel.engine import persistence_monitor as pm

    monkeypatch.setattr(pm, "_collect_scheduled_tasks_com", lambda: ["com"])
    monkeypatch.setattr(pm, "_collect_scheduled_tasks", lambda: ["xml"])
    assert pm._collect_scheduled_tasks_all() == ["com"]

    monkeypatch.setattr(pm, "_collect_scheduled_tasks_com", lambda: [])
    assert pm._collect_scheduled_tasks_all() == ["xml"]


def test_service_path_normalization():
    from sentinel.engine.persistence_monitor import _normalize_service_path

    assert _normalize_service_path(r"system32\DRIVERS\foo.sys").lower().endswith(
        r"system32\drivers\foo.sys"
    )
    assert _normalize_service_path(r"\SystemRoot\System32\svc.exe").lower().endswith(
        r"system32\svc.exe"
    )
    assert _normalize_service_path(r"\??\C:\Temp\x.exe") == r"C:\Temp\x.exe"


def test_remove_autostart_reg_value_delete_and_restore(monkeypatch):
    import winreg

    from sentinel.engine.persistence_monitor import remove_autostart

    seen = {}
    monkeypatch.setattr(winreg, "OpenKey", lambda *a, **k: object())
    monkeypatch.setattr(winreg, "CloseKey", lambda key: None)
    monkeypatch.setattr(
        winreg, "DeleteValue", lambda key, name: seen.__setitem__("deleted", name)
    )
    monkeypatch.setattr(
        winreg, "SetValueEx",
        lambda key, name, reserved, typ, value: seen.__setitem__("set", (name, value)),
    )

    ok, _ = remove_autostart(
        {"type": "reg_value", "hive": "HKCU", "path": r"Software\X\Run", "name": "evil"}
    )
    assert ok is True
    assert seen["deleted"] == "evil"
    assert "set" not in seen

    ok, _ = remove_autostart(
        {
            "type": "reg_value",
            "hive": "HKLM",
            "path": r"Software\X\Winlogon",
            "name": "Shell",
            "restore": "explorer.exe",
        }
    )
    assert ok is True
    assert seen["set"] == ("Shell", "explorer.exe")


def test_remove_autostart_rejects_unknown_hint():
    from sentinel.engine.persistence_monitor import remove_autostart

    assert remove_autostart(None)[0] is False
    assert remove_autostart({})[0] is False
    assert remove_autostart({"type": "bogus"})[0] is False


def test_remove_scheduled_task_splits_folder_and_leaf(monkeypatch):
    pytest.importorskip("win32com.client")
    import pythoncom
    import win32com.client

    from sentinel.engine.persistence_monitor import remove_autostart

    seen = {}

    class _Folder:
        def __init__(self, path):
            self.path = path

        def DeleteTask(self, leaf, flags):
            seen["delete"] = (self.path, leaf, flags)

    class _Service:
        def Connect(self):
            seen["connected"] = True

        def GetFolder(self, path):
            seen["folder"] = path
            return _Folder(path)

    monkeypatch.setattr(pythoncom, "CoInitialize", lambda: None)
    monkeypatch.setattr(win32com.client, "Dispatch", lambda prog: _Service())

    ok, _ = remove_autostart(
        {"type": "scheduled_task", "path": r"\Microsoft\Windows\Foo"}
    )
    assert ok is True
    assert seen["folder"] == r"\Microsoft\Windows"
    assert seen["delete"][1] == "Foo"

    ok, _ = remove_autostart({"type": "scheduled_task", "path": r"\RootTask"})
    assert ok is True
    assert seen["folder"] == "\\"
    assert seen["delete"][1] == "RootTask"


def test_entry_roundtrip_keeps_remove_hint():
    e = PersistenceEntry(
        key="run_key:HKCU Run:evil", kind="run_key", name="evil",
        command="c", target="t", location="HKCU Run",
        remove_hint={"type": "reg_value", "hive": "HKCU"},
    )
    assert PersistenceEntry.from_dict(e.to_dict()) == e
