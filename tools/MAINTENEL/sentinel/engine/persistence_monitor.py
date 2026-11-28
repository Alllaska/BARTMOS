"""Persistence / autorun monitor (Windows).

Collects the classic autostart locations, keeps a baseline of what was already
present, and reports only *new or changed* entries. This catches the way
cryptominers (and most other malware) survive a reboot without drowning the
user in the hundreds of legitimate autostart entries Windows and installed
apps ship with.

Sources:
    * Run / RunOnce keys (HKCU, HKLM, WOW6432Node)
    * Services (ImagePath in HKLM\\SYSTEM\\CurrentControlSet\\Services)
    * Scheduled tasks (Task Scheduler COM API, falling back to the XML task
      definitions under System32\\Tasks)
    * Startup folders (per-user and common)
    * Image File Execution Options with a ``Debugger`` value (IFEO hijack)
    * Winlogon ``Shell`` / ``Userinit`` / ``Taskman`` overrides

Nothing is removed or blocked. New/changed entries become ``autorun_found``
events that the detection consumer triages with the persistence heuristic and
pushes through the normal notify-only alert path.

On a non-Windows host ``collect_entries`` returns an empty list, so the
monitor is a harmless no-op.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

logger = logging.getLogger(__name__)

_IS_WINDOWS = os.name == "nt"


# --------------------------------------------------------------------------- #
# Entry model
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class PersistenceEntry:
    """One autostart item (registry value, service, task, …)."""

    key: str            # stable identity: "<kind>:<location>:<name>"
    kind: str           # run_key | service | scheduled_task | startup | ifeo | winlogon
    name: str
    command: str        # raw command / ImagePath / task action
    target: str | None  # best-effort executable path
    location: str       # human-readable source
    # Machine-actionable recipe for removing exactly this entry, used only
    # when the user presses "В карантин" on the finding. None = not removable.
    remove_hint: dict | None = None

    @property
    def fingerprint(self) -> str:
        raw = f"{self.kind}|{self.name}|{self.command}|{self.target or ''}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "name": self.name,
            "command": self.command,
            "target": self.target,
            "location": self.location,
            "remove_hint": self.remove_hint,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PersistenceEntry":
        return cls(
            key=str(data.get("key") or ""),
            kind=str(data.get("kind") or ""),
            name=str(data.get("name") or ""),
            command=str(data.get("command") or ""),
            target=data.get("target"),
            location=str(data.get("location") or ""),
            remove_hint=data.get("remove_hint"),
        )


# --------------------------------------------------------------------------- #
# Command parsing helpers
# --------------------------------------------------------------------------- #
def _expand(value: str) -> str:
    try:
        return os.path.expandvars(value)
    except Exception:
        return value


def _exe_from_command(command: str | None) -> str | None:
    """Best-effort extraction of an executable path from a raw command.

    Returns a quoted/unquoted path *only* when it looks like a filesystem
    path; a bare command name (resolved through PATH) yields None so we never
    raise a bogus "target missing" signal for it.
    """
    if not command:
        return None
    s = command.strip()
    if not s:
        return None
    if s.startswith('"'):
        end = s.find('"', 1)
        token = s[1:end] if end > 1 else s[1:]
    else:
        token = s.split(" ", 1)[0]
    token = token.strip().strip('"').strip("'")
    if not token:
        return None
    # Only treat it as a path if it has a separator or a drive/UNC prefix.
    if not any(ch in token for ch in ("\\", "/", ":")):
        return None
    return _expand(token)


# --------------------------------------------------------------------------- #
# Collectors — each returns [] on any failure
# --------------------------------------------------------------------------- #
def _normalize_service_path(value: str) -> str:
    """Resolve a service ``ImagePath`` to a real filesystem path.

    ImagePath values are frequently relative (``system32\\...``) or use the
    ``\\SystemRoot`` / ``\\??\\`` prefixes; without this a new service would
    look like its target file is missing.
    """
    s = value.strip()
    if s.startswith("\\??\\"):
        s = s[4:]
    lower = s.lower()
    if lower.startswith("\\systemroot\\"):
        s = _expand("%SystemRoot%") + s[len("\\systemroot"):]
    elif lower.startswith("system32\\") or lower.startswith("syswow64\\"):
        s = _expand("%SystemRoot%") + "\\" + s
    return _expand(s)


_WINLOGON_DEFAULTS: dict[str, str | None] = {
    "Shell": "explorer.exe",
    "Userinit": _expand(r"%SystemRoot%\system32\userinit.exe,"),
    "Taskman": None,  # no default; removing the value is safe
}


def _collect_run_keys() -> list[PersistenceEntry]:
    if not _IS_WINDOWS:
        return []
    import winreg

    specs = [
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (32-bit)"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce (32-bit)"),
    ]
    entries: list[PersistenceEntry] = []
    for root, hive, path, label in specs:
        try:
            key = winreg.OpenKey(root, path)
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                command = _expand(str(value))
                entries.append(
                    PersistenceEntry(
                        key=f"run_key:{label}:{name}",
                        kind="run_key",
                        name=name,
                        command=command,
                        target=_exe_from_command(command),
                        location=label,
                        remove_hint={
                            "type": "reg_value",
                            "hive": hive,
                            "path": path,
                            "name": name,
                        },
                    )
                )
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
    return entries


def _collect_services() -> list[PersistenceEntry]:
    if not _IS_WINDOWS:
        return []
    import winreg

    base = r"SYSTEM\CurrentControlSet\Services"
    entries: list[PersistenceEntry] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return []
    try:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                sub = winreg.OpenKey(root, name)
            except OSError:
                continue
            try:
                try:
                    image_path, _ = winreg.QueryValueEx(sub, "ImagePath")
                except OSError:
                    continue
                command = _normalize_service_path(str(image_path))
                entries.append(
                    PersistenceEntry(
                        key=f"service:{name}",
                        kind="service",
                        name=name,
                        command=command,
                        target=_exe_from_command(command),
                        location=f"Служба: {name}",
                        remove_hint={"type": "service", "name": name},
                    )
                )
            finally:
                try:
                    winreg.CloseKey(sub)
                except OSError:
                    pass
    finally:
        try:
            winreg.CloseKey(root)
        except OSError:
            pass
    return entries


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _collect_scheduled_tasks(
    tasks_dir: str | Path | None = None,
) -> list[PersistenceEntry]:
    import xml.etree.ElementTree as ET

    base = Path(tasks_dir) if tasks_dir else Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"
    entries: list[PersistenceEntry] = []
    try:
        files = [p for p in base.rglob("*") if p.is_file()]
    except OSError as exc:
        logger.warning(
            "persistence: cannot read scheduled-tasks dir %s: %s", base, exc
        )
        return []

    for xml_path in files:
        try:
            text = xml_path.read_text(encoding="utf-8", errors="replace")
            root = ET.fromstring(text)
        except (OSError, ET.ParseError):
            continue

        commands: list[str] = []
        for el in root.iter():
            if _localname(el.tag) == "Exec":
                cmd = ""
                args = ""
                for child in el:
                    ln = _localname(child.tag)
                    if ln == "Command":
                        cmd = (child.text or "").strip()
                    elif ln == "Arguments":
                        args = (child.text or "").strip()
                if cmd:
                    commands.append((cmd + (" " + args if args else "")).strip())

        rel = xml_path.name
        try:
            rel = xml_path.relative_to(base).as_posix()
        except ValueError:
            pass
        task_name = rel.replace("/", "\\")
        for idx, command in enumerate(commands):
            command = _expand(command)
            entries.append(
                PersistenceEntry(
                    key=f"scheduled_task:{task_name}:{idx}",
                    kind="scheduled_task",
                    name=task_name,
                    command=command,
                    target=_exe_from_command(command),
                    location=f"Задача: {task_name}",
                    remove_hint={
                        "type": "scheduled_task",
                        "path": "\\" + task_name.lstrip("\\"),
                    },
                )
            )
    return entries


def _collect_scheduled_tasks_com() -> list[PersistenceEntry]:
    """Enumerate scheduled tasks through the Task Scheduler COM API.

    Preferred over reading ``System32\\Tasks`` directly: the Tasks folder is
    not listable even for the elevated service (pathlib silently yields
    nothing), whereas ``Schedule.Service`` is how ``Get-ScheduledTask`` itself
    works and is available regardless of the folder ACL.
    """
    if not _IS_WINDOWS:
        return []
    try:
        import win32com.client
    except Exception:
        return []
    try:
        import pythoncom

        pythoncom.CoInitialize()
    except Exception:
        pass

    try:
        service = win32com.client.Dispatch("Schedule.Service")
        service.Connect()
        root = service.GetFolder("\\")
    except Exception as exc:
        logger.debug("persistence: Schedule.Service unavailable: %s", exc)
        return []

    entries: list[PersistenceEntry] = []
    stack = [root]
    while stack:
        folder = stack.pop()
        try:
            tasks = folder.GetTasks(1)  # 1 = include hidden tasks
        except Exception:
            tasks = None
        if tasks is not None:
            for i in range(1, tasks.Count + 1):
                try:
                    task = tasks.Item(i)
                    task_path = task.Path or task.Name
                    definition = task.Definition
                    for j in range(1, definition.Actions.Count + 1):
                        action = definition.Actions.Item(j)
                        # Exec actions expose Path/Arguments; COM handlers
                        # expose ClassId. Take whichever we can read.
                        command = ""
                        for prop in ("Path", "ClassId"):
                            try:
                                value = getattr(action, prop)
                            except Exception:
                                continue
                            if value:
                                command = str(value)
                                break
                        try:
                            arguments = action.Arguments
                        except Exception:
                            arguments = ""
                        if arguments:
                            command = f"{command} {arguments}".strip()
                        if not command:
                            continue
                        command = _expand(command)
                        entries.append(
                            PersistenceEntry(
                                key=f"scheduled_task:{task_path}:{j}",
                                kind="scheduled_task",
                                name=task_path,
                                command=command,
                                target=_exe_from_command(command),
                                location=f"Задача: {task_path}",
                                remove_hint={
                                    "type": "scheduled_task",
                                    "path": task_path,
                                },
                            )
                        )
                except Exception as exc:
                    logger.debug("persistence: task read failed: %s", exc)
        try:
            subfolders = folder.GetFolders(0)
            for i in range(1, subfolders.Count + 1):
                stack.append(subfolders.Item(i))
        except Exception:
            pass
    return entries


def _collect_scheduled_tasks_all() -> list[PersistenceEntry]:
    """All scheduled-task actions, COM first, raw XML as a fallback."""
    entries = _collect_scheduled_tasks_com()
    if entries:
        return entries
    return _collect_scheduled_tasks()


def _collect_startup_folders() -> list[PersistenceEntry]:
    if not _IS_WINDOWS:
        return []
    folders = [
        Path(_expand(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")),
        Path(_expand(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup")),
    ]
    entries: list[PersistenceEntry] = []
    for folder in folders:
        try:
            if not folder.is_dir():
                continue
            items = [p for p in folder.iterdir() if p.is_file()]
        except OSError:
            continue
        for item in items:
            lower = str(item).lower()
            where = "Startup (общая)" if "programdata" in lower else "Startup (пользователя)"
            entries.append(
                PersistenceEntry(
                    key=f"startup:{where}:{item.name}",
                    kind="startup",
                    name=item.name,
                    command=str(item),
                    target=str(item),
                    location=where,
                    remove_hint={"type": "file", "path": str(item)},
                )
            )
    return entries


def _collect_ifeo() -> list[PersistenceEntry]:
    if not _IS_WINDOWS:
        return []
    import winreg

    bases = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"),
    ]
    entries: list[PersistenceEntry] = []
    for root, base in bases:
        try:
            key = winreg.OpenKey(root, base)
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                try:
                    sub = winreg.OpenKey(key, name)
                except OSError:
                    continue
                try:
                    try:
                        debugger, _ = winreg.QueryValueEx(sub, "Debugger")
                    except OSError:
                        continue
                    command = _expand(str(debugger))
                    entries.append(
                        PersistenceEntry(
                            key=f"ifeo:{name}",
                            kind="ifeo",
                            name=name,
                            command=command,
                            target=_exe_from_command(command),
                            location=f"IFEO Debugger: {name}",
                            remove_hint={
                                "type": "reg_value",
                                "hive": "HKLM",
                                "path": base + "\\" + name,
                                "name": "Debugger",
                            },
                        )
                    )
                finally:
                    try:
                        winreg.CloseKey(sub)
                    except OSError:
                        pass
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
    return entries


def _collect_winlogon() -> list[PersistenceEntry]:
    if not _IS_WINDOWS:
        return []
    import winreg

    base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    entries: list[PersistenceEntry] = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return []
    try:
        for value_name in ("Shell", "Userinit", "Taskman"):
            try:
                value, _ = winreg.QueryValueEx(key, value_name)
            except OSError:
                continue
            command = _expand(str(value))
            if not command.strip():
                continue
            entries.append(
                PersistenceEntry(
                    key=f"winlogon:{value_name}",
                    kind="winlogon",
                    name=value_name,
                    command=command,
                    target=_exe_from_command(command),
                    location=f"Winlogon {value_name}",
                    remove_hint={
                        "type": "reg_value",
                        "hive": "HKLM",
                        "path": base,
                        "name": value_name,
                        "restore": _WINLOGON_DEFAULTS.get(value_name),
                    },
                )
            )
    finally:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass
    return entries


# Order matters only for readability; each collector is isolated.
_COLLECTORS: tuple[Callable[[], list[PersistenceEntry]], ...] = (
    _collect_run_keys,
    _collect_services,
    _collect_scheduled_tasks_all,
    _collect_startup_folders,
    _collect_ifeo,
    _collect_winlogon,
)


def collect_entries() -> list[PersistenceEntry]:
    """Collect every autostart entry currently present (best-effort)."""
    entries: list[PersistenceEntry] = []
    for collector in _COLLECTORS:
        try:
            entries.extend(collector())
        except Exception as exc:
            logger.debug("persistence collector %s failed: %s", collector.__name__, exc)
    return entries


# --------------------------------------------------------------------------- #
# Removal (only on an explicit user decision; never automatic)
# --------------------------------------------------------------------------- #
def _hive_const(name: str) -> int:
    import winreg

    return winreg.HKEY_CURRENT_USER if name.upper() == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def _remove_reg_value(hint: dict) -> tuple[bool, str]:
    import winreg

    hive = _hive_const(str(hint.get("hive") or "HKLM"))
    path = str(hint.get("path") or "")
    name = str(hint.get("name") or "")
    restore = hint.get("restore")
    key = winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE)
    try:
        if restore is not None:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(restore))
            return True, f"значение «{name}» возвращено к значению по умолчанию"
        winreg.DeleteValue(key, name)
        return True, f"значение «{name}» удалено"
    finally:
        winreg.CloseKey(key)


def _delete_key_tree(root: int, path: str) -> None:
    import winreg

    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_ALL_ACCESS)
    except OSError:
        return
    try:
        while True:
            try:
                sub = winreg.EnumKey(key, 0)
            except OSError:
                break
            _delete_key_tree(root, path + "\\" + sub)
    finally:
        winreg.CloseKey(key)
    winreg.DeleteKey(root, path)


def _remove_service(hint: dict) -> tuple[bool, str]:
    import winreg

    name = str(hint.get("name") or "")
    base = r"SYSTEM\CurrentControlSet\Services"
    _delete_key_tree(winreg.HKEY_LOCAL_MACHINE, base + "\\" + name)
    return True, f"служба «{name}» удалена (применится после перезагрузки)"


def _remove_scheduled_task(hint: dict) -> tuple[bool, str]:
    if not _IS_WINDOWS:
        return False, "удаление задач поддерживается только в Windows"
    try:
        import pythoncom
        import win32com.client

        pythoncom.CoInitialize()
        service = win32com.client.Dispatch("Schedule.Service")
        service.Connect()
    except Exception as exc:
        return False, f"не удалось подключиться к планировщику: {exc}"

    path = str(hint.get("path") or "").lstrip("\\")
    if "\\" in path:
        folder_name, leaf = path.rsplit("\\", 1)
        folder_path = "\\" + folder_name
    else:
        folder_path, leaf = "\\", path
    folder = service.GetFolder(folder_path)
    folder.DeleteTask(leaf, 0)
    return True, f"задача «{path}» удалена"


def _remove_file(hint: dict) -> tuple[bool, str]:
    path = Path(str(hint.get("path") or ""))
    if not path.exists():
        return False, "файл уже отсутствует"
    path.unlink()
    return True, f"файл «{path}» удалён"


def remove_autostart(hint: dict | None) -> tuple[bool, str]:
    """Remove exactly one autostart entry described by a ``remove_hint``.

    Returns ``(ok, message)``. Invoked only when the user presses
    "В карантин" on an autorun finding — nothing here runs automatically.
    """
    if not hint:
        return False, "нет данных для удаления автозапуска"
    kind = hint.get("type")
    try:
        if kind == "reg_value":
            return _remove_reg_value(hint)
        if kind == "service":
            return _remove_service(hint)
        if kind == "scheduled_task":
            return _remove_scheduled_task(hint)
        if kind == "file":
            return _remove_file(hint)
    except Exception as exc:
        return False, str(exc)
    return False, f"неизвестный тип автозапуска: {kind!r}"


# --------------------------------------------------------------------------- #
# Monitor — baseline + delta
# --------------------------------------------------------------------------- #
class PersistenceMonitor:
    """Baseline the autorun set, then report only new or changed entries."""

    def __init__(
        self,
        baseline_path: str | Path,
        collect_fn: Callable[[], list[PersistenceEntry]] | None = None,
        alert_existing: bool = False,
    ) -> None:
        self._baseline_path = Path(baseline_path)
        self._collect = collect_fn or collect_entries
        self._alert_existing = alert_existing
        self._baseline: dict[str, str] | None = None

    # ------------------------------------------------------------------ #
    def _load(self) -> dict[str, str]:
        try:
            data = json.loads(self._baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, dict):
            return {}
        return {str(k): str(v) for k, v in entries.items()}

    def _save(self, entries: dict[str, str]) -> None:
        try:
            self._baseline_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._baseline_path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps(
                    {"version": 1, "entries": entries},
                    ensure_ascii=False,
                    indent=0,
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            tmp.replace(self._baseline_path)
        except OSError as exc:
            logger.debug("persistence baseline save failed: %s", exc)

    def scan(self) -> list[PersistenceEntry]:
        """Return entries that are new or changed since the previous scan.

        The very first scan (no baseline file yet) establishes the baseline
        and returns ``[]`` unless ``alert_existing`` is set, so an existing
        machine does not produce a wall of alerts.
        """
        entries = list(self._collect())
        current = {e.key: e.fingerprint for e in entries}

        if self._baseline is None:
            self._baseline = self._load()

        baseline = self._baseline
        first_run = not self._baseline_path.exists()

        if first_run and not self._alert_existing:
            self._baseline = current
            self._save(current)
            logger.info("persistence baseline established (%d entries)", len(current))
            return []

        findings: list[PersistenceEntry] = []
        for entry in entries:
            if baseline.get(entry.key) != entry.fingerprint:
                findings.append(entry)

        if findings or set(baseline) != set(current):
            self._baseline = current
            self._save(current)
            if findings:
                logger.info("persistence: %d new/changed autorun entry(ies)", len(findings))

        return findings

    def reset(self) -> None:
        """Forget the in-memory baseline (next scan re-reads the file)."""
        self._baseline = None
