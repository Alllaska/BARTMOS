"""User decisions from alert toasts: quarantine or ignore.

Toast buttons use protocol activation (``sentinelalert://``), so a click works
even if the alert daemon has restarted since the toast was shown. The handler
never trusts a path from the URI: it accepts only an alert id and looks the
file up in ``alerts.jsonl``.

Actions are journaled to ``data/alert_actions.jsonl`` for audit.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ALERTS_PATH = _DATA_DIR / "alerts.jsonl"
IGNORED_PATH = _DATA_DIR / "ignored.jsonl"
ACTIONS_PATH = _DATA_DIR / "alert_actions.jsonl"

SCHEME = "sentinelalert"
_ID_RE = re.compile(r"[0-9a-f]{32}")

ROOT = Path(__file__).resolve().parent.parent.parent
HANDLER_SCRIPT = ROOT / "run_alert_action.py"

logger = logging.getLogger("sentinel.alert_actions")


def _setup_logging() -> None:
    try:
        handler = logging.handlers.RotatingFileHandler(
            _DATA_DIR / "alert_actions.log",
            maxBytes=1_000_000,
            backupCount=2,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")
        )
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        if not any(isinstance(h, logging.handlers.RotatingFileHandler)
                   for h in root.handlers):
            root.addHandler(handler)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Journal helpers
# --------------------------------------------------------------------------- #

def _append_json(path: Path, record: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except OSError:
        pass


def _iter_alerts_reversed():
    try:
        with ALERTS_PATH.open("r", encoding="utf-8-sig") as fh:
            lines = fh.readlines()
    except OSError:
        return
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except ValueError:
            continue


def find_alert(alert_id: str) -> dict[str, Any] | None:
    if not _ID_RE.fullmatch(alert_id or ""):
        return None
    for alert in _iter_alerts_reversed():
        if alert.get("id") == alert_id:
            return alert
    return None


def _norm(path: str | None) -> str:
    """Normalize a path for ignore-list comparisons."""
    return normalize_path(path)


def normalize_path(path: str | None) -> str:
    if not path:
        return ""
    try:
        return os.path.normcase(str(Path(path).resolve(strict=False)))
    except OSError:
        return os.path.normcase(path)


def load_ignored_paths() -> set[str]:
    """Paths the user chose to ignore (used by the detection consumer)."""
    paths: set[str] = set()
    try:
        with IGNORED_PATH.open("r", encoding="utf-8-sig") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                p = rec.get("path")
                if p:
                    paths.add(_norm(p))
    except OSError:
        pass
    return paths


# --------------------------------------------------------------------------- #
# Protocol registration (per-user, no admin needed)
# --------------------------------------------------------------------------- #

def register_protocol() -> None:
    """Register sentinelalert:// so toast buttons can call this handler."""
    try:
        import winreg

        pythonw = Path(sys.executable).with_name("pythonw.exe")
        exe = pythonw if pythonw.is_file() else Path(sys.executable)
        command = f'"{exe}" "{HANDLER_SCRIPT}" "%1"'

        base = winreg.CreateKey(
            winreg.HKEY_CURRENT_USER, rf"Software\Classes\{SCHEME}"
        )
        winreg.SetValueEx(
            base, None, 0, winreg.REG_SZ, "URL:Sentinel alert action"
        )
        winreg.SetValueEx(base, "URL Protocol", 0, winreg.REG_SZ, "")
        cmd = winreg.CreateKey(base, r"shell\open\command")
        winreg.SetValueEx(cmd, None, 0, winreg.REG_SZ, command)
        winreg.CloseKey(cmd)
        winreg.CloseKey(base)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #

def _alert_target(alert: dict[str, Any]) -> str | None:
    f = alert.get("file") or {}
    if f.get("path"):
        return str(f["path"])
    pid = alert.get("pid")
    if pid:
        try:
            import psutil

            return psutil.Process(int(pid)).exe()
        except Exception:
            return None
    return None


def _stop_process(pid: int) -> str | None:
    """Terminate a running process (only for process-centric alerts)."""
    try:
        import psutil

        p = psutil.Process(pid)
        p.terminate()
        try:
            p.wait(timeout=3.0)
        except psutil.TimeoutExpired:
            p.kill()
        return None
    except Exception as exc:
        return str(exc)


def _quarantine_file(
    target: str, subject: str, alert: dict[str, Any]
) -> tuple[bool, str | None, str | None]:
    """Move one file into quarantine. Returns (ok, quarantine_id, error)."""
    from sentinel.response.quarantine_store import QuarantineStore

    store = None
    try:
        store = QuarantineStore()
        rec = store.add(
            source_path=Path(target),
            subject=subject,
            reason="; ".join(alert.get("reasons") or []) or "user decision",
            score=float(alert.get("score") or 0.0),
            source_signals=alert.get("signals") or [],
        )
        return True, rec.id, None
    except Exception as exc:
        return False, None, str(exc)
    finally:
        if store is not None:
            try:
                store.close()
            except Exception:
                pass


def _remove_autorun(hint: dict) -> tuple[bool, str]:
    """Remove an autostart entry, preferring the elevated service over IPC.

    The toast handler runs in the user's session (non-elevated), so HKLM keys,
    services and scheduled tasks can only be removed by the elevated service.
    HKCU keys and per-user Startup files are removed directly as a fallback
    when the service is unreachable.
    """
    if sys.platform == "win32":
        try:
            from sentinel.ipc import NamedPipeClient

            resp = NamedPipeClient().send({"cmd": "remove_autorun", "hint": hint})
            if resp.get("status") == "ok":
                return bool(resp.get("ok")), str(resp.get("message") or "")
            logger.debug("service remove_autorun returned: %s", resp)
            if resp.get("message"):
                return False, str(resp.get("message"))
        except Exception as exc:
            logger.debug("remove_autorun via service failed: %s", exc)

    from sentinel.engine.persistence_monitor import remove_autostart

    return remove_autostart(hint)


def quarantine_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Neutralize a finding: stop the process, remove the autostart entry,
    and move the target file to quarantine.

    For autorun findings the *entry itself* is removed (the "В карантин"
    button must not leave a dangling Run key / task / service behind).
    """
    result: dict[str, Any] = {"ok": False, "reason": "unknown"}
    f = alert.get("file") or {}
    name = f.get("name") or alert.get("subject") or "файл"
    target = _alert_target(alert)
    subject = str(alert.get("subject") or "unknown")
    pid = alert.get("pid")

    # A process-centric alert means the user wants the miner gone: stop it
    # first, otherwise Windows keeps the image locked and the move fails.
    stopped = False
    if subject.startswith("pid:") and pid:
        err = _stop_process(int(pid))
        stopped = err is None
        if err:
            result.update(status="stop_failed", error=err)

    # 1) Remove the exact autostart entry (autorun findings only).
    hint = (alert.get("persistence") or {}).get("remove_hint")
    autostart_removed: bool | None = None
    if hint:
        ok, message = _remove_autorun(hint)
        autostart_removed = ok
        result["autostart"] = {"ok": ok, "message": message}

    # 2) Move the target file to quarantine, best-effort. An autorun may have
    #    no resolvable file (a bare command, a missing target, a COM handler).
    file_status = "none"
    if target and Path(target).is_file():
        ok, qid, err = _quarantine_file(target, subject, alert)
        if ok:
            file_status = "quarantined"
            result["quarantine_id"] = qid
        else:
            file_status = "failed"
            result["error"] = err
    elif target:
        file_status = "missing"

    if hint:
        # Autorun: success is defined by removing the entry.
        result.update(
            ok=bool(autostart_removed),
            status="quarantined" if autostart_removed else "failed",
            name=name,
            path=target,
            stopped=stopped,
            file_status=file_status,
        )
        return result

    if not target:
        result.update(status="no_file", name=name, stopped=stopped)
        return result
    if file_status == "missing":
        result.update(status="missing", name=name, path=target, stopped=stopped)
        return result
    if file_status == "quarantined":
        result.update(
            ok=True, status="quarantined", name=name, path=target, stopped=stopped,
        )
        return result
    result.update(
        status="failed", name=name, path=target, stopped=stopped,
        error=result.get("error"),
    )
    return result


def ignore_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Persist a 'do not notify me about this file again' decision."""
    f = alert.get("file") or {}
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "alert_id": alert.get("id"),
        "subject": alert.get("subject"),
        "path": f.get("path"),
        "name": f.get("name"),
        "sha256": f.get("sha256"),
    }
    _append_json(IGNORED_PATH, record)
    return {
        "ok": True,
        "status": "ignored",
        "path": f.get("path"),
        "name": f.get("name") or alert.get("subject"),
    }


def parse_uri(uri: str) -> tuple[str, str] | None:
    """Return (action, alert_id) for a valid sentinelalert:// URI."""
    if not uri:
        return None
    try:
        parsed = urlparse(uri.strip().strip('"'))
    except ValueError:
        return None
    if parsed.scheme.lower() != SCHEME:
        return None
    action = (parsed.netloc or parsed.path.lstrip("/")).lower()
    if action not in ("quarantine", "ignore"):
        return None
    ids = parse_qs(parsed.query).get("id") or []
    alert_id = (ids[0] if ids else "").strip().lower()
    if not _ID_RE.fullmatch(alert_id):
        return None
    return action, alert_id


def apply_uri(uri: str) -> dict[str, Any]:
    """Execute a toast action. Pure: performs the action, returns a result."""
    parsed = parse_uri(uri)
    if parsed is None:
        logger.warning("rejected URI: %r", uri)
        return {"ok": False, "status": "bad_uri", "lines": ["Некорректная команда."]}
    action, alert_id = parsed

    alert = find_alert(alert_id)
    if alert is None:
        logger.info("action %s: alert %s not found (stale toast)", action, alert_id)
        return {
            "ok": False,
            "status": "alert_not_found",
            "lines": ["Уведомление устарело: запись о нём не найдена."],
        }

    outcome = quarantine_alert(alert) if action == "quarantine" else ignore_alert(alert)

    audit = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": action,
        "alert_id": alert_id,
        **{k: v for k, v in outcome.items() if k not in ("lines",)},
    }
    _append_json(ACTIONS_PATH, audit)
    logger.info(
        "action=%s id=%s status=%s path=%s",
        action, alert_id, outcome.get("status"), outcome.get("path"),
    )

    described = _describe_outcome(action, outcome)
    described["status"] = outcome.get("status")
    return described


def _describe_outcome(action: str, o: dict[str, Any]) -> dict[str, Any]:
    status = o.get("status")
    name = o.get("name") or "файл"

    if action == "ignore":
        lines = [
            str(o.get("path") or name),
            "Больше не буду уведомлять об этом файле.",
            r"Отменить: удалите строку из sentinel\data\ignored.jsonl",
        ]
        return {"ok": True, "title": f"Больше не беспокою: {name}", "lines": lines}

    if status == "quarantined":
        lines = [str(o.get("path") or name)]
        auto = o.get("autostart")
        if auto:
            lines.append(str(auto.get("message") or "Запись автозапуска удалена."))
        if o.get("file_status") == "quarantined":
            lines.append("Файл перемещён в карантин — работу можно отменить.")
            lines.append("Восстановить: Sentinel → карантин.")
        elif o.get("file_status") == "missing":
            lines.append("Файла-цели уже нет на диске.")
        if o.get("stopped"):
            lines.insert(1, "Процесс остановлен.")
        title = f"Обезврежено: {name}" if auto else f"В карантине: {name}"
        return {"ok": True, "title": title, "lines": lines}

    auto = o.get("autostart")
    if auto and not auto.get("ok"):
        return {
            "ok": False,
            "title": f"Не удалось: {name}",
            "lines": [
                str(o.get("path") or name),
                str(auto.get("message") or "не удалось удалить запись автозапуска"),
            ],
        }

    if status == "missing":
        lines = [str(o.get("path") or name), "Файла уже нет на диске."]
        if o.get("stopped"):
            lines.insert(0, "Процесс остановлен.")
        return {"ok": True, "title": f"Файл не найден: {name}", "lines": lines}

    if status == "no_file":
        if o.get("stopped"):
            return {
                "ok": True,
                "title": "Процесс остановлен",
                "lines": [str(name), "Отдельного файла для карантина нет."],
            }
        return {
            "ok": False,
            "title": "Не удалось выполнить",
            "lines": [str(name), "Файл не найден."],
        }

    reason = o.get("error") or "нет прав на файл"
    lines = [str(o.get("path") or name), f"Не удалось: {reason}"]
    if "denied" in reason.lower() or "access" in reason.lower():
        lines.append("Файл защищён. Нужны права администратора.")
    return {"ok": False, "title": f"Не удалось: {name}", "lines": lines}


# --------------------------------------------------------------------------- #
# Entry point for the protocol handler
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv
    _setup_logging()
    register_protocol()  # self-heal if the registry entry was lost
    if len(argv) < 2:
        logger.warning("no URI argument")
        return 0
    logger.info("invoked with %r", argv[1])

    result = apply_uri(argv[1])

    # Remove the original toast from Action Center so it cannot be clicked twice.
    if result.get("status") not in ("bad_uri", "alert_not_found"):
        try:
            from winrt.windows.ui.notifications import ToastNotificationManager

            parsed = parse_uri(argv[1])
            if parsed:
                ToastNotificationManager.history.remove_grouped_tag_with_id(
                    parsed[1], "sentinel", "Sentinel.Antivirus"
                )
        except Exception:
            pass

    try:
        from sentinel.ui.alert_daemon import show_fallback, show_toast

        title = result.get("title") or "Sentinel"
        lines = result.get("lines") or []
        if not show_toast(title, lines):
            show_fallback(title, lines)
    except Exception:
        pass
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
