"""User-session alert daemon: tails alerts.jsonl and raises Windows toasts.

The detection service runs elevated (as a scheduled task) and must not talk to
the shell directly. Instead it appends alerts to ``data/alerts.jsonl``; this
small per-user process shows them as native Windows toasts and falls back to a
topmost window if the toast API is unavailable.

Start it at logon (see run_alert_daemon.py) or run:
    python -m sentinel.ui.alert_daemon
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import time
from pathlib import Path

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ALERTS_PATH = _DATA_DIR / "alerts.jsonl"
ACTIONS_PATH = _DATA_DIR / "alert_actions.jsonl"
SEEN_PATH = _DATA_DIR / "alert_daemon_seen.json"
LOG_PATH = _DATA_DIR / "alert_daemon.log"
AUMID = "Sentinel.Antivirus"
SCHEME = "sentinelalert"

logger = logging.getLogger("sentinel.alerts")


def _setup_logging() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        LOG_PATH, maxBytes=2_000_000, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")
    )
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)


def register_aumid() -> None:
    """Register the app id so toasts show 'Sentinel Antivirus', not a generic app."""
    try:
        import winreg

        key = winreg.CreateKey(
            winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{AUMID}"
        )
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "Sentinel Antivirus")
        winreg.CloseKey(key)
    except OSError as exc:
        logger.debug("AUMID registration failed: %s", exc)


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _actions_xml(alert_id: str | None) -> str:
    if not alert_id:
        return ""
    return (
        "<actions>"
        '<action content="В карантин" '
        f'arguments="sentinelalert://quarantine?id={alert_id}" '
        'activationType="protocol"/>'
        '<action content="Игнорировать" '
        f'arguments="sentinelalert://ignore?id={alert_id}" '
        'activationType="protocol"/>'
        "</actions>"
    )


def show_toast(
    title: str,
    lines: list[str],
    alert_id: str | None = None,
    persistent: bool = False,
    on_dismissed=None,
) -> bool:
    """Show a native toast; buttons appear when *alert_id* is given.

    ``persistent`` uses the reminder scenario and a far-future expiration so
    the notification stays on screen / in Action Center until the user acts.
    """
    try:
        from winrt.windows.data.xml.dom import XmlDocument
        from winrt.windows.ui.notifications import (
            ToastNotification,
            ToastNotificationManager,
        )
    except Exception as exc:
        logger.info("winrt unavailable: %s", exc)
        return False

    body = "".join(f"<text>{_xml_escape(x)}</text>" for x in lines if x)
    scenario = ' scenario="reminder"' if persistent else ""
    xml = (
        f"<toast{scenario}><visual><binding template=\"ToastGeneric\">"
        f"<text>{_xml_escape(title)}</text>{body}"
        f"</binding></visual>{_actions_xml(alert_id)}"
        '<audio silent="true"/></toast>'
    )

    notifier = None
    try:
        notifier = ToastNotificationManager.create_toast_notifier(AUMID)
    except Exception as exc:
        logger.warning("toast notifier failed: %s", exc)

    def _try(xml_text: str, sticky: bool) -> bool:
        doc = XmlDocument()
        doc.load_xml(xml_text)
        toast = ToastNotification(doc)
        if alert_id:
            # Keep tag/group so the handler can clear this toast after a click.
            toast.tag = alert_id
            toast.group = "sentinel"
            if on_dismissed is not None:
                try:
                    toast.add_dismissed(
                        lambda _sender, _args: on_dismissed(alert_id)
                    )
                except Exception:
                    pass
        if sticky:
            try:
                from datetime import datetime, timedelta, timezone

                toast.expiration_time = datetime.now(timezone.utc) + timedelta(
                    days=7
                )
            except Exception:
                pass
        (notifier or ToastNotificationManager.create_toast_notifier(AUMID)).show(
            toast
        )
        return True

    try:
        return _try(xml, persistent)
    except Exception as exc:
        logger.warning("toast failed: %s", exc)
        if persistent:
            # Some builds reject the reminder scenario for unpackaged apps.
            try:
                return _try(xml.replace(' scenario="reminder"', ""), True)
            except Exception as exc2:
                logger.warning("toast retry failed: %s", exc2)
        return False


def show_fallback(
    title: str,
    lines: list[str],
    alert_id: str | None = None,
    persistent: bool = False,
) -> None:
    """Topmost window when toasts are unavailable. Auto-closes unless sticky."""
    try:
        import tkinter as tk

        win = tk.Tk()
        win.title("Sentinel Antivirus")
        win.attributes("-topmost", True)
        win.geometry("560x280+40+40")
        tk.Label(
            win, text=title, font=("Segoe UI", 11, "bold"), anchor="w",
            wraplength=530, justify="left",
        ).pack(fill="x", padx=12, pady=(12, 4))
        label = tk.Label(
            win, text="\n".join(lines), font=("Segoe UI", 9), anchor="w",
            justify="left", wraplength=530,
        )
        label.pack(fill="both", expand=True, padx=12)

        if alert_id:
            row = tk.Frame(win)
            row.pack(fill="x", padx=12, pady=(4, 10))

            def run(action: str) -> None:
                from sentinel.response.alert_actions import apply_uri

                res = apply_uri(f"{SCHEME}://{action}?id={alert_id}")
                label.config(text="\n".join(res.get("lines") or []))

            tk.Button(row, text="В карантин", command=lambda: run("quarantine")).pack(
                side="left", padx=(0, 8)
            )
            tk.Button(row, text="Игнорировать", command=lambda: run("ignore")).pack(
                side="left"
            )

        if not persistent:
            win.after(15000 if alert_id else 12000, win.destroy)
        win.mainloop()
    except Exception as exc:
        logger.warning("fallback popup failed: %s", exc)


def _persistent_toasts() -> bool:
    """Read response.persistent_toasts from settings.yaml (default: on)."""
    try:
        import yaml

        path = _DATA_DIR.parent / "config" / "settings.yaml"
        with path.open(encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
        return bool((cfg.get("response") or {}).get("persistent_toasts", True))
    except Exception:
        return True


def _alert_text(alert: dict) -> tuple[str, list[str]]:
    title = alert.get("toast_title")
    lines = alert.get("toast_lines")
    if not title or not lines:
        from sentinel.response.alerts import toast_text

        title, body = toast_text(alert)
        lines = body.split("\n")
    return title, lines


def _toast_in_history(alert_id: str) -> bool:
    """Best-effort: is this toast still present in Action Center?"""
    try:
        from winrt.windows.ui.notifications import ToastNotificationManager

        history = ToastNotificationManager.history.get_history_with_id(AUMID)
        return any(n.tag == alert_id for n in history)
    except Exception:
        # On API errors do not advance the queue: better to wait than to drop.
        return True


def _load_seen() -> list[str]:
    """Alert ids this daemon has already shown (survives restarts)."""
    try:
        data = json.loads(SEEN_PATH.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("ids", [])
    if not isinstance(data, list):
        return []
    return [str(x) for x in data if x]


def _save_seen(ids: list[str]) -> None:
    try:
        SEEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = SEEN_PATH.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"ids": ids[-1000:]}, ensure_ascii=False), encoding="utf-8"
        )
        tmp.replace(SEEN_PATH)
    except Exception as exc:
        logger.debug("seen list save failed: %s", exc)


def _actioned_ids() -> set[str]:
    """Ids the user already answered via a toast button."""
    out: set[str] = set()
    try:
        lines = ACTIONS_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return out
    for line in lines:
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        alert_id = rec.get("alert_id")
        if alert_id:
            out.add(str(alert_id))
    return out


def _ignored_paths() -> set[str]:
    try:
        from sentinel.response.alert_actions import load_ignored_paths

        return load_ignored_paths()
    except Exception:
        return set()


def _parse_timestamp(value: str | None) -> float | None:
    if not value:
        return None
    try:
        from datetime import datetime, timezone

        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def _pending_alerts(
    limit: int = 5,
    max_age_days: float = 7.0,
    now: float | None = None,
) -> list[dict]:
    """Alerts raised while no daemon was running (e.g. protection started at boot).

    Newest first, capped by *limit* so a long shutdown does not flood the queue.
    Alerts that were already shown, actioned, or ignored are skipped.
    """
    now = time.time() if now is None else now
    seen = set(_load_seen())
    actioned = _actioned_ids()
    ignored = _ignored_paths()
    try:
        from sentinel.response.alert_actions import normalize_path
    except Exception:
        normalize_path = None

    try:
        lines = ALERTS_PATH.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except FileNotFoundError:
        return []

    cutoff = now - max_age_days * 86400.0
    out: list[dict] = []
    for line in reversed(lines[-500:]):
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        alert_id = rec.get("id")
        if not alert_id:
            continue
        alert_id = str(alert_id)
        if alert_id in seen or alert_id in actioned:
            continue
        path = (rec.get("file") or {}).get("path") or rec.get("path")
        if path and ignored and normalize_path is not None:
            try:
                if normalize_path(str(path)) in ignored:
                    continue
            except Exception:
                pass
        raised = _parse_timestamp(rec.get("timestamp"))
        if raised is not None and raised < cutoff:
            continue
        out.append(rec)
        if len(out) >= limit:
            break
    return out


class AlertQueue:
    """Show one pinned toast at a time; queue the rest.

    Windows keeps a single reminder-style toast on screen, so sending several
    at once makes the later ones invisible. We show the first, then advance
    only after it is actioned or dismissed.
    """

    def __init__(self, persistent: bool, on_shown=None) -> None:
        from collections import deque

        self.persistent = persistent
        self.on_shown = on_shown
        self.pending = deque()
        self.current: dict | None = None
        self.current_since = 0.0
        self.dismissed: set[str] = set()

    # ------------------------------------------------------------------ #
    def add(self, alert: dict) -> None:
        self.pending.append(alert)
        self.pump()

    def pump(self) -> None:
        if self.current is not None:
            if self.pending:
                logger.info("alert queued (%d waiting)", len(self.pending))
            return

        while self.pending:
            alert = self.pending.popleft()
            title, lines = _alert_text(alert)
            alert_id = alert.get("id")
            logger.info(
                "alert: %s | %s (queue=%d)",
                title,
                " | ".join(lines),
                len(self.pending),
            )
            if show_toast(
                title,
                lines,
                alert_id,
                self.persistent,
                on_dismissed=self._on_dismissed,
            ):
                self.current = alert
                self.current_since = time.time()
                if self.on_shown is not None and alert_id:
                    try:
                        self.on_shown(alert_id)
                    except Exception as exc:
                        logger.debug("on_shown hook failed: %s", exc)
                return
            # No toast API: a blocking popup is the last resort.
            show_fallback(title, lines, alert_id, self.persistent)

    def tick(self) -> None:
        if self.current is None or not self.current_since:
            return
        alert_id = self.current.get("id")
        age = time.time() - self.current_since
        if age < 1.5:
            return

        if not self.persistent and age > 10.0:
            gone = True  # transient toast auto-dismissed
        elif alert_id and alert_id in self.dismissed:
            gone = True
        else:
            gone = not _toast_in_history(alert_id) if alert_id else True

        if gone:
            logger.info("alert %s handled; showing next", alert_id)
            self.current = None
            self.current_since = 0.0
            self.pump()

    def _on_dismissed(self, alert_id: str) -> None:
        self.dismissed.add(alert_id)


def main() -> int:
    _setup_logging()

    # single instance
    try:
        import win32event
        import winerror

        mutex = win32event.CreateMutex(None, False, "SentinelAlertDaemon")
        if win32event.WaitForSingleObject(mutex, 0) != win32event.WAIT_OBJECT_0:
            logger.info("another instance is already running; exiting")
            return 0
    except Exception:
        mutex = None

    register_aumid()
    try:
        from sentinel.response.alert_actions import register_protocol

        register_protocol()
    except Exception as exc:
        logger.debug("protocol registration failed: %s", exc)
    persistent = _persistent_toasts()
    logger.info(
        "alert daemon started (watching %s, persistent=%s)",
        ALERTS_PATH,
        persistent,
    )

    ALERTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    ALERTS_PATH.touch(exist_ok=True)
    pos = ALERTS_PATH.stat().st_size  # only new alerts from now on

    seen_ids = _load_seen()
    seen_set = set(seen_ids)

    def _remember(alert_id: str) -> None:
        if alert_id in seen_set:
            return
        seen_ids.append(alert_id)
        seen_set.add(alert_id)
        _save_seen(seen_ids)

    queue = AlertQueue(persistent, on_shown=_remember)

    # Protection may have been running since boot, before this user logged in.
    # Show what was raised while nobody could see it (newest first, capped).
    try:
        replay = _pending_alerts()
        if replay:
            logger.info("showing %d alert(s) raised before logon", len(replay))
        for rec in replay:
            queue.add(rec)
    except Exception as exc:
        logger.warning("replay of pending alerts failed: %s", exc)

    while True:
        try:
            queue.tick()
            size = ALERTS_PATH.stat().st_size
            if size < pos:  # truncated / recreated
                pos = 0
            if size > pos:
                with ALERTS_PATH.open("r", encoding="utf-8") as fh:
                    fh.seek(pos)
                    chunk = fh.read()
                    pos = fh.tell()
                for line in chunk.splitlines():
                    line = line.strip().lstrip("\ufeff")
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception as exc:
                        logger.warning("bad alert line: %s", exc)
                        continue
                    # A rewritten/compacted journal makes us re-read from the
                    # start; skip anything already shown so nobody sees
                    # yesterday's alerts again.
                    alert_id = str(rec.get("id") or "")
                    if alert_id and alert_id in seen_set:
                        continue
                    queue.add(rec)
        except FileNotFoundError:
            pass
        except Exception as exc:
            logger.warning("watch loop error: %s", exc)
        time.sleep(1.0)


if __name__ == "__main__":
    sys.exit(main())
