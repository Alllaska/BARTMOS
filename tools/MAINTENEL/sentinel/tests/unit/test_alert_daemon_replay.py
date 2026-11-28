"""Tests for replaying alerts raised while no alert daemon was running."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.ui import alert_daemon as ad


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _alert(alert_id: str, path: str, when: datetime) -> dict:
    return {
        "id": alert_id,
        "timestamp": _iso(when),
        "subject": f"file:{path}",
        "score": 90.0,
        "file": {"path": path},
        "reasons": ["тестовая причина"],
        "signals": [{"kind": "yara_match", "reason": "test"}],
    }


@pytest.fixture()
def env(tmp_path, monkeypatch):
    alerts = tmp_path / "alerts.jsonl"
    actions = tmp_path / "alert_actions.jsonl"
    seen = tmp_path / "seen.json"
    monkeypatch.setattr(ad, "ALERTS_PATH", alerts)
    monkeypatch.setattr(ad, "ACTIONS_PATH", actions)
    monkeypatch.setattr(ad, "SEEN_PATH", seen)
    monkeypatch.setattr(ad, "_ignored_paths", lambda: set())
    return alerts, actions, seen


def _write(path, records):
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )


def test_fresh_alert_is_replayed(env):
    alerts, _actions, _seen = env
    now = datetime.now(timezone.utc)
    _write(alerts, [_alert("aaa", r"C:\Temp\a.exe", now - timedelta(minutes=5))])

    out = ad._pending_alerts(now=now.timestamp())

    assert [r["id"] for r in out] == ["aaa"]


def test_seen_alert_is_not_replayed(env):
    alerts, _actions, seen = env
    now = datetime.now(timezone.utc)
    _write(alerts, [_alert("aaa", r"C:\Temp\a.exe", now - timedelta(minutes=5))])
    seen.write_text(json.dumps({"ids": ["aaa"]}), encoding="utf-8")

    assert ad._pending_alerts(now=now.timestamp()) == []


def test_actioned_alert_is_not_replayed(env):
    alerts, actions, _seen = env
    now = datetime.now(timezone.utc)
    _write(alerts, [_alert("aaa", r"C:\Temp\a.exe", now - timedelta(minutes=5))])
    actions.write_text(
        json.dumps({"alert_id": "aaa", "action": "ignore"}) + "\n",
        encoding="utf-8",
    )

    assert ad._pending_alerts(now=now.timestamp()) == []


def test_ignored_path_is_not_replayed(env, monkeypatch):
    alerts, _actions, _seen = env
    now = datetime.now(timezone.utc)
    _write(alerts, [_alert("aaa", r"C:\Temp\a.exe", now - timedelta(minutes=5))])
    monkeypatch.setattr(
        ad, "_ignored_paths", lambda: {r"c:\temp\a.exe"}
    )

    assert ad._pending_alerts(now=now.timestamp()) == []


def test_stale_alert_is_not_replayed(env):
    alerts, _actions, _seen = env
    now = datetime.now(timezone.utc)
    _write(alerts, [_alert("aaa", r"C:\Temp\a.exe", now - timedelta(days=30))])

    assert ad._pending_alerts(now=now.timestamp()) == []


def test_limit_keeps_newest_first(env):
    alerts, _actions, _seen = env
    now = datetime.now(timezone.utc)
    _write(
        alerts,
        [
            _alert("old1", r"C:\Temp\1.exe", now - timedelta(minutes=30)),
            _alert("old2", r"C:\Temp\2.exe", now - timedelta(minutes=20)),
            _alert("new1", r"C:\Temp\3.exe", now - timedelta(minutes=10)),
            _alert("new2", r"C:\Temp\4.exe", now - timedelta(minutes=1)),
        ],
    )

    out = ad._pending_alerts(limit=2, now=now.timestamp())

    assert [r["id"] for r in out] == ["new2", "new1"]


def test_broken_lines_are_skipped(env):
    alerts, _actions, _seen = env
    now = datetime.now(timezone.utc)
    good = json.dumps(_alert("aaa", r"C:\Temp\a.exe", now), ensure_ascii=False)
    alerts.write_text("{not json}\n\n" + good + "\n", encoding="utf-8")

    out = ad._pending_alerts(now=now.timestamp())

    assert [r["id"] for r in out] == ["aaa"]


def test_queue_reports_shown_alert_and_waits_for_free_slot(monkeypatch):
    shown: list[str] = []
    marked: list[str] = []

    def fake_show(title, lines, alert_id=None, persistent=False, on_dismissed=None):
        shown.append(alert_id)
        return True

    monkeypatch.setattr(ad, "show_toast", fake_show)
    monkeypatch.setattr(ad, "_toast_in_history", lambda alert_id: True)

    queue = ad.AlertQueue(False, on_shown=marked.append)
    queue.add({"id": "aaa", "toast_title": "t", "toast_lines": ["l"]})
    queue.add({"id": "bbb", "toast_title": "t", "toast_lines": ["l"]})

    # Only the first toast is on screen; the second waits in the queue.
    assert shown == ["aaa"]
    assert marked == ["aaa"]
    assert len(queue.pending) == 1

    # The first toast disappears (actioned or closed) -> the next one shows.
    monkeypatch.setattr(ad, "_toast_in_history", lambda alert_id: False)
    queue.current_since -= 5
    queue.tick()

    assert shown == ["aaa", "bbb"]
    assert marked == ["aaa", "bbb"]
