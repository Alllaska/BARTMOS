import json

import pytest

from sentinel.response import alert_actions
from sentinel.response import quarantine_store


def _write_journal(path, alert):
    path.write_text(json.dumps(alert, ensure_ascii=False) + "\n", encoding="utf-8")


def _alert(alert_id, file_path, subject="file:test", pid=None):
    return {
        "id": alert_id,
        "timestamp": "2026-11-17T00:00:00+00:00",
        "subject": subject,
        "pid": pid,
        "score": 85.0,
        "threshold": 80.0,
        "action": "none",
        "file": {
            "path": str(file_path),
            "name": file_path.name,
            "exists": True,
            "kind": "текстовый файл",
            "size_human": "1 Б",
            "signature": "не применимо",
            "sha256": "a" * 64,
        },
        "reasons": ["совпадение с YARA-правилом"],
        "signals": [],
        "summary": "совпадение с YARA-правилом",
    }


@pytest.fixture()
def paths(tmp_path, monkeypatch):
    alerts = tmp_path / "alerts.jsonl"
    ignored = tmp_path / "ignored.jsonl"
    actions = tmp_path / "alert_actions.jsonl"
    monkeypatch.setattr(alert_actions, "ALERTS_PATH", alerts)
    monkeypatch.setattr(alert_actions, "IGNORED_PATH", ignored)
    monkeypatch.setattr(alert_actions, "ACTIONS_PATH", actions)
    monkeypatch.setattr(quarantine_store, "_DEFAULT_DIR", tmp_path / "data")
    return {"alerts": alerts, "ignored": ignored, "actions": actions}


def test_parse_uri_accepts_valid_actions():
    assert alert_actions.parse_uri(
        "sentinelalert://quarantine?id=" + "a" * 32
    ) == ("quarantine", "a" * 32)
    assert alert_actions.parse_uri(
        "sentinelalert://ignore?id=" + "b" * 32
    ) == ("ignore", "b" * 32)


def test_parse_uri_rejects_bad_input():
    assert alert_actions.parse_uri("") is None
    assert alert_actions.parse_uri("https://example.com/?id=" + "a" * 32) is None
    assert alert_actions.parse_uri("sentinelalert://delete?id=" + "a" * 32) is None
    assert alert_actions.parse_uri("sentinelalert://delete?id=../../x") is None
    assert alert_actions.parse_uri("sentinelalert://ignore") is None


def test_ignore_alert_persists_path(paths, tmp_path):
    target = tmp_path / "miner.exe"
    target.write_text("x", encoding="utf-8")
    alert = _alert("c" * 32, target)
    _write_journal(paths["alerts"], alert)

    res = alert_actions.apply_uri("sentinelalert://ignore?id=" + "c" * 32)

    assert res["ok"] is True
    assert alert_actions.normalize_path(str(target)) in alert_actions.load_ignored_paths()
    audit = paths["actions"].read_text(encoding="utf-8").strip().splitlines()
    assert json.loads(audit[-1])["action"] == "ignore"


def test_quarantine_moves_file(paths, tmp_path):
    target = tmp_path / "sample.txt"
    target.write_text("payload", encoding="utf-8")
    alert = _alert("d" * 32, target)
    _write_journal(paths["alerts"], alert)

    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "d" * 32)

    assert res["ok"] is True
    assert res["status"] == "quarantined"
    assert not target.exists()
    stored = list((tmp_path / "data" / "quarantine").iterdir())
    assert len(stored) == 1
    assert stored[0].read_text(encoding="utf-8") == "payload"


def test_quarantine_unknown_alert_is_rejected(paths):
    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "e" * 32)
    assert res["ok"] is False
    assert res["status"] == "alert_not_found"


def test_quarantine_missing_file(paths, tmp_path):
    target = tmp_path / "gone.txt"
    alert = _alert("f" * 32, target)
    _write_journal(paths["alerts"], alert)

    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "f" * 32)

    assert res["ok"] is True
    assert res["status"] == "missing"


def test_find_alert_tolerates_bom(paths, tmp_path):
    target = tmp_path / "x.txt"
    target.write_text("x", encoding="utf-8")
    alert = _alert("1" * 32, target)
    paths["alerts"].write_text(
        "\ufeff" + json.dumps(alert) + "\n", encoding="utf-8"
    )
    assert alert_actions.find_alert("1" * 32)["id"] == "1" * 32


def _autorun_alert(alert_id, file_path, remove_hint, kind="run_key", name="evil"):
    alert = _alert(alert_id, file_path, subject="persist:run_key:HKCU Run:evil")
    alert["persistence"] = {
        "kind": kind,
        "name": name,
        "location": "HKCU Run",
        "command": str(file_path),
        "remove_hint": remove_hint,
    }
    return alert


def test_quarantine_autorun_removes_entry_and_file(paths, tmp_path, monkeypatch):
    calls = {}

    def fake_remove(hint):
        calls["hint"] = hint
        return True, "значение «evil» удалено"

    monkeypatch.setattr(alert_actions, "_remove_autorun", fake_remove)

    target = tmp_path / "evil.exe"
    target.write_text("payload", encoding="utf-8")
    hint = {"type": "reg_value", "hive": "HKCU", "path": r"Software\X\Run", "name": "evil"}
    _write_journal(paths["alerts"], _autorun_alert("a" * 32, target, hint))

    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "a" * 32)

    assert res["ok"] is True
    assert res["status"] == "quarantined"
    assert calls["hint"] == hint
    assert not target.exists()
    assert any("удалено" in ln for ln in res["lines"])


def test_quarantine_autorun_without_file_still_removes_entry(paths, tmp_path, monkeypatch):
    monkeypatch.setattr(alert_actions, "_remove_autorun", lambda hint: (True, "задача удалена"))

    missing = tmp_path / "gone.exe"
    hint = {"type": "scheduled_task", "path": r"\Foo\Bar"}
    alert = _autorun_alert(
        "b" * 32, missing, hint, kind="scheduled_task", name=r"\Foo\Bar"
    )
    _write_journal(paths["alerts"], alert)

    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "b" * 32)

    assert res["ok"] is True
    assert res["status"] == "quarantined"


def test_quarantine_autorun_failure_is_reported(paths, tmp_path, monkeypatch):
    monkeypatch.setattr(alert_actions, "_remove_autorun", lambda hint: (False, "нет прав"))

    target = tmp_path / "evil.exe"
    target.write_text("x", encoding="utf-8")
    hint = {"type": "service", "name": "evil"}
    alert = _autorun_alert("9" * 32, target, hint, kind="service", name="evil")
    _write_journal(paths["alerts"], alert)

    res = alert_actions.apply_uri("sentinelalert://quarantine?id=" + "9" * 32)

    assert res["ok"] is False
    assert res["status"] == "failed"
    assert "нет прав" in res["lines"][1]


def test_remove_autorun_prefers_service_and_falls_back(monkeypatch):
    import sentinel.engine.persistence_monitor as pm
    import sentinel.ipc

    class _Svc:
        def send(self, req):
            return {"status": "ok", "ok": True, "message": "через службу"}

    monkeypatch.setattr(sentinel.ipc, "NamedPipeClient", _Svc)
    assert alert_actions._remove_autorun({"type": "service", "name": "x"}) == (
        True,
        "через службу",
    )

    class _Dead:
        def send(self, req):
            raise RuntimeError("service down")

    monkeypatch.setattr(sentinel.ipc, "NamedPipeClient", _Dead)
    monkeypatch.setattr(pm, "remove_autostart", lambda hint: (True, "напрямую"))
    assert alert_actions._remove_autorun({"type": "reg_value"}) == (True, "напрямую")


def test_build_alert_includes_persistence_only_for_autoruns():
    from sentinel.response.alerts import build_alert

    a = build_alert(
        "persist:x", 80.0, [], None,
        persistence={"kind": "run_key", "remove_hint": {"type": "reg_value"}},
    )
    assert a["persistence"]["kind"] == "run_key"

    b = build_alert("pid:1", 80.0, [], None)
    assert "persistence" not in b
