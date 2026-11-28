"""Unit tests for the persistence autorun heuristic."""
from __future__ import annotations

from sentinel.engine.heuristics_persistence import PersistenceHeuristic
from sentinel.engine.persistence_monitor import PersistenceEntry


def _entry(
    *,
    key: str = "run_key:HKCU Run:foo",
    kind: str = "run_key",
    name: str = "foo",
    command: str = r"C:\Users\Alaska\AppData\Roaming\foo.exe",
    target: str | None = r"C:\Users\Alaska\AppData\Roaming\foo.exe",
    location: str = "HKCU Run",
) -> PersistenceEntry:
    return PersistenceEntry(
        key=key, kind=kind, name=name, command=command,
        target=target, location=location,
    )


def test_new_entry_alone_is_weak():
    sigs = PersistenceHeuristic().signals_for(
        _entry(command="", target=None), include_new=True
    )
    kinds = [s.kind for s in sigs]
    assert kinds == ["auto_persistence_new"]
    assert sigs[0].effective_weight == 30.0
    assert sigs[0].subject == "persist:run_key:HKCU Run:foo"
    assert sigs[0].engine == "persistence"


def test_user_path_and_unsigned_sum_to_threshold():
    sigs = PersistenceHeuristic().signals_for(
        _entry(),
        signature_ok=lambda _p: False,
        file_exists=lambda _p: True,
    )
    kinds = {s.kind for s in sigs}
    assert kinds == {
        "auto_persistence_new",
        "auto_persistence_user_path",
        "auto_persistence_unsigned",
    }
    assert sum(s.effective_weight for s in sigs) == 80.0


def test_trusted_location_signed_file_is_quiet():
    sigs = PersistenceHeuristic().signals_for(
        _entry(
            key="run_key:HKLM Run:app",
            command=r"C:\Program Files\App\app.exe",
            target=r"C:\Program Files\App\app.exe",
            location="HKLM Run",
        ),
        signature_ok=lambda _p: True,
        file_exists=lambda _p: True,
    )
    assert [s.kind for s in sigs] == ["auto_persistence_new"]


def test_lolbin_and_encoded_command_are_flagged():
    sigs = PersistenceHeuristic().signals_for(
        _entry(
            command=(
                "powershell.exe -nop -w hidden -enc "
                "SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0"
            ),
            target=None,
        )
    )
    kinds = {s.kind for s in sigs}
    assert "auto_persistence_lolbin" in kinds
    assert "auto_persistence_encoded" in kinds
    assert "auto_persistence_hidden" in kinds
    assert sum(s.effective_weight for s in sigs) >= 80.0


def test_missing_target_is_flagged():
    sigs = PersistenceHeuristic().signals_for(
        _entry(command=r"C:\Temp\gone.exe", target=r"C:\Temp\gone.exe"),
        file_exists=lambda _p: False,
    )
    kinds = {s.kind for s in sigs}
    assert "auto_persistence_missing_target" in kinds
    assert "auto_persistence_unsigned" not in kinds


def test_include_new_can_be_disabled():
    sigs = PersistenceHeuristic().signals_for(
        _entry(
            key="run_key:HKLM Run:app",
            command=r"C:\Program Files\A\a.exe",
            target=r"C:\Program Files\A\a.exe",
        ),
        include_new=False,
        signature_ok=lambda _p: True,
        file_exists=lambda _p: True,
    )
    assert sigs == []
