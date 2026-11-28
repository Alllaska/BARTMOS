from sentinel.engine.heuristics_evasion import (
    EvasionHit,
    ProcInfo,
    TaskmgrEvasionProbe,
)


def _miner(cpu: float) -> ProcInfo:
    return ProcInfo("miner.exe", r"C:\Temp\miner.exe", cpu)


def _taskmgr() -> ProcInfo:
    return ProcInfo("Taskmgr.exe", r"C:\Windows\System32\Taskmgr.exe", 1.0)


def _probe(sequences, signature_ok=lambda _p: False, **kwargs):
    it = iter(sequences)
    return TaskmgrEvasionProbe(
        snapshot_fn=lambda: next(it),
        signature_ok=signature_ok,
        **kwargs,
    )


def test_high_cpu_exit_after_taskmgr_is_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(20.0), 2: _taskmgr()},
            {2: _taskmgr()},
        ]
    )
    assert probe.sample(now=100.0) == []
    assert probe.sample(now=120.0) == []

    hits = probe.sample(now=125.0)

    assert len(hits) == 1
    hit = hits[0]
    assert isinstance(hit, EvasionHit)
    assert hit.signal.kind == "evasive_exit"
    assert hit.signal.subject == r"file:C:\Temp\miner.exe"
    assert hit.signal.weight == 45.0
    assert hit.avg_cpu_percent == 100.0
    assert hit.seconds_after_monitor == 5.0


def test_trusted_signature_is_not_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(20.0), 2: _taskmgr()},
            {2: _taskmgr()},
        ],
        signature_ok=lambda _p: True,
    )
    probe.sample(now=100.0)
    probe.sample(now=120.0)
    assert probe.sample(now=125.0) == []


def test_exit_without_monitor_is_not_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(20.0)},
            {},
        ]
    )
    probe.sample(now=100.0)
    probe.sample(now=120.0)
    assert probe.sample(now=125.0) == []


def test_low_cpu_exit_is_not_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(1.0), 2: _taskmgr()},
            {2: _taskmgr()},
        ]
    )
    probe.sample(now=100.0)
    probe.sample(now=120.0)
    assert probe.sample(now=125.0) == []


def test_short_lived_process_is_not_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(20.0), 2: _taskmgr()},
            {2: _taskmgr()},
        ]
    )
    probe.sample(now=100.0)
    # Only 5 seconds of life, below the 20 s minimum.
    probe.sample(now=105.0)
    assert probe.sample(now=106.0) == []


def test_exit_outside_window_is_not_flagged():
    probe = _probe(
        [
            {1: _miner(0.0)},
            {1: _miner(20.0), 2: _taskmgr()},
            {2: _taskmgr()},
        ],
        window_seconds=60.0,
    )
    probe.sample(now=100.0)
    probe.sample(now=120.0)
    assert probe.sample(now=200.0) == []


def test_windows_binary_is_not_flagged():
    probe = _probe(
        [
            {1: ProcInfo("svc.exe", r"C:\Windows\System32\svc.exe", 0.0)},
            {
                1: ProcInfo("svc.exe", r"C:\Windows\System32\svc.exe", 20.0),
                2: _taskmgr(),
            },
            {2: _taskmgr()},
        ]
    )
    probe.sample(now=100.0)
    probe.sample(now=120.0)
    assert probe.sample(now=125.0) == []
