"""Tests for the bundled MinerSearch runner and output parser.

No real MinerSearch executable is started here: the tests cover parsing,
tool discovery and the job lifecycle with a fake process.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from sentinel.engine import minersearch as ms


SAMPLE_OUTPUT = """\
[25.11.2026 16:00:00]: \t\tWindows 11 Professional 10.0.26100
[25.11.2026 16:00:00]: \t\tUAC: Enabled
[25.11.2026 16:00:01]: \t\tScan mode Quick
[25.11.2026 16:00:02]: \t\tChecking processes
[25.11.2026 16:00:03]: \t[!!!] Malicious process detected! Risk level: High
[25.11.2026 16:00:03]: \t[!!!] Found: C:\\Users\\Alaska\\AppData\\Roaming\\xmrig\\xmrig.exe
[25.11.2026 16:00:04]: \t[!!!] Found: C:\\Users\\Alaska\\AppData\\Roaming\\xmrig\\xmrig.exe
[25.11.2026 16:00:05]: \t[!!!] Process injection PID: 4321
[25.11.2026 16:00:06]: \t[!!] Suspicious file: C:\\Temp\\setup.exe
[25.11.2026 16:00:07]: \t[!] Minor warning
[25.11.2026 16:00:08]: \t[Reg] HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
[25.11.2026 16:00:09]: \t[#] No threats found in registry
[25.11.2026 16:00:10]: \t\t-----------------------------------
[25.11.2026 16:00:10]: \t\t[&] 4 [Total threats]
[25.11.2026 16:00:10]: \t\t[&] 0 [Neutralized]
"""


class TestParser:
    def test_extracts_threats_and_warnings(self):
        result = ms.parse_output(SAMPLE_OUTPUT)

        assert result["counts"] == {"threat": 3, "warning": 1, "minor": 1}
        assert len(result["findings"]) == 4
        assert result["findings"][0]["message"] == (
            "Обнаружен вредоносный процесс! Уровень риска: высокий"
        )
        assert result["findings"][1]["path"].endswith("xmrig.exe")
        assert result["findings"][1]["severity"] == "threat"
        assert result["findings"][2]["subject"] == "PID 4321"
        assert result["findings"][3]["severity"] == "warning"

    def test_deduplicates_repeated_lines(self):
        result = ms.parse_output(SAMPLE_OUTPUT)
        paths = [f["path"] for f in result["findings"] if f["path"]]
        assert paths.count("C:\\Users\\Alaska\\AppData\\Roaming\\xmrig\\xmrig.exe") == 1

    def test_collects_stage_and_summary(self):
        result = ms.parse_output(SAMPLE_OUTPUT)
        assert "Run" in result["stage"] or "registry" in result["stage"].lower()
        assert any("Total threats" in line for line in result["summary"])

    def test_respects_finding_limit(self):
        lines = [f"[16:00:00]: \t[!!!] Found: C:\\Temp\\m{i}.exe" for i in range(5)]
        result = ms.parse_output("\n".join(lines), max_findings=3)
        assert len(result["findings"]) == 3
        assert result["truncated"] is True
        assert result["counts"]["threat"] == 5

    def test_translates_known_messages(self):
        assert ms.translate_message("Malicious file:") == "Вредоносный файл:"
        assert ms.translate_message("Found:") == "Найдено:"
        assert ms.translate_message("Something else") == "Something else"

    def test_decodes_oem_banner(self):
        # MinerSearch writes box-drawing characters in the OEM code page.
        raw = "─".encode("cp866")
        assert ms._decode_line(raw) == "─"

    def test_ignores_informational_markers(self):
        text = "\n".join(
            [
                "[16:00:00]: \t[OK]",
                "[16:00:00]: \t[+] Restored",
                "[16:00:00]: \t[x] Failed",
                "[16:00:00]: \t[i] Info",
            ]
        )
        result = ms.parse_output(text)
        assert result["findings"] == []
        assert result["counts"] == {"threat": 0, "warning": 0, "minor": 0}


class TestPayloadFit:
    def test_trims_findings_to_pipe_limit(self):
        payload = {
            "findings": [
                {"path": "C:\\" + "x" * 200, "message": "Найдено:"} for _ in range(100)
            ],
            "truncated": False,
        }
        fitted = ms._fit_payload(payload, limit=2000)
        assert len(fitted["findings"]) < 100
        assert fitted["truncated"] is True
        assert len(json.dumps(fitted, ensure_ascii=False).encode("utf-8")) <= 2000


class TestFindExecutable:
    def test_returns_newest_version(self, tmp_path: Path):
        (tmp_path / "MinerSearch_v1.4.9.6.exe").write_bytes(b"old")
        (tmp_path / "MinerSearch_v1.4.10.0.exe").write_bytes(b"new")
        (tmp_path / "readme.txt").write_text("x")

        found = ms.find_executable(tmp_path)
        assert found is not None
        assert found.name == "MinerSearch_v1.4.10.0.exe"

    def test_missing_directory(self, tmp_path: Path):
        assert ms.find_executable(tmp_path / "nope") is None


class _FakeStdout:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)

    def readline(self) -> bytes:
        if not self._lines:
            return b""
        return self._lines.pop(0)


class _FakeProcess:
    def __init__(self, lines: list[bytes]) -> None:
        self.pid = 4242
        self.stdout = _FakeStdout(lines)
        self.returncode: int | None = None
        self.terminated = False

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = 1

    def kill(self) -> None:
        self.terminated = True
        self.returncode = 1


class TestRunner:
    def test_idle_status(self):
        runner = ms.MinerSearchRunner()
        status = runner.status()
        assert status["state"] == "idle"
        assert status["findings"] == []

    def test_start_without_executable(self, tmp_path: Path):
        runner = ms.MinerSearchRunner(tool_dir=tmp_path, log_path=tmp_path / "run.log")
        result = runner.start()
        assert result["status"] == "error"
        assert result["state"] == "unavailable"

    def test_scan_lifecycle(self, tmp_path: Path, monkeypatch):
        (tmp_path / "MinerSearch_v1.4.9.6.exe").write_bytes(b"fake")
        lines = [line.encode("cp1251") + b"\r\n" for line in SAMPLE_OUTPUT.splitlines()]

        monkeypatch.setattr(
            ms.subprocess, "Popen", lambda *args, **kwargs: _FakeProcess(lines)
        )

        runner = ms.MinerSearchRunner(
            tool_dir=tmp_path, log_path=tmp_path / "run.log"
        )
        started = runner.start(timeout_sec=30)
        assert started["status"] == "ok"

        deadline = time.time() + 5
        status = runner.status()
        while status["state"] == "running" and time.time() < deadline:
            time.sleep(0.02)
            status = runner.status()

        assert status["state"] == "done"
        assert status["counts"]["threat"] == 3
        assert len(status["findings"]) == 4
        assert (tmp_path / "run.log").exists()
        assert "MinerSearch" in (tmp_path / "run.log").read_text(encoding="utf-8")

    def test_cancel_when_idle(self):
        runner = ms.MinerSearchRunner()
        assert runner.cancel()["state"] == "idle"
