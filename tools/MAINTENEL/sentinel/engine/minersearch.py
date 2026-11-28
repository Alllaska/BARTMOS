"""Controlled runner for the bundled MinerSearch utility.

MinerSearch (https://github.com/BlendLog/MinerSearch, v1.4.9.6) is a third-party
console scanner for CPU cryptominers.  It is *not* open source: the release is
shipped as an obfuscated .NET executable with its own EULA.  Sentinel only
invokes it as an external tool, exactly like a user would from a terminal.

Design rules:

* scan-only mode (``-so``): MinerSearch must never remove or quarantine
  anything on its own.  Sentinel keeps its notify-only policy.
* no logs / no telemetry inside MinerSearch (``-nl``).
* the output is parsed line by line; only findings and a short summary are
  handed back to the UI.  The full text of the last run is kept in
  ``sentinel/data/minersearch_last_scan.log`` for debugging.
* the executable requires administrator rights, so it is started by the
  elevated Sentinel service (see ``sentinel/service.py``) and never directly
  from the desktop UI.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Tool location
# --------------------------------------------------------------------------- #

TOOL_DIR = Path(__file__).resolve().parent.parent / "tools" / "minersearch"
LOG_PATH = Path(__file__).resolve().parent.parent / "data" / "minersearch_last_scan.log"

# ``-cm`` console mode, ``-a`` accept EULA, ``-nl`` no log file/telemetry,
# ``-f`` ignore previous scan state, ``-so`` scan only (never remove anything).
DEFAULT_ARGS: tuple[str, ...] = ("-cm", "-a", "-nl", "-f", "-so")
DEFAULT_TIMEOUT_SEC = 900.0

MAX_FINDINGS = 100
MAX_TEXT = 400
MAX_LOG_BYTES = 4 * 1024 * 1024

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def find_executable(tool_dir: Path | None = None) -> Path | None:
    """Return the newest ``MinerSearch*.exe`` from the bundled tool directory."""
    directory = tool_dir or TOOL_DIR
    if not directory.is_dir():
        return None

    candidates = [p for p in directory.glob("MinerSearch*.exe") if p.is_file()]
    if not candidates:
        return None

    def version_key(path: Path) -> tuple[int, ...]:
        return tuple(int(part) for part in re.findall(r"\d+", path.stem))

    return sorted(candidates, key=version_key)[-1]


# --------------------------------------------------------------------------- #
# Output parsing
# --------------------------------------------------------------------------- #

_TIME_PREFIX = re.compile(
    r"^\[(?:\d{1,4}[./-]\d{1,2}[./-]\d{1,4}\s+)?\d{1,2}:\d{2}:\d{2}\]\s*:?\s?"
)
_MARKER = re.compile(
    r"^\[(?P<marker>!!!|!!|!|Reg|OK|xxx|xx|x|#|\+|i|\$|&|_)\]\s*(?P<body>.*)$"
)
_WIN_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\)[^\"'<>|\r\n]+")
_PID = re.compile(r"\bPID:\s*(\d+)", re.IGNORECASE)

# MinerSearch runs in English when started non-interactively (service
# context).  These are the messages it prints for ``[!!!]`` findings; the
# Russian wording is taken from its own RU resources so the UI stays readable.
_MESSAGE_RU: dict[str, str] = {
    "Found:": "Найдено:",
    "Malicious file:": "Вредоносный файл:",
    "Malicious file": "Вредоносный файл",
    "Malicious process:": "Вредоносный процесс:",
    "Malicious process": "Вредоносный процесс",
    "Malicious process detected! Risk level:": "Обнаружен вредоносный процесс! Уровень риска:",
    "Malicious directory": "Вредоносный каталог",
    "Malicious entry -": "Вредоносная запись -",
    "Infected hosts file -": "Заражённый файл hosts -",
    "Process injection": "Внедрённый процесс",
    "Probably RAT process:": "Вероятно RAT-процесс (бэкдор):",
    "Watchdog process": "Сторожевой процесс",
    "Suspicious mshta usage:": "Подозрительное использование mshta:",
    "Suspicious file:": "Подозрительный файл:",
    "Suspicious file size": "Подозрительный размер файла",
    "Suspicious path": "Подозрительный путь",
    "Suspicious service image:": "Подозрительный образ службы:",
    "Service launches mshta:": "Служба запускает mshta:",
    "Service launches PowerShell with an encoded command:": (
        "Служба запускает PowerShell со скрытой/закодированной командой:"
    ),
    "Unsigned executable found in system location:": (
        "Неподписанный исполняемый файл в системном расположении:"
    ),
    "Executable file in the user cache directory:": (
        "Исполняемый файл в кэш-каталоге пользователя:"
    ),
    "Probably fake system task": "Вероятно подделка системной задачи",
    "Elevated conhost --headless task:": "Задача conhost --headless с повышенными правами:",
    "Custom COM handler (InprocServer32):": "Кастомный COM-обработчик (InprocServer32):",
    "Svchost Hijacking module:": "Модуль перехвата Svchost:",
    "TermService: non original library path": "TermService: некорректный путь к библиотеке",
    "Blacklisted port:": "Нежелательный порт:",
    "Blacklisted port in cmd args -": "Нежелательный порт в парам. командной строки -",
    "One of suspicious patterns present in cmd args": (
        "Подозрительный паттерн присутствует в парам. командной строки"
    ),
    "Suspicious username detected": "Обнаружен подозрительный профиль пользователя",
    "Too much GPU libs usage:": "Объемное потребление ресурсов ГП:",
    "Locked directory": "Заблокированный каталог",
    "The object locked by Wi?ndo?ws Def?end?er": "Объект заблокирован Защитником Windows",
    "File used by another process": "Файл используется другим процессом",
    "Can not proceed": "Не удалось обработать",
    "Can not remove": "Не удалось удалить",
    "File is not found:": "Файл не найден:",
    "File read error (corrupted data)": "Ошибка чтения файла (повреждение данных)",
}


_RISK_RU = {"High": "высокий", "Medium": "средний", "Low": "низкий"}


def translate_message(message: str) -> str:
    """Best-effort EN -> RU translation of MinerSearch finding messages."""
    cleaned = message.strip()
    if cleaned in _MESSAGE_RU:
        return _MESSAGE_RU[cleaned]
    for english in sorted(_MESSAGE_RU, key=len, reverse=True):
        if cleaned.startswith(english):
            tail = cleaned[len(english):].strip()
            if tail in _RISK_RU:
                tail = _RISK_RU[tail]
            translated = _MESSAGE_RU[english]
            return f"{translated} {tail}".strip() if tail else translated
    return cleaned


def _decode_line(raw: bytes) -> str:
    """Decode one raw output line; MinerSearch uses the OEM code page (cp866)."""
    for encoding in ("utf-8", "cp866", "cp1251"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("cp866", errors="replace")


def _clean_line(raw_line: str) -> str:
    line = raw_line.replace("\x00", "").strip()
    if not line:
        return ""
    return _TIME_PREFIX.sub("", line).strip()


@dataclass
class Finding:
    """One parsed MinerSearch finding."""

    severity: str  # "threat" | "warning"
    marker: str
    message: str
    subject: str
    path: str
    raw: str

    def as_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "marker": self.marker,
            "message": self.message[:MAX_TEXT],
            "subject": self.subject[:MAX_TEXT],
            "path": self.path[:MAX_TEXT],
            "raw": self.raw[:MAX_TEXT],
        }


class MinerSearchOutputParser:
    """Incremental parser for MinerSearch console output."""

    def __init__(self, max_findings: int = MAX_FINDINGS) -> None:
        self.max_findings = max_findings
        self.findings: list[Finding] = []
        self.summary: list[str] = []
        self.stage = ""
        self.counts = {"threat": 0, "warning": 0, "minor": 0}
        self.truncated = False
        self._seen: set[tuple[str, str]] = set()

    def feed(self, raw_line: str) -> None:
        line = _clean_line(raw_line)
        if not line:
            return

        match = _MARKER.match(line)
        if match is None:
            if self._looks_like_stage(line):
                self.stage = line[:80]
            return

        marker = match.group("marker")
        body = match.group("body").strip()
        if not body and marker != "!!!":
            return

        if marker == "!!!":
            if self._store("threat", marker, body, line):
                self.counts["threat"] += 1
        elif marker == "!!":
            if self._store("warning", marker, body, line):
                self.counts["warning"] += 1
        elif marker == "!":
            self.counts["minor"] += 1
        elif marker == "&":
            self.summary.append(body[:MAX_TEXT])
            self.summary = self.summary[-8:]
        elif marker == "Reg":
            self.stage = body[:80]
        # [OK], [+], [x], [#], [$], [i], [_] are informational only.

    def _looks_like_stage(self, line: str) -> bool:
        if len(line) > 80 or line.startswith(("-", "=", "[", "$")):
            return False
        if "\\" in line or "/" in line:
            return False
        return any(ch.isalpha() for ch in line)

    def _store(self, severity: str, marker: str, body: str, line: str) -> bool:
        key = (marker, body)
        if key in self._seen:
            return False
        self._seen.add(key)

        path = ""
        matches = list(_WIN_PATH.finditer(body))
        if matches:
            path = matches[-1].group(0).strip().strip("\"'")

        subject = path
        message = body
        if path and body.rstrip().endswith(path):
            message = body[: body.rfind(path)].strip(" :-\t")
            subject = path
        else:
            pid = _PID.search(body)
            if pid is not None:
                subject = f"PID {pid.group(1)}"

        if not message:
            message = "MinerSearch finding"
        message = translate_message(message)
        if not subject:
            subject = message

        if len(self.findings) >= self.max_findings:
            self.truncated = True
            return True

        self.findings.append(
            Finding(
                severity=severity,
                marker=marker,
                message=message,
                subject=subject,
                path=path,
                raw=line,
            )
        )
        return True

    def result(self) -> dict[str, Any]:
        return {
            "findings": [f.as_dict() for f in self.findings],
            "summary": list(self.summary),
            "counts": dict(self.counts),
            "stage": self.stage,
            "truncated": self.truncated,
        }


def parse_output(text: str, max_findings: int = MAX_FINDINGS) -> dict[str, Any]:
    """Parse a complete MinerSearch console transcript."""
    parser = MinerSearchOutputParser(max_findings=max_findings)
    for line in text.splitlines():
        parser.feed(line)
    return parser.result()


def _fit_payload(payload: dict[str, Any], limit: int = 48000) -> dict[str, Any]:
    """Trim findings so the JSON response fits the 64 KiB named-pipe buffer."""
    findings = payload.get("findings")
    if not findings:
        return payload
    while findings and len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > limit:
        findings.pop()
        payload["truncated"] = True
    return payload


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #


class MinerSearchRunner:
    """Runs one MinerSearch scan at a time in a background thread.

    The service IPC handler calls :meth:`start`, then polls :meth:`status`
    from the desktop app.  This keeps the named-pipe server responsive while
    a scan is in progress.
    """

    def __init__(
        self,
        tool_dir: Path | None = None,
        log_path: Path | None = None,
    ) -> None:
        self._tool_dir = tool_dir
        self._log_path = log_path or LOG_PATH
        self._lock = threading.Lock()
        self._job: dict[str, Any] | None = None
        self._process: subprocess.Popen[bytes] | None = None

    # -- public API ------------------------------------------------------ #

    def start(self, timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> dict[str, Any]:
        executable = find_executable(self._tool_dir)
        if executable is None:
            return {
                "status": "error",
                "state": "unavailable",
                "message": (
                    "MinerSearch не найден в sentinel/tools/minersearch. "
                    "Скачайте официальный релиз и распакуйте его в эту папку."
                ),
            }

        with self._lock:
            if self._job is not None and self._job["state"] == "running":
                return {
                    "status": "busy",
                    "state": "running",
                    "job_id": self._job["job_id"],
                    "message": "MinerSearch уже выполняется.",
                }

            self._job = {
                "job_id": uuid.uuid4().hex[:12],
                "state": "running",
                "started": time.time(),
                "finished": None,
                "stage": "Запуск MinerSearch...",
                "exit_code": None,
                "error": None,
                "result": None,
                "cancelled": False,
                "timed_out": False,
                "executable": str(executable),
                "timeout_sec": float(timeout_sec),
            }
            job = self._job

        thread = threading.Thread(
            target=self._run,
            args=(job, executable),
            name="Sentinel-MinerSearch",
            daemon=True,
        )
        thread.start()
        return {
            "status": "ok",
            "state": "running",
            "job_id": job["job_id"],
            "executable": str(executable),
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            job = self._job
            if job is None:
                return {"status": "ok", "state": "idle", "findings": [], "summary": []}
            snapshot = dict(job)

        elapsed = (
            (snapshot["finished"] or time.time()) - snapshot["started"]
            if snapshot["started"]
            else 0.0
        )
        response: dict[str, Any] = {
            "status": "ok",
            "job_id": snapshot["job_id"],
            "state": snapshot["state"],
            "stage": snapshot["stage"],
            "elapsed": round(elapsed, 1),
            "exit_code": snapshot["exit_code"],
            "error": snapshot["error"],
            "cancelled": snapshot["cancelled"],
            "counts": dict(snapshot.get("counts") or {}),
        }
        if snapshot["state"] != "running" and snapshot["result"] is not None:
            response.update(snapshot["result"])
            # Copy findings: _fit_payload may drop items from the response and
            # must not mutate the stored job result.
            response["findings"] = [
                dict(item) for item in snapshot["result"].get("findings", [])
            ]
        return _fit_payload(response)

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            job = self._job
            process = self._process
            if job is None or job["state"] != "running":
                return {"status": "ok", "state": job["state"] if job else "idle"}
            job["cancelled"] = True
            job["stage"] = "Остановка MinerSearch..."

        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except Exception:
                pass
        return {"status": "ok", "state": "cancelling", "job_id": job["job_id"]}

    # -- worker ---------------------------------------------------------- #

    def _run(self, job: dict[str, Any], executable: Path) -> None:
        parser = MinerSearchOutputParser()
        command = [str(executable), *DEFAULT_ARGS]
        exit_code: int | None = None
        error: str | None = None
        timed_out = False
        log_truncated = False
        process: subprocess.Popen[bytes] | None = None
        log_file = self._open_log(command)
        watchdog: threading.Timer | None = None

        try:
            process = subprocess.Popen(
                command,
                cwd=str(executable.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=_CREATE_NO_WINDOW,
            )
            with self._lock:
                self._process = process
                job["pid"] = process.pid

            # A watchdog is needed because readline() blocks when MinerSearch
            # stops producing output without exiting.
            watchdog = threading.Timer(
                float(job["timeout_sec"]),
                self._on_timeout,
                args=(job, process),
            )
            watchdog.daemon = True
            watchdog.start()

            assert process.stdout is not None
            for raw in iter(process.stdout.readline, b""):
                if job.get("cancelled") or job.get("timed_out"):
                    break
                line = _decode_line(raw)
                parser.feed(line)
                if log_file is not None:
                    try:
                        log_file.write(line)
                        if log_file.tell() > MAX_LOG_BYTES:
                            log_truncated = True
                            log_file.write("\n# log truncated\n")
                    except OSError:
                        log_file = None
                with self._lock:
                    job["stage"] = parser.stage or job["stage"]
                    job["counts"] = dict(parser.counts)
                if log_truncated:
                    break

            timed_out = bool(job.get("timed_out"))
            if timed_out or job.get("cancelled") or log_truncated:
                self._stop_process(process)
            try:
                exit_code = process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self._stop_process(process)
                exit_code = process.wait(timeout=5)

        except FileNotFoundError:
            error = "MinerSearch.exe не найден."
        except OSError as exc:
            error = f"Не удалось запустить MinerSearch: {exc}"
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("MinerSearch run failed")
            error = f"Ошибка MinerSearch: {exc}"
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if process is not None:
                self._stop_process(process)
            with self._lock:
                self._process = None
            if log_file is not None:
                try:
                    log_file.write(
                        f"\n# exit code: {exit_code} cancelled={job.get('cancelled')} "
                        f"timeout={job.get('timed_out')}\n"
                    )
                    log_file.flush()
                except Exception:
                    pass
                finally:
                    try:
                        log_file.close()
                    except Exception:
                        pass

        result = parser.result()
        timed_out = timed_out or bool(job.get("timed_out"))
        if timed_out:
            state = "timeout"
            error = error or (
                f"MinerSearch не завершился за {int(job['timeout_sec'])} с и был остановлен."
            )
        elif job.get("cancelled"):
            state = "cancelled"
            error = error or "Сканирование остановлено пользователем."
        elif error is not None:
            state = "error"
        else:
            state = "done"

        with self._lock:
            job.update(
                {
                    "state": state,
                    "stage": parser.stage or job["stage"],
                    "finished": time.time(),
                    "exit_code": exit_code,
                    "error": error,
                    "result": result,
                }
            )

    def _open_log(self, command: list[str]) -> Any:
        try:
            self._prepare_log_dir()
            log_file = open(self._log_path, "w", encoding="utf-8", errors="replace")
            log_file.write(f"# command: {' '.join(command)}\n")
            log_file.write(f"# started: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            log_file.flush()
            return log_file
        except OSError as exc:
            logger.warning("MinerSearch log file unavailable: %s", exc)
            return None

    def _on_timeout(self, job: dict[str, Any], process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            if job["state"] != "running":
                return
            job["timed_out"] = True
            job["stage"] = "Превышено время проверки..."
        if process.poll() is None:
            try:
                process.terminate()
            except Exception:
                pass

    @staticmethod
    def _stop_process(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            process.terminate()
            process.wait(timeout=5)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass

    def _prepare_log_dir(self) -> None:
        try:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
