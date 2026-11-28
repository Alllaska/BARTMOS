"""Alert journal + human-readable alert text.

Every detection that reaches the notification bar is appended to
``sentinel/data/alerts.jsonl`` (one JSON object per line) and published to the
event bus. A small user-session daemon (``sentinel.ui.alert_daemon``) tails the
journal and raises a Windows toast, so the elevated service never has to talk
to the shell directly.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sentinel.response.describe import describe_file

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ALERTS_PATH = _DATA_DIR / "alerts.jsonl"

# Signal kind -> calm, plain-language label (Russian UI).
SIGNAL_LABELS: dict[str, str] = {
    "cpu_sustained": "устойчивая высокая нагрузка CPU",
    "stratum_network": "подключение к майнинг-пулу (stratum)",
    "c2_beaconing": "регулярные подключения к одному адресу (похоже на C2-маячок)",
    "yara_match": "совпадение с YARA-правилом",
    "vt_positive": "файл помечен на VirusTotal",
    "pe_masquerade": "исполняемый файл замаскирован под документ/медиа",
    "pe_double_extension": "двойное расширение (.pdf.exe и подобное)",
    "entropy_spike": "высокая энтропия записей (похоже на шифрование)",
    "mass_modification": "массовое изменение файлов",
    "canary_tripped": "затронута файл-приманка",
    "failed_login_burst": "серия неудачных входов в систему",
    "memory_shellcode": "шеллкод в памяти процесса",
    "memory_unbacked_exec": "исполняемая память без файла на диске",
    "dll_unsigned": "неподписанная DLL",
    "dll_cross_process": "внедрение DLL в другой процесс",
    "dll_reflective": "reflective-загрузка DLL",
    "dll_abnormal_host": "DLL загружена в нетипичный процесс",
    "rule_match_high": "сработало поведенческое правило (высокая важность)",
    "rule_match_medium": "сработало поведенческое правило (средняя важность)",
    "rule_match_low": "сработало поведенческое правило (низкая важность)",
    "suspicious_parent_child": "подозрительная цепочка запуска процессов",
    "hash_blacklist": "хэш в чёрном списке",
    "evasive_exit": "высокая нагрузка CPU и завершение сразу после открытия Диспетчера задач",
    # Persistence / autorun monitor.
    "auto_persistence_new": "появился новый автозапуск",
    "auto_persistence_user_path": "автозапуск из пользовательской папки",
    "auto_persistence_lolbin": "автозапуск через системную утилиту (LOLBin)",
    "auto_persistence_encoded": "закодированная команда в автозапуске",
    "auto_persistence_hidden": "скрытый режим в команде автозапуска",
    "auto_persistence_unsigned": "неподписанный файл в автозапуске",
    "auto_persistence_missing_target": "цель автозапуска не найдена",
}


def _label(kind: str) -> str:
    return SIGNAL_LABELS.get(kind, kind.replace("_", " "))


# Shorter wording for the toast banner, where Windows only shows two lines.
TOAST_LABELS: dict[str, str] = {
    "cpu_sustained": "высокая нагрузка CPU",
    "stratum_network": "подключение к майнинг-пулу",
    "c2_beaconing": "регулярные подключения к одному адресу",
    "yara_match": "совпадение с YARA-правилом",
    "evasive_exit": "завершение при открытии Диспетчера задач",
    "pe_masquerade": "маскировка под документ",
    "pe_double_extension": "двойное расширение",
    "vt_positive": "детект VirusTotal",
    "entropy_spike": "похоже на шифрование файлов",
    "mass_modification": "массовое изменение файлов",
    "canary_tripped": "затронута файл-приманка",
    "memory_shellcode": "шеллкод в памяти",
    "memory_unbacked_exec": "исполняемая память без файла",
    "dll_unsigned": "неподписанная DLL",
    "dll_cross_process": "внедрение DLL в процесс",
    "dll_reflective": "reflective-загрузка DLL",
    "rule_match_high": "сработало правило (высокая важность)",
    "rule_match_medium": "сработало правило (средняя важность)",
    "suspicious_parent_child": "подозрительная цепочка запуска",
    "hash_blacklist": "хэш в чёрном списке",
    # Persistence / autorun monitor.
    "auto_persistence_new": "появился новый автозапуск",
    "auto_persistence_user_path": "автозапуск из папки пользователя",
    "auto_persistence_lolbin": "запуск через системную утилиту",
    "auto_persistence_encoded": "закодированная команда автозапуска",
    "auto_persistence_hidden": "скрытый режим автозапуска",
    "auto_persistence_unsigned": "неподписанный файл автозапуска",
    "auto_persistence_missing_target": "цель автозапуска не найдена",
}


def _toast_label(kind: str) -> str:
    return TOAST_LABELS.get(kind, _label(kind))


def build_alert(
    subject: str,
    score: float,
    signals: Iterable[Any],
    image_path: str | None,
    *,
    action: str = "none",
    threshold: float = 80.0,
    pid: int | None = None,
    persistence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the structured alert record (journal + UI + toast)."""
    sig_list = [
        {
            "kind": s.kind,
            # Report the effective (resolved) weight, not the raw override:
            # most engines leave Signal.weight=None and rely on the kind's
            # default in WEIGHTS.
            "weight": float(
                getattr(s, "effective_weight", None)
                or getattr(s, "weight", 0.0)
                or 0.0
            ),
            "reason": s.reason,
            "engine": getattr(s, "engine", None),
        }
        for s in signals
    ]
    kinds = [s["kind"] for s in sig_list]
    # De-duplicate labels but keep order of first appearance.
    reasons: list[str] = []
    for kind in kinds:
        lab = _label(kind)
        if lab not in reasons:
            reasons.append(lab)

    record: dict[str, Any] = {
        "id": uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subject": subject,
        "pid": pid,
        "score": round(float(score), 1),
        "threshold": threshold,
        "action": action,  # "none" | "suspended" | "quarantined"
        "file": describe_file(image_path),
        "reasons": reasons,
        "signals": sig_list,
        "summary": "; ".join(reasons),
    }
    # Autorun findings carry the recipe needed to remove the exact autostart
    # entry when the user presses "В карантин".
    if persistence is not None:
        record["persistence"] = persistence
    return record


def write_alert(alert: dict[str, Any]) -> None:
    """Append one alert to the journal (never raises)."""
    try:
        ALERTS_PATH.parent.mkdir(parents=True, exist_ok=True)
        with ALERTS_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(alert, ensure_ascii=False, default=str) + "\n")
    except OSError:
        pass


def toast_text(alert: dict[str, Any]) -> tuple[str, str]:
    """Two-line toast: what the file is, then why it fired."""
    f = alert.get("file") or {}
    name = f.get("name") or (alert.get("subject") or "процесс")
    title = f"Sentinel: {name} — {alert.get('score', 0):.0f}/100"

    # Windows shows the title plus only two body lines in the banner when
    # action buttons are present (the rest is visible when expanded). Order by
    # decision value: why it fired, then where the file is, then metadata.
    reasons = alert.get("reasons") or []
    # Prefer compact labels for the banner; the journal keeps the full text.
    toast_reasons = [_toast_label(str(s.get("kind"))) for s in alert.get("signals") or []]
    seen: list[str] = []
    for r in toast_reasons:
        if r not in seen:
            seen.append(r)
    reason_text = "; ".join(seen) if seen else ("; ".join(reasons) or "совокупность сигналов")
    if len(reason_text) > 84:
        reason_text = reason_text[:81].rstrip(" ;,") + "…"
    line_reason = "Причина: " + reason_text

    path = f.get("path")
    line_path = f"Файл: {path}" if path else ""

    bits: list[str] = []
    if f.get("kind"):
        bits.append(str(f["kind"]))
    if f.get("size_human"):
        bits.append(str(f["size_human"]))
    if f.get("signature"):
        bits.append(str(f["signature"]))
    line_meta = " · ".join(bits)

    action = alert.get("action", "none")
    line_action = {
        "none": "Ничего не заблокировано — решение за вами.",
        "suspended": "Процесс приостановлен и ждёт вашего решения.",
        "quarantined": "Файл перемещён в карантин.",
    }.get(action, "")

    body = "\n".join(
        x for x in (line_reason, line_path, line_meta, line_action) if x
    )
    return title, body
