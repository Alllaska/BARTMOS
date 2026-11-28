"""Human-readable description of a file for alerts ("what is this thing?").

Used by the alert pipeline to answer, in plain language: what kind of file is
it, how big is it, is it digitally signed, and what is its hash. Everything is
best-effort: a missing file or an unreadable header must never break an alert.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

_MACHINES = {
    0x014C: "PE32 (x86)",
    0x8664: "PE32+ (x64)",
    0x01C0: "PE32 (ARM)",
    0xAA64: "PE32+ (ARM64)",
    0x0200: "PE32+ (Itanium)",
}

# Hash at most this much; big installers don't need a full read in the alert path.
_MAX_HASH_BYTES = 64 * 1024 * 1024


def _human_size(n: int) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} ГБ"


def _file_kind(path: Path) -> str:
    """Classify by magic bytes, not by extension (extension can lie)."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return "недоступен для чтения"

    if not head:
        return "пустой файл"

    if head[:2] == b"MZ" and len(head) >= 0x40:
        try:
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            with path.open("rb") as fh:
                fh.seek(e_lfanew)
                nt = fh.read(24)
            if nt[:4] == b"PE\x00\x00":
                machine = int.from_bytes(nt[4:6], "little")
                is_dll = bool(int.from_bytes(nt[22:24], "little") & 0x2000)
                arch = _MACHINES.get(machine, "PE (неизвестная архитектура)")
                return f"{arch} {'DLL' if is_dll else 'EXE'}"
        except OSError:
            pass
        return "DOS/PE (заголовок повреждён)"

    if head[:2] == b"PK":
        return "ZIP-контейнер (архив или документ Office)"
    if head[:4] == b"%PDF":
        return "PDF-документ"
    if head[:4] == b"\x7fELF":
        return "ELF (Linux)"
    if head[:2] == b"#!":
        return "скрипт (shebang)"
    if head[:4] == b"\xd0\xcf\x11\xe0":
        return "документ Office (старый формат)"
    if head[:1] == b"<" or head.lstrip()[:1] == b"<":
        return "текстовый/разметочный файл"
    if all(32 <= b < 127 or b in (9, 10, 13) for b in head[:256]):
        return "текстовый файл"
    return "двоичные данные (тип не распознан)"


def _sha256(path: Path) -> str | None:
    try:
        if path.stat().st_size > _MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _has_embedded_signature(path: Path) -> bool:
    """True if the PE has a non-empty certificate table (embedded signature).

    WinVerifyTrust only validates embedded signatures; many Windows system
    binaries (e.g. notepad.exe) are signed through a catalog instead, so a
    "no signature" verdict there does not mean the file is unsigned.
    """
    try:
        with path.open("rb") as fh:
            dos = fh.read(0x40)
            if dos[:2] != b"MZ":
                return False
            e_lfanew = int.from_bytes(dos[0x3C:0x40], "little")
            fh.seek(e_lfanew)
            nt = fh.read(24 + 240)
            if nt[:4] != b"PE\x00\x00":
                return False
            magic = int.from_bytes(nt[24:26], "little")
            if magic == 0x20B:      # PE32+
                dir_off = 24 + 112
            elif magic == 0x10B:    # PE32
                dir_off = 24 + 96
            else:
                return False
            cert_off = dir_off + 4 * 8   # IMAGE_DIRECTORY_ENTRY_SECURITY
            size = int.from_bytes(nt[cert_off + 4:cert_off + 8], "little")
            return size > 0
    except OSError:
        return False


def _signature(path: Path, kind: str) -> str:
    if not kind.startswith("PE"):
        return "не применимо"
    try:
        from sentinel.engine.authenticode import verify_pe_signature

        v = verify_pe_signature(path)
    except Exception:
        return "не удалось проверить"
    if not v.is_signed:
        if _has_embedded_signature(path):
            return "подпись недействительна (файл изменён или сертификат отозван)"
        return "нет встроенной подписи (системные файлы Windows часто подписаны через каталог)"
    if v.is_microsoft:
        return "подписан (Microsoft, доверенная подпись)"
    if v.is_valid and v.is_trusted:
        return "подписан, подпись действительна и доверенная"
    if v.is_valid:
        return "подписан, но издатель не в списке доверенных"
    return f"подпись недействительна ({v.error_description or 'ошибка проверки'})"


def describe_file(path: str | Path | None) -> dict[str, Any]:
    """Return a best-effort human-readable profile of *path*."""
    if not path:
        return {"path": None, "name": None, "exists": False}

    p = Path(path)
    info: dict[str, Any] = {"path": str(p), "name": p.name}
    try:
        st = p.stat()
    except OSError:
        info.update({"exists": False, "kind": "файл недоступен (уже удалён?)"})
        return info

    kind = _file_kind(p)
    info.update(
        {
            "exists": True,
            "kind": kind,
            "size_bytes": st.st_size,
            "size_human": _human_size(st.st_size),
            "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "sha256": _sha256(p),
            "signature": _signature(p, kind),
        }
    )
    return info
