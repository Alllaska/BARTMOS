"""Local Show MMR setup and read-only text export. No Steam authentication."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent
MOD = ROOT / 'Minify/mods/Show MMR'
MSK = timezone(timedelta(hours=3))


def steam_root() -> Path:
    if os.name != 'nt':
        raise ValueError('Укажите --steam: автоопределение доступно только в Windows.')
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Valve\Steam') as key:
        return Path(winreg.QueryValueEx(key, 'SteamPath')[0])


def dota_roots(steam: Path) -> list[Path]:
    libraries = [steam]
    config = steam / 'steamapps/libraryfolders.vdf'
    if config.exists():
        libraries += [Path(p.replace('\\\\', '\\')) for p in
                      re.findall(r'"path"\s+"([^"]+)"', config.read_text(encoding='utf-8-sig'))]
    return list(dict.fromkeys(p / 'steamapps/common/dota 2 beta' for p in libraries
                             if (p / 'steamapps/common/dota 2 beta/game/dota').is_dir()))


def diagnose(steam: Path) -> bool:
    print(f'Steam: {steam}')
    games = dota_roots(steam)
    ready = False
    for game in games:
        compiler = game / 'game/bin/win64/resourcecompiler.exe'
        print(f'Dota 2: {game}')
        print('Workshop Tools: ' + ('компилятор найден' if compiler.is_file() else 'компилятор не найден'))
        ready |= compiler.is_file()
    if not games:
        print('Dota 2 не найдена в библиотеках Steam.')
    if not ready:
        print('Steam → Dota 2 → Свойства → Доп. контент (DLC) → Dota 2 Workshop Tools.')
    print('Для сборки интерфейса также нужен Minify; проверка не изменяет игру.')
    return ready


def install_mod(minify: Path) -> Path:
    """Copy into an existing Minify mods directory; never patch the game here."""
    minify = minify.resolve(strict=True)
    mods = minify / 'mods'
    if not mods.is_dir():
        raise ValueError('Выберите папку Minify, внутри которой уже есть папка mods.')
    target = mods / 'Show MMR'
    if target.resolve() == MOD.resolve():
        raise ValueError('Это исходники мода. Нужна папка установленного Minify.')
    if mods.is_symlink() or mods.is_junction() or target.is_symlink() or target.is_junction():
        raise ValueError('Ссылки и junction вместо папки модов не поддерживаются.')
    backup_root = minify / 'bartmos-backups'
    if backup_root.is_symlink() or backup_root.is_junction():
        raise ValueError('Папка резервных копий не должна быть ссылкой.')
    backup_root.mkdir(exist_ok=True)
    staged = backup_root / ('staged-' + uuid.uuid4().hex)
    shutil.copytree(MOD, staged)
    shutil.copy2(ROOT / 'LICENSE', staged / 'LICENSE')
    if target.exists():
        for child in target.rglob('*'):
            if child.is_symlink() or child.is_junction():
                raise ValueError('В старом моде обнаружена ссылка; копирование остановлено.')
        backup = backup_root / uuid.uuid4().hex
        # Both resolved paths are within this selected Minify installation, on one volume.
        if not target.resolve().is_relative_to(minify) or not backup.resolve().is_relative_to(minify):
            raise ValueError('Путь мода или копии выходит за пределы Minify.')
        target.rename(backup)
        try:
            staged.rename(target)
        except Exception:
            backup.rename(target)
            raise
        print(f'Предыдущая версия сохранена: {backup}')
    else:
        staged.rename(target)
    print(f'Мод скопирован: {target}')
    print('В Minify включите Show MMR и нажмите Patch. Используйте параметры запуска, которые покажет Minify.')
    return target


def records_from_vcfg(text: str, account: str) -> dict[str, list[int]]:
    pairs = re.findall(r'"(JOY\d+)"\s+"([^"\r\n]*)"', text)
    bindings = dict(pairs)
    if len(bindings) != len(pairs):
        raise ValueError('Повтор привязки; экспорт отложен.')
    marker = bindings.get('JOY32', '')
    if not re.fullmatch(r'showmmr_user:' + re.escape(account) + r'(?::p1:(?:\d+:){6}\d+(?::o1:\d+:\d+)?)?', marker):
        raise ValueError('Нет метки Show MMR этого аккаунта; файл не экспортирован.')
    records: dict[str, list[int]] = {}
    for index in range(1, 32):
        value = bindings.get(f'JOY{index}', '')
        if not value or (index == 31 and re.fullmatch(r'showmmr_settings:[01]:[01]', value)):
            continue
        if not re.fullmatch(r'\d{10}:\[\d+,-?\d+\](?:,\d{10}:\[\d+,-?\d+\])*', value):
            raise ValueError('Неполная или неизвестная страница истории; экспорт отложен.')
        page = json.loads('{' + re.sub(r'(\d+):\[', r'"\1":[', value) + '}')
        if len(page) != len(re.findall(r'\d{10}:\[', value)):
            raise ValueError('Повтор времени внутри страницы; экспорт отложен.')
        for epoch, pair in page.items():
            if not (0 <= pair[0] <= 100000 and abs(pair[1]) <= 100000 and 0 <= pair[0] - pair[1] <= 100000):
                raise ValueError('Некорректный рейтинг; экспорт отложен.')
            if epoch in records:
                raise ValueError('Повтор времени матча; экспорт отложен.')
            records[epoch] = pair
    return records


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        output.write(text)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def export_history(steam: Path, account: str, output: Path) -> int:
    if not re.fullmatch(r'[1-9]\d{0,9}', account) or int(account) > 4294967295:
        raise ValueError('Нужен числовой Account ID, а не SteamID64 или логин.')
    source = steam / f'userdata/{account}/570/local/cfg/user_keys_0_slot3.vcfg'
    current = records_from_vcfg(source.read_text(encoding='utf-8-sig'), account)
    output = output.resolve()
    if output == steam.resolve() or steam.resolve() in output.parents:
        raise ValueError('Экспорт должен находиться вне папки Steam.')
    ledger = output / f'mmr-{account}.json'
    saved = json.loads(ledger.read_text(encoding='utf-8')) if ledger.exists() else {}
    if not isinstance(saved, dict) or any(
        not re.fullmatch(r'\d{10}', k) or not isinstance(v, list) or len(v) != 2
        or any(type(n) is not int for n in v)
        or not (0 <= v[0] <= 100000 and abs(v[1]) <= 100000 and 0 <= v[0] - v[1] <= 100000)
        for k, v in saved.items()
    ):
        raise ValueError('Повреждён локальный архив; файлы оставлены без изменений.')
    for epoch, pair in current.items():
        if epoch in saved and saved[epoch] != pair:
            raise ValueError('Сохранённая история расходится с данными игры; файлы оставлены без изменений.')
    saved.update(current)
    lines = ['DOTA 2 — история MMR', 'Время: Москва (UTC+3). Источник: локальные наблюдения Show MMR.',
             'Пропущенные матчи не восстанавливаются. Знак изменения не заменяет результат матча.', '']
    for epoch, (mmr, delta) in sorted(saved.items(), key=lambda item: int(item[0]), reverse=True):
        date = datetime.fromtimestamp(int(epoch), MSK).strftime('%d.%m.%Y %H:%M:%S')
        lines.append(f'{date} | {mmr - delta} → {mmr} ({delta:+d})')
    atomic_write(ledger, json.dumps(saved, ensure_ascii=False, indent=2) + '\n')
    atomic_write(output / f'mmr-{account}.txt', '\n'.join(lines) + '\n')
    return len(saved)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    doctor = sub.add_parser('doctor', help='Проверить Steam, Dota и компилятор')
    doctor.add_argument('--steam', type=Path)
    install = sub.add_parser('install', help='Скопировать исходники мода в Minify')
    install.add_argument('--minify', required=True, type=Path)
    export = sub.add_parser('export', help='Читать историю мода и сохранять TXT')
    export.add_argument('--steam', type=Path)
    export.add_argument('--account', required=True)
    export.add_argument('--output', type=Path, default=ROOT / 'data')
    export.add_argument('--watch', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'install':
            install_mod(args.minify)
            return 0
        steam = args.steam or steam_root()
        if args.command == 'doctor':
            return 0 if diagnose(steam) else 2
        last_status = None
        while True:
            try:
                count = export_history(steam, args.account, args.output)
                status = f'Сохранено матчей: {count}. Файл: {args.output / ("mmr-" + args.account + ".txt")}'
            except (OSError, ValueError) as error:
                if not args.watch:
                    raise
                status = str(error)
            if status != last_status:
                print(status)
                last_status = status
            if not args.watch:
                return 0
            time.sleep(3)
    except (OSError, ValueError) as error:
        print(f'Ошибка: {error}')
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
