"""Launch Dota via Steam with the installed MMR patch and export while it runs."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from mmr import ROOT, dota_roots, export_history, steam_root


def launch_plan(steam, config):
    account = str(config.get('steam_id', ''))
    if not re.fullmatch(r'[1-9]\d{0,9}', account) or int(account) > 4294967295:
        raise ValueError('Выберите свой аккаунт Steam в Minify.')
    if not (steam / f'userdata/{account}/570').is_dir():
        raise ValueError('Аккаунт из Minify не найден в этой установке Steam.')
    output = Path(config.get('output_path', '')).resolve()
    roots = dota_roots(steam)
    if not any(output.parent == (game / 'game').resolve() for game in roots):
        raise ValueError('Папка патча Minify не принадлежит установленной Dota.')
    locale = output.name.removeprefix('dota_')
    if not output.name.startswith('dota_') or not re.fullmatch(r'[a-z]+', locale):
        raise ValueError('Неизвестная папка языка патча.')
    if not (output / 'pak66_dir.vpk').is_file():
        raise ValueError('В выбранной папке нет патча. Сначала выполните Patch в Minify.')
    executable = steam / 'steam.exe'
    if not executable.is_file():
        raise ValueError('steam.exe не найден.')
    return account, [str(executable), '-applaunch', '570', '-language', locale, '-condebug']


def dota_running():
    result = subprocess.run(
        ['tasklist', '/FI', 'IMAGENAME eq dota2.exe', '/FO', 'CSV', '/NH'],
        capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    return b'"dota2.exe"' in result.stdout.lower()


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Проверить запуск без открытия игры')
    parser.add_argument('--attach', action='store_true', help='Только экспорт: игру запускает пользователь любым способом')
    args = parser.parse_args()
    try:
        steam = steam_root()
        config = json.loads((ROOT / 'dist/minify/config/minify_config.json').read_text(encoding='utf-8-sig'))
        account, command = launch_plan(steam, config)
        if args.attach:
            print('Только TXT-экспорт. Запускайте Dota привычным способом; этот скрипт её не запускает.')
            print('Для загрузки мода нужны параметры:', ' '.join(command[3:]))
        else:
            print('Запуск через Steam:', subprocess.list2cmdline(command))
        print('TXT:', ROOT / f'data/mmr-{account}.txt')
        if args.check:
            return 0
        if not args.attach and dota_running():
            raise ValueError('Dota уже запущена. Закройте её и повторите запуск через этот файл.')
        print('Откройте свой профиль и историю матчей. Ctrl+C останавливает только экспорт.')
        if not args.attach:
            subprocess.Popen(command, cwd=steam)
            deadline = time.monotonic() + 120
            while not dota_running():
                if time.monotonic() >= deadline:
                    raise ValueError('За 2 минуты Dota не запустилась. Проверьте окно Steam.')
                time.sleep(2)
        last_status = None
        while True:
            running = True if args.attach else dota_running()
            try:
                count = export_history(steam, account, ROOT / 'data')
                status = f'Записей в TXT: {count}.'
                if not count:
                    status += ' История пока пустая; первая точка отсчёта не является матчем.'
            except (OSError, ValueError) as error:
                status = f'Ожидаю историю мода: {error}'
            if status != last_status:
                print(status, flush=True)
                last_status = status
            if not running:
                print('Dota закрыта. Экспорт остановлен.')
                return 0
            time.sleep(3)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Ошибка: {error}')
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
