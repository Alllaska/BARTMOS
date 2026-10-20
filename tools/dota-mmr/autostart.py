"""Install/remove current-user startup for the quiet MMR file exporter."""
import argparse
from pathlib import Path
import subprocess
import sys
import winreg

from mmr import ROOT

KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
NAME = 'BARTMOS Dota MMR'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['install', 'remove'])
    args = parser.parse_args()
    stop = ROOT / 'data/background.stop'
    if args.action == 'remove':
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            try:
                winreg.DeleteValue(key, NAME)
            except FileNotFoundError:
                pass
        stop.parent.mkdir(parents=True, exist_ok=True)
        stop.touch()
        print('Автозапуск отключён. Фоновый экспорт остановится в течение 3 секунд.')
        return
    pythonw = Path(sys.executable).with_name('pythonw.exe')
    if not pythonw.is_file():
        raise SystemExit('Не найден pythonw.exe рядом с Python.')
    command = [str(pythonw), str(ROOT / 'background.py')]
    stop.unlink(missing_ok=True)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY) as key:
        winreg.SetValueEx(key, NAME, 0, winreg.REG_SZ, subprocess.list2cmdline(command))
    subprocess.Popen(command, cwd=ROOT, creationflags=subprocess.CREATE_NO_WINDOW)
    print('Фоновый экспорт запущен и добавлен в автозагрузку текущего пользователя Windows.')


if __name__ == '__main__':
    main()
