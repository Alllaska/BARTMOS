from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import play

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from play import launch_plan


class LaunchTests(unittest.TestCase):
    def test_attach_exports_without_starting_or_waiting_for_game(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / 'dist/minify/config/minify_config.json'
            config.parent.mkdir(parents=True)
            config.write_text('{}')
            with patch.object(play, 'ROOT', root), patch.object(play, 'steam_root', return_value=root), \
                 patch.object(play, 'launch_plan', return_value=('123', ['steam.exe', '-applaunch', '570', '-language', 'russian'])), \
                 patch.object(play, 'export_history', return_value=1) as export, \
                 patch.object(play, 'dota_running') as running, patch.object(play.subprocess, 'Popen') as launch, \
                 patch.object(play.time, 'sleep', side_effect=KeyboardInterrupt), \
                 patch.object(sys, 'argv', ['play.py', '--attach']):
                self.assertEqual(play.main(), 0)
                export.assert_called_once_with(root, '123', root / 'data')
                launch.assert_not_called()
                running.assert_not_called()

    def test_uses_actual_patch_directory_not_stale_display_language(self):
        with tempfile.TemporaryDirectory() as temporary:
            steam = Path(temporary)
            game = steam / 'steamapps/common/dota 2 beta/game'
            (game / 'dota').mkdir(parents=True)
            (steam / 'userdata/123/570').mkdir(parents=True)
            (steam / 'steam.exe').touch()
            patch = game / 'dota_russian'
            patch.mkdir()
            cfg = {'steam_id': '123', 'output_path': str(patch), 'output_locale': 'dutch'}
            with self.assertRaises(ValueError):
                launch_plan(steam, cfg)
            (patch / 'pak66_dir.vpk').touch()
            account, command = launch_plan(steam, cfg)
            self.assertEqual(account, '123')
            self.assertEqual(command[1:], ['-applaunch', '570', '-language', 'russian', '-condebug'])
            cfg['output_path'] = str(steam / 'unrelated/dota_russian')
            with self.assertRaises(ValueError):
                launch_plan(steam, cfg)


if __name__ == '__main__':
    unittest.main()
