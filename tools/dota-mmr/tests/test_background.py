import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import background


class BackgroundTests(unittest.TestCase):
    def test_http_protocol_error_is_retried_without_process_exit(self):
        from http.client import IncompleteRead
        with patch.object(background, 'stats_allowed', return_value=True), \
             patch.object(background, 'refresh_stats', side_effect=[IncompleteRead(b''), 23]):
            self.assertEqual(background.update_stats()['error_type'], 'IncompleteRead')
            self.assertEqual(background.update_stats(), {'state': 'ready', 'records': 23})

    def test_status_contains_liveness_and_tolerates_temporary_io_error(self):
        with patch.object(background, 'atomic_write') as write:
            background.write_status(Path('unused'), {'state': 'ready'})
            status = json.loads(write.call_args.args[1])
            self.assertGreater(status['updated_at'], 0)
            self.assertGreater(status['pid'], 0)
            write.side_effect = PermissionError('temporarily locked')
            background.write_status(Path('unused'), {'state': 'ready'})

    def test_stats_require_idle_dashboard_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / 'dist/minify/config/minify_config.json'
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({'output_path': str(root / 'game/dota_russian')}))
            log = root / 'game/dota/console.log'
            log.parent.mkdir(parents=True)
            with patch.object(background, 'ROOT', root):
                for text, allowed in [
                    ('', False),
                    ('[ShowMMR] base: ui_state=3\n[ShowMMR] base: capture_idle=1', True),
                    ('[ShowMMR] base: ui_state=3\n[ShowMMR] base: capture_idle=0', False),
                    ('[ShowMMR] base: ui_state=3\n[ShowMMR] base: capture_idle=1\n[ShowMMR] base: ui_state=5', False),
                    ('[ShowMMR] base: ui_state=3\n[ShowMMR] base: capture_idle=1\n' + 'x' * 131072, False),
                ]:
                    log.write_text(text)
                    self.assertEqual(background.stats_allowed(), allowed)

    def test_exports_only_changed_file_and_retries_failed_exports(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / 'dist/minify/config/minify_config.json'
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({'steam_id': '123'}))
            source = root / 'userdata/123/570/local/cfg/user_keys_0_slot3.vcfg'
            source.parent.mkdir(parents=True)
            source.write_text('initial')
            with patch.object(background, 'ROOT', root), patch.object(background, 'steam_root', return_value=root), \
                 patch.object(background, 'launch_plan', return_value=('123', [])), \
                 patch.object(background, 'export_history', return_value=2) as export:
                signature, status = background.export_if_changed(None)
                self.assertEqual(status['records'], 2)
                self.assertEqual(background.export_if_changed(signature), (signature, None))
                self.assertEqual(export.call_count, 1)
                source.write_text('new complete history')
                export.side_effect = ValueError('partial file')
                with self.assertRaises(ValueError):
                    background.export_if_changed(signature)
                export.side_effect = None
                new_signature, status = background.export_if_changed(signature)
                self.assertNotEqual(new_signature, signature)
                self.assertEqual(status['state'], 'ready')
                self.assertEqual(export.call_count, 3)


if __name__ == '__main__':
    unittest.main()
