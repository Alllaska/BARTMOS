import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('mmr', Path(__file__).resolve().parents[1] / 'mmr.py')
mmr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mmr)


def config(page='1783404000:[6025,25]', account='123', pending=''):
    return '"config" { "bindings" { "JOY1" "' + page + '" "JOY31" "showmmr_settings:1:1" "JOY32" "showmmr_user:' + account + pending + '" } }'


class HelperTests(unittest.TestCase):
    def test_held_rating_marker_remains_exportable(self):
        marker = ':p1:1:6052:1783405000:1783404000:0:0:0:o1:6027:1783406000'
        self.assertEqual(mmr.records_from_vcfg(config(pending=marker), '123'),
                         {'1783404000': [6025, 25]})
        with self.assertRaises(ValueError):
            mmr.records_from_vcfg(config(pending=marker + ':junk'), '123')

    def test_exact_delta_and_pending(self):
        rows = mmr.records_from_vcfg(config('1783404000:[6052,52]', pending=':p1:1:6052:1783405000:1783404000:0:0:0'), '123')
        self.assertEqual(rows, {'1783404000': [6052, 52]})

    def test_wrong_owner_and_truncated_and_duplicates(self):
        for text in [config(account='456'), config('1783404000:[6025,'), config('1783404000:[6025,25],1783404000:[6040,40]'), config('exec something')]:
            with self.assertRaises(ValueError):
                mmr.records_from_vcfg(text, '123')

    def test_export_merge_idempotent_and_conflict_preserves_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            steam, output = root / 'steam', root / 'export'
            source = steam / 'userdata/123/570/local/cfg/user_keys_0_slot3.vcfg'
            source.parent.mkdir(parents=True)
            source.write_text(config(), encoding='utf-8')
            original = source.read_bytes()
            self.assertEqual(mmr.export_history(steam, '123', output), 1)
            self.assertEqual(mmr.export_history(steam, '123', output), 1)
            self.assertEqual(source.read_bytes(), original)
            source.write_text(config('1783504000:[5999,-26]'), encoding='utf-8')
            self.assertEqual(mmr.export_history(steam, '123', output), 2)
            old = {p.name: p.read_bytes() for p in output.iterdir()}
            source.write_text(config('1783504000:[5980,-45]'), encoding='utf-8')
            with self.assertRaises(ValueError):
                mmr.export_history(steam, '123', output)
            self.assertEqual(old, {p.name: p.read_bytes() for p in output.iterdir()})

    def test_refuse_output_inside_steam(self):
        with tempfile.TemporaryDirectory() as folder:
            steam = Path(folder)
            source = steam / 'userdata/123/570/local/cfg/user_keys_0_slot3.vcfg'
            source.parent.mkdir(parents=True)
            source.write_text(config(), encoding='utf-8')
            with self.assertRaises(ValueError):
                mmr.export_history(steam, '123', steam / 'userdata')

    def test_install_backup_without_touching_other_mods(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / 'mods/Show MMR'
            target.mkdir(parents=True)
            (target / 'original.txt').write_text('keep')
            other = root / 'mods/Other'
            other.mkdir()
            (other / 'keep.txt').write_text('untouched')
            mmr.install_mod(root)
            self.assertTrue((target / 'manifest.json').exists())
            self.assertFalse((target / 'original.txt').exists())
            self.assertEqual(len(list((root / 'bartmos-backups').glob('*/original.txt'))), 1)
            self.assertEqual((other / 'keep.txt').read_text(), 'untouched')
            self.assertEqual({p.name for p in (root / 'mods').iterdir()}, {'Show MMR', 'Other'})


if __name__ == '__main__':
    unittest.main()
