import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import match_stats


class StatsTests(unittest.TestCase):
    def record(self, **overrides):
        return dict(match_id=9046872901, start_time=1792105841, duration=1719,
                    hero_id=48, kills=6, deaths=0, assists=11,
                    gold_per_min=733, xp_per_min=896, **overrides)

    def test_missing_values_are_not_invented_and_zero_is_valid(self):
        good = self.record()
        self.assertEqual(len(match_stats.normalize([good])), 1)
        for value in (None, True, -1, '733', 1.5):
            bad = {**good, 'gold_per_min': value}
            self.assertEqual(match_stats.normalize([bad]), {})

    def test_duplicate_start_times_are_omitted(self):
        first = self.record()
        second = {**first, 'match_id': first['match_id'] + 1}
        kv = match_stats.keyvalues('123', match_stats.normalize([first, second]))
        self.assertNotIn(str(first['start_time']), kv)
        self.assertIn('"user" "123"', kv)

    def test_network_failure_preserves_cache(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / 'dist/minify/config/minify_config.json'
            config.parent.mkdir(parents=True)
            config.write_text('{}')
            cache = root / 'data/stats-123.json'
            cache.parent.mkdir()
            cache.write_text('existing cache')
            with patch.object(match_stats, 'ROOT', root), \
                 patch.object(match_stats, 'steam_root', return_value=root), \
                 patch.object(match_stats, 'launch_plan', return_value=('123', [])), \
                 patch.object(match_stats, 'urlopen', side_effect=OSError('offline')):
                with self.assertRaises(OSError):
                    match_stats.refresh()
            self.assertEqual(cache.read_text(), 'existing cache')


if __name__ == '__main__':
    unittest.main()
