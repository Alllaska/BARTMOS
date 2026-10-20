"""Public OpenDota statistics; account-scoped cache, no Steam credentials."""
import json
from urllib.request import Request, urlopen

from mmr import ROOT, atomic_write, steam_root
from play import launch_plan

FIELDS = ('match_id', 'start_time', 'duration', 'hero_id', 'kills', 'deaths',
          'assists', 'gold_per_min', 'xp_per_min')


def normalize(rows):
    if not isinstance(rows, list):
        raise ValueError('OpenDota returned a non-list response')
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        values = [row.get(key) for key in FIELDS]
        if any(type(value) is not int or value < 0 or value > 10**12 for value in values):
            continue
        record = dict(zip(FIELDS, values))
        if not all(record[key] > 0 for key in FIELDS[:4]):
            continue
        result[str(record['match_id'])] = record
    return result


def keyvalues(account, records):
    # Only validated integers enter KV; duplicate timestamps are ambiguous, omit both.
    groups = {}
    for record in records.values():
        groups.setdefault(record['start_time'], []).append(record)
    lines = ['"MatchStats"', '{', f'"user" "{int(account)}"', '"records"', '{']
    for epoch, group in groups.items():
        if len(group) != 1:
            continue
        lines.extend([f'"{epoch}"', '{'])
        lines.extend(f'"{key}" "{value}"' for key, value in group[0].items())
        lines.append('}')
    return '\n'.join(lines + ['}', '}', ''])


def refresh():
    config = json.loads((ROOT / 'dist/minify/config/minify_config.json').read_text(encoding='utf-8-sig'))
    steam = steam_root()
    account, _ = launch_plan(steam, config)
    request = Request(f'https://api.opendota.com/api/players/{int(account)}/recentMatches',
                      headers={'User-Agent': 'BARTMOS-local-match-stats/1.0'})
    with urlopen(request, timeout=15) as response:
        payload = response.read(1024 * 1024 + 1)
    if len(payload) > 1024 * 1024:
        raise ValueError('OpenDota response too large')
    incoming = normalize(json.loads(payload))
    cache = ROOT / f'data/stats-{account}.json'
    records = {}
    if cache.exists():
        saved = json.loads(cache.read_text(encoding='utf-8'))
        if str(saved.get('user')) == str(account):
            records = normalize(saved.get('matches', []))
    records.update(incoming)
    records = dict(sorted(records.items(), key=lambda item: item[1]['start_time'], reverse=True)[:200])
    atomic_write(cache, json.dumps({'user': str(account), 'source': 'OpenDota',
                                  'matches': list(records.values())}, indent=2))
    target = steam / f'userdata/{account}/570/local/cfg/bartmos_match_stats.vcfg'
    atomic_write(target, keyvalues(account, records))
    return len(records)


if __name__ == '__main__':
    print(f'Statistics cached: {refresh()}')
