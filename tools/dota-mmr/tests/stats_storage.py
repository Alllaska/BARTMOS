"""Actual Lua 5.1 stats loading with mocked Dota transport."""
from pathlib import Path
from lupa.lua51 import LuaRuntime

lua = LuaRuntime()
lua.execute('''
IsServer = function() return true end
class = function(t) return t end
ListenToGameEvent = function() end
Dynamic_Wrap = function(t, name) return t[name] end
file = {user='123', records={['1792105841']={match_id=9046872901,
    start_time=1792105841, duration=1719, hero_id=48, kills=6, deaths=0,
    assists=11, gold_per_min=733, xp_per_min=896}}}
LoadKeyValues = function() return file end
sent = {}
CustomNetTables = {SetTableValue=function(_, name, key, value)
    assert(name == 'ShowMMR_stats')
    table.insert(sent, {key=key, value=value})
end}
''')
source = Path(__file__).resolve().parents[1] / 'Minify/mods/Show MMR/files/scripts/vscripts/core/coreinit.lua'
lua.execute(source.read_text())
lua.execute('''
ShowMMR.user, ShowMMR.statsPath = '123', 'test-only'
ShowMMR:ReadMatchStats()
assert(#sent == 1 and sent[1].key == '123_1792105841')
assert(sent[1].value.deaths == 0 and sent[1].value.gold_per_min == 733)
ShowMMR:ReadMatchStats()
assert(#sent == 1, 'unchanged data is not republished')
file.records['1792105841'].gold_per_min = 734
ShowMMR:ReadMatchStats()
assert(#sent == 2 and sent[2].value.gold_per_min == 734)
file.user = '456'
ShowMMR:ReadMatchStats()
assert(#sent == 2, 'wrong account rejected')
file.user = '123'
file.records['1792105841'].kills = nil
ShowMMR:ReadMatchStats()
assert(#sent == 2, 'incomplete record rejected')
''')
print('Lua stats: validation, account scope, change-only publication passed')
