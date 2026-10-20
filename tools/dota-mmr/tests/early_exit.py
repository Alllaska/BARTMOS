"""Exercise real Lua persistence and delayed rating reconciliation."""
from storage import lua

lua.execute('''
local function reset()
    ShowMMR.user, ShowMMR.blocked, ShowMMR.data, ShowMMR.pending = '123', false, {}, nil
    ShowMMR:Baseline(nil, {user='123', idle=1, calibrated=1, mmr=3862,
        at=1792174900, previous=1792174698})
end
reset()
ShowMMR:Observe({user='456', idle=1, calibrated=1, mmr=3837, at=1792177000, previous=1792174698})
assert(not ShowMMR.pending.observed, 'wrong account rejected')
ShowMMR:Observe({user='123', idle=1, calibrated=1, mmr=3837, at=1792178000, previous=1792174698})
assert(ShowMMR.pending.observed == 3837)
local marker = ShowMMR:Marker()
local saved, valid = ShowMMR:ReadPending(marker)
assert(valid and saved.observed == 3837 and saved.observed_at == 1792178000)
ShowMMR.pending = saved -- reload keeps the observation boundary
ShowMMR:Observe({user='123', idle=1, calibrated=1, mmr=3813, at=1792181000, previous=1792174698})
assert(ShowMMR.pending.observed == 3837, 'later change cannot overwrite first')
ShowMMR:Refresh(nil, {user='123', idle=1, calibrated=1, finished=1,
    mmr=3813, at=1792181000, time=1792178896, previous=1792176977, outcome=-1})
assert(ShowMMR.pending.observed == 3837 and next(ShowMMR.data) == nil, 'no aggregate gap rebase')
ShowMMR:ResolveObserved({user='123', idle=1, calibrated=1, finished=1,
    current_mmr=3813, time=1792176977, previous=1792174698, next_epoch=1792178896, outcome=-1})
assert(ShowMMR.data[1792176977][2] == -25, 'first match gets observed delta only')
assert(ShowMMR.pending.mmr == 3837 and ShowMMR.pending.at == 1792178000)
ShowMMR:Refresh(nil, {user='123', idle=1, calibrated=1, finished=1,
    mmr=3813, at=1792181000, time=1792178896, previous=1792176977, outcome=-1})
assert(ShowMMR.data[1792178896][2] == -24, 'second match gets remaining observed delta')
reset()
ShowMMR:Observe({user='123', idle=1, calibrated=1, mmr=3813, at=1792180000, previous=1792174698})
ShowMMR:ResolveObserved({user='123', idle=1, calibrated=1, finished=1,
    current_mmr=3813, time=1792176977, previous=1792174698, next_epoch=1792178896, outcome=-1})
assert(next(ShowMMR.data) == nil, 'two games before one observation remain ambiguous')
local invalid = ShowMMR:ReadPending(marker .. ':garbage')
assert(invalid == nil)
reset()
ShowMMR:Observe({user='123', idle=1, calibrated=1, mmr=3837, at=1792178000, previous=1792174698})
ShowMMR:ResolveObserved({user='123', idle=1, calibrated=1, finished=1,
    current_mmr=3837, time=1792176977, previous=1792174698, next_epoch=0, outcome=-1})
assert(ShowMMR.data[1792176977][2] == -25, 'single delayed match reconciles')
''')
print('Early exit: durable observation, delayed match, two separate deltas, ambiguous gap passed')
