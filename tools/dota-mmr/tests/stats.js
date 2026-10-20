const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
let created = 0;
const table = {};
const $ = {CreatePanel: () => {
    created++;
    return {style: {}, AddClass() {}, IsValid: () => true};
}};
const context = vm.createContext({$, Date,
    CustomNetTables: {GetTableValue: (name, key) => table[key]}});
vm.runInContext(fs.readFileSync(path.join(__dirname,
    '../Minify/mods/Show MMR/files_uncompiled/panorama/scripts/show_mmr_stats.js'), 'utf8'), context);
const data = {user: '123'};
const epoch = 1792105841;
const record = {user: '123', start_time: epoch, duration: 1719, match_id: 9046872901,
    gold_per_min: 733, xp_per_min: 896, kills: 6, deaths: 0, assists: 11};
table['123_' + epoch] = record;
assert.equal(context.ShowMMR_StatsFind(data, epoch, '28:39', null), record);
assert.equal(context.ShowMMR_StatsFind(data, epoch, '28:38', null), null);
assert.equal(context.ShowMMR_StatsFind(data, epoch + 1, '28:39', null), null);
assert.equal(context.ShowMMR_StatsFind({user: '456'}, epoch, '28:39', null), null);
assert.equal(context.ShowMMR_StatsFind(data, epoch, '28:39', '9046872902'), null);
const cell = {GetParent: () => ({MoveChildBefore() {}})};
context.ShowMMR_StatsApply(cell, data, epoch, '28:39', null);
assert.deepEqual(Array.from(cell._showMMRStats.labels, l => l.text), ['733', '896', '6/0/11']);
for (let i = 0; i < 30; i++) context.ShowMMR_StatsApply(cell, data, epoch, '28:39', null);
assert.equal(created, 4, 'repeated scans reuse labels');
context.ShowMMR_StatsApply(cell, {user: '456'}, epoch, '28:39', null);
assert.deepEqual(Array.from(cell._showMMRStats.labels, l => l.text), ['', '', '']);
console.log('Stats: exact matching, account isolation, zero deaths, label reuse passed');
