"use strict";

// Exact account + start second + duration. Never attach a nearby match's numbers.
var ShowMMR_StatsFind = function (data, epoch, duration, matchID) {
	if (!data || !data.user || !(epoch > 0) || typeof CustomNetTables === 'undefined') return null;
	var record = CustomNetTables.GetTableValue('ShowMMR_stats', data.user + '_' + epoch);
	if (!record || String(record.user) !== String(data.user) || Number(record.start_time) !== epoch) return null;
	if (!/^\d+:\d{2}(:\d{2})?$/.test(duration)) return null;
	var parts = duration.split(':'), seconds = 0;
	for (var i = 0; i < parts.length; i++) {
		if (i > 0 && Number(parts[i]) >= 60) return null;
		seconds = seconds * 60 + Number(parts[i]);
	}
	if (seconds !== Number(record.duration) || (matchID && String(record.match_id) !== matchID)) return null;
	var fields = ['gold_per_min', 'xp_per_min', 'kills', 'deaths', 'assists'];
	for (var j = 0; j < fields.length; j++) {
		var value = record[fields[j]];
		if (value === null || value === undefined || !/^\d+$/.test(String(value))) return null;
	}
	return record;
};

var ShowMMR_StatsPanel = function (cell, header) {
	var panel = cell._showMMRStats;
	if (panel && panel.IsValid()) {
		if (header) {
			var titles = ['GPM', 'XPM', 'K/D/A'];
			for (var h = 0; h < 3; h++) if (panel.labels[h].text !== titles[h]) panel.labels[h].text = titles[h];
		}
		return panel;
	}
	var parent = cell.GetParent();
	panel = $.CreatePanel('Panel', parent, '');
	panel.AddClass('ShowMMRStats');
	panel.style.flowChildren = 'right';
	panel.style.width = '270px';
	panel.style.verticalAlign = 'center';
	panel.hittest = false;
	panel.labels = [];
	var colors = ['#e5c35a', '#d0d2d6', '#b8c6cf'];
	var titles = ['GPM', 'XPM', 'K/D/A'];
	for (var i = 0; i < 3; i++) {
		var label = $.CreatePanel('Label', panel, '');
		label.style.width = i === 2 ? '130px' : '70px';
		label.style.color = colors[i];
		label.style.fontSize = header ? '16px' : '18px';
		label.text = header ? titles[i] : '';
		panel.labels.push(label);
	}
	parent.MoveChildBefore(panel, cell);
	cell._showMMRStats = panel;
	return panel;
};

var ShowMMR_StatsLayout = function (root, data) {
	if (!$.CreatePanel) return;
	var widths = {HeroNameRecentGamesColumn: '300px', ResultColumn: '180px', TimestampColumn: '250px', DurationColumn: '100px'};
	for (var name in widths) {
		var cells = root.FindChildrenWithClassTraverse(name) || [];
		for (var i = 0; i < cells.length; i++) if (cells[i].style.width !== widths[name]) cells[i].style.width = widths[name];
	}
	var types = root.FindChildrenWithClassTraverse('GameTypeColumn') || [];
	for (var j = 0; j < types.length; j++) {
		if (types[j].BHasClass('SimpleStatColumnHeader')) ShowMMR_StatsPanel(types[j], true);
	}
	var now = Date.now();
	if (data && data.user && (!data.StatsReadAt || now - data.StatsReadAt >= 30000)) {
		data.StatsReadAt = now;
		if (typeof GameEvents !== 'undefined') GameEvents.SendCustomGameEventToServer('ShowMMR_Stats', {user: data.user});
	}
};

var ShowMMR_StatsApply = function (cell, data, epoch, duration, matchID) {
	if (!$.CreatePanel || !cell.GetParent) return;
	var panel = ShowMMR_StatsPanel(cell, false);
	var record = ShowMMR_StatsFind(data, epoch, duration, matchID);
	var texts = record ? [String(record.gold_per_min), String(record.xp_per_min),
		[record.kills, record.deaths, record.assists].join('/')] : ['', '', ''];
	for (var i = 0; i < texts.length; i++) {
		if (panel.labels[i].text !== texts[i]) panel.labels[i].text = texts[i];
	}
};
