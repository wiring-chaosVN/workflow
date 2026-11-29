'use strict';
'require view';
'require rpc';

var callAudit = rpc.declare({ object: 'accessgate', method: 'audit_list', params: [ 'limit', 'offset' ], expect: { audit_logs: [] } });

function fmtUtc(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() { return callAudit(150, 0); },

	render: function(logs) {
		var container = E('div', { 'class': 'cbi-map' });
		var draw = function(list) {
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('ID')),
					E('th', { 'class': 'th' }, _('Timestamp (UTC)')),
					E('th', { 'class': 'th' }, _('Event')),
					E('th', { 'class': 'th' }, _('Target ID')),
					E('th', { 'class': 'th' }, _('Details'))
				])
			]);
			(list || []).forEach(function(a) {
				tbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, String(a.id)),
					E('td', { 'class': 'td' }, fmtUtc(a.timestamp)),
					E('td', { 'class': 'td' }, a.event),
					E('td', { 'class': 'td' }, String(a.target_id)),
					E('td', { 'class': 'td' }, a.details || '')
				]));
			});
			container.innerHTML = '';
			container.appendChild(E('h2', {}, _('AccessGate – Audit Log')));
			container.appendChild(E('div', { 'style': 'margin-bottom:10px' }, E('button', {
				'class': 'cbi-button',
				'click': function() { callAudit(150, 0).then(draw); }
			}, _('Refresh'))));
			container.appendChild(tbl);
		};
		draw(logs);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
