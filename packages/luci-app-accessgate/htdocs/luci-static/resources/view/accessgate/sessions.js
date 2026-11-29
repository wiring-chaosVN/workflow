'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callSessions = rpc.declare({ object: 'accessgate', method: 'session_list', expect: { sessions: [] } });
var callKick = rpc.declare({ object: 'accessgate', method: 'session_kick', params: [ 'session_id' ], expect: {} });

function fmtUtc(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() { return callSessions(); },

	render: function(sessions) {
		var container = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('AccessGate – Active Sessions')),
			E('div', { 'class': 'cbi-map-descr' }, _('Currently active client sessions (BASIC and FULL).')),
			E('div', { 'id': 'ag-sess-box' })
		]);

		var draw = function(list) {
			var box = container.querySelector('#ag-sess-box');
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Session ID')),
					E('th', { 'class': 'th' }, _('Token')),
					E('th', { 'class': 'th' }, _('MAC')),
					E('th', { 'class': 'th' }, _('IP')),
					E('th', { 'class': 'th' }, _('State')),
					E('th', { 'class': 'th' }, _('Created')),
					E('th', { 'class': 'th' }, _('Last Seen')),
					E('th', { 'class': 'th' }, _('Action'))
				])
			]);

			(list || []).forEach(function(s) {
				tbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, s.session_id.slice(0, 12)),
					E('td', { 'class': 'td' }, s.token_name || '-'),
					E('td', { 'class': 'td' }, s.mac),
					E('td', { 'class': 'td' }, s.client_ip),
					E('td', { 'class': 'td' }, s.state),
					E('td', { 'class': 'td' }, fmtUtc(s.created_at)),
					E('td', { 'class': 'td' }, fmtUtc(s.last_seen)),
					E('td', { 'class': 'td' }, E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function() {
							callKick(s.session_id).then(function() {
								ui.addNotification(null, E('p', _('Session terminated')));
								return callSessions().then(draw);
							});
						}
					}, _('Disconnect')))
				]));
			});
			box.innerHTML = '';
			box.appendChild(tbl);
		};

		draw(sessions);
		poll.add(function() { return callSessions().then(draw); }, 5);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
