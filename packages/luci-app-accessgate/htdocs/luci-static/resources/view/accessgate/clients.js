'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callClientList = rpc.declare({
	object: 'accessgate',
	method: 'client_list',
	expect: { clients: [] }
});

var callKick = rpc.declare({
	object: 'accessgate',
	method: 'session_kick',
	params: [ 'mac' ],
	expect: {}
});

function fmtUtc(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() {
		return callClientList();
	},

	render: function(clients) {
		var container = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('AccessGate – Clients')),
			E('div', { 'class': 'cbi-map-descr' }, _('Devices seen on Guest interface and their current authorization policy.')),
			E('div', { 'id': 'ag-clients-tbl' })
		]);

		var draw = function(list) {
			var box = container.querySelector('#ag-clients-tbl');
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('ID')),
					E('th', { 'class': 'th' }, _('MAC')),
					E('th', { 'class': 'th' }, _('Hostname')),
					E('th', { 'class': 'th' }, _('IP Address')),
					E('th', { 'class': 'th' }, _('State')),
					E('th', { 'class': 'th' }, _('Token')),
					E('th', { 'class': 'th' }, _('Last Seen')),
					E('th', { 'class': 'th' }, _('Action'))
				])
			]);

			(list || []).forEach(function(c) {
				var btn = E('button', {
					'class': 'cbi-button cbi-button-remove',
					'click': function() {
						callKick(c.mac).then(function() {
							ui.addNotification(null, E('p', _('Disconnected client ') + c.mac));
							return callClientList().then(draw);
						});
					}
				}, _('Deauth'));
				tbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, String(c.client_id)),
					E('td', { 'class': 'td' }, c.mac),
					E('td', { 'class': 'td' }, c.hostname || '-'),
					E('td', { 'class': 'td' }, c.client_ip || '-'),
					E('td', { 'class': 'td' }, c.state || 'PREAUTH'),
					E('td', { 'class': 'td' }, c.token_name || '-'),
					E('td', { 'class': 'td' }, fmtUtc(c.last_seen)),
					E('td', { 'class': 'td' }, (c.state === 'FULL' || c.state === 'BASIC') ? btn : '-')
				]));
			});
			box.innerHTML = '';
			box.appendChild(tbl);
		};

		draw(clients);
		poll.add(function() { return callClientList().then(draw); }, 5);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
