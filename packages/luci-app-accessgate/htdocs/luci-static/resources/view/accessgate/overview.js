'use strict';
'require view';
'require rpc';
'require poll';

var callStatus = rpc.declare({
	object: 'accessgate',
	method: 'status',
	expect: {}
});

function fmtUtc(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() {
		return callStatus();
	},

	render: function(st) {
		var t = st.traffic || {};
		var container = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('AccessGate – Network Access Control')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Captive Portal token management, session tracking, and Basic/Full traffic shaping on ') + (t.interface || 'br-guest')),
			E('div', { 'id': 'ag-overview-box' })
		]);

		var updateBox = function(data) {
			var box = container.querySelector('#ag-overview-box');
			var tr = data.traffic || {};
			var rows = [
				[ _('UTC Time'), fmtUtc(data.utc_now) ],
				[ _('NTP Sync Status'), data.time_synced ? _('Synced (Temporary & Master tokens allowed)') : _('Unsynced (Master tokens only; Temporary blocked)') ],
				[ _('Last Known UTC'), fmtUtc(data.last_known_utc) ],
				[ _('Active Tokens'), String(data.active_tokens || 0) + ' / ' + String(data.total_tokens || 0) ],
				[ _('Expired / Revoked Tokens'), String(data.expired_tokens || 0) + ' / ' + String(data.revoked_tokens || 0) ],
				[ _('Active FULL Sessions'), String(data.active_full_sessions || 0) ],
				[ _('Active BASIC Sessions'), String(data.active_basic_sessions || 0) ],
				[ _('Known Clients'), String(data.total_clients || 0) ],
				[ _('Basic Policy Rate'), (tr.basic_down_kbps || 256) + ' Kbps Down / ' + (tr.basic_up_kbps || 128) + ' Kbps Up' ],
				[ _('Full Policy Rate'), (tr.full_down_kbps || 100000) + ' Kbps Down / ' + (tr.full_up_kbps || 50000) + ' Kbps Up' ]
			];
			var tbl = E('table', { 'class': 'table' },
				rows.map(function(r) {
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left', 'style': 'width:35%;font-weight:bold' }, r[0]),
						E('td', { 'class': 'td left' }, r[1])
					]);
				})
			);
			box.innerHTML = '';
			box.appendChild(tbl);
		};

		updateBox(st);
		poll.add(function() {
			return callStatus().then(updateBox);
		}, 5);

		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
