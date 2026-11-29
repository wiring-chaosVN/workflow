'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callTimeStatus = rpc.declare({ object: 'accessgate', method: 'time_status', expect: {} });
var callMarkSynced = rpc.declare({ object: 'accessgate', method: 'time_synced', expect: {} });

function fmtUtc(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() { return callTimeStatus(); },

	render: function(st) {
		var container = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('AccessGate – Time Synchronization')),
			E('div', { 'class': 'cbi-map-descr' },
				_('AC-1000HI uses NTP UTC time. When unsynced after power loss, Master Tokens still work while new Temporary Tokens are blocked until NTP syncs.')),
			E('div', { 'id': 'ag-time-box' }),
			E('div', { 'style': 'margin-top:12px' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						callMarkSynced().then(function(r) {
							ui.addNotification(null, E('p', _('Time state refreshed: ') + (r.time_synced ? 'SYNCED' : 'UNSYNCED')));
							draw(r);
						});
					}
				}, _('Verify & Trigger Expiry Sweep'))
			])
		]);

		var draw = function(data) {
			var box = container.querySelector('#ag-time-box');
			var rows = [
				[ _('Current Router UTC'), fmtUtc(data.utc_now) + ' (' + String(data.utc_now || 0) + ')' ],
				[ _('Last Persisted UTC'), fmtUtc(data.last_known_utc) ],
				[ _('NTP Sync State'), data.time_synced ? _('SYNCED') : _('UNSYNCED (Temporary Tokens blocked)') ]
			];
			box.innerHTML = '';
			box.appendChild(E('table', { 'class': 'table' }, rows.map(function(r) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'style': 'width:35%;font-weight:bold' }, r[0]),
					E('td', { 'class': 'td left' }, r[1])
				]);
			})));
		};

		draw(st);
		poll.add(function() { return callTimeStatus().then(draw); }, 5);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
