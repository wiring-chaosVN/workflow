'use strict';
'require view';
'require rpc';
'require ui';

var callTokenList = rpc.declare({ object: 'accessgate', method: 'token_list', params: [ 'status' ], expect: { tokens: [] } });
var callTokenCreate = rpc.declare({ object: 'accessgate', method: 'token_create', params: [ 'name', 'type', 'duration_sec', 'max_devices' ], expect: {} });
var callTokenRename = rpc.declare({ object: 'accessgate', method: 'token_rename', params: [ 'id', 'name' ], expect: {} });
var callTokenExtend = rpc.declare({ object: 'accessgate', method: 'token_extend', params: [ 'id', 'add_seconds' ], expect: {} });
var callTokenRevoke = rpc.declare({ object: 'accessgate', method: 'token_revoke', params: [ 'id' ], expect: {} });
var callTokenDisable = rpc.declare({ object: 'accessgate', method: 'token_disable', params: [ 'id', 'disabled' ], expect: {} });
var callTokenRegen = rpc.declare({ object: 'accessgate', method: 'token_regenerate', params: [ 'id' ], expect: {} });

function fmtUtc(ts) {
	if (!ts) return _('Never');
	return new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

return view.extend({
	load: function() {
		return callTokenList(-1);
	},

	render: function(tokens) {
		var filterMode = 'ALL';
		var container = E('div', { 'class': 'cbi-map' });

		var showCodeModal = function(title, code) {
			ui.showModal(title, [
				E('p', {}, _('Copy this token now. It is stored hashed and will NOT be displayed again:')),
				E('pre', { 'style': 'font-size:20px;font-weight:bold;text-align:center;padding:12px;background:#f1f5f9;border-radius:6px' }, code),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'cbi-button cbi-button-action', 'click': ui.hideModal }, _('Close'))
				])
			]);
		};

		var openCreateModal = function() {
			var nameEl = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. Minh - Guest 30 Days' });
			var typeEl = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'TEMPORARY' }, 'TEMPORARY'),
				E('option', { 'value': 'MASTER' }, 'MASTER (No Expiry)')
			]);
			var presetEl = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': '2592000' }, '30 Days (Quick)'),
				E('option', { 'value': '86400' }, '1 Day'),
				E('option', { 'value': '7200' }, '2 Hours'),
				E('option', { 'value': '604800' }, '7 Days'),
				E('option', { 'value': 'custom' }, 'Custom (Hours)')
			]);
			var customHoursEl = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '24', 'min': '1', 'style': 'display:none' });
			presetEl.addEventListener('change', function() {
				customHoursEl.style.display = presetEl.value === 'custom' ? '' : 'none';
			});
			var maxDevEl = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '2', 'min': '1', 'max': '64' });

			ui.showModal(_('Create Access Token'), [
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Name')), E('div', { 'class': 'cbi-value-field' }, nameEl) ]),
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Type')), E('div', { 'class': 'cbi-value-field' }, typeEl) ]),
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Duration')), E('div', { 'class': 'cbi-value-field' }, [ presetEl, customHoursEl ]) ]),
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Max Devices')), E('div', { 'class': 'cbi-value-field' }, maxDevEl) ]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-positive',
						'click': function() {
							var nm = nameEl.value.trim();
							if (!nm) { alert(_('Please enter a token name')); return; }
							var tp = typeEl.value;
							var dur = tp === 'MASTER' ? 0 : (presetEl.value === 'custom' ? parseInt(customHoursEl.value || '24', 10) * 3600 : parseInt(presetEl.value, 10));
							var md = parseInt(maxDevEl.value || '1', 10);
							callTokenCreate(nm, tp, dur, md).then(function(res) {
								ui.hideModal();
								showCodeModal(_('Token Created (ID: ') + res.id + ')', res.code);
								refresh();
							});
						}
					}, _('Create'))
				])
			]);
		};

		var refresh = function() {
			var statusArg = filterMode === 'REVOKED' ? 2 : -1;
			callTokenList(statusArg).then(draw);
		};

		var draw = function(list) {
			var tbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('ID')),
					E('th', { 'class': 'th' }, _('Name')),
					E('th', { 'class': 'th' }, _('Type')),
					E('th', { 'class': 'th' }, _('Expiry')),
					E('th', { 'class': 'th' }, _('Status')),
					E('th', { 'class': 'th' }, _('Devices')),
					E('th', { 'class': 'th' }, _('Actions'))
				])
			]);

			(list || []).forEach(function(t) {
				var acts = E('div', { 'style': 'white-space:nowrap' });
				acts.appendChild(E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function() {
						var nn = prompt(_('New token name:'), t.name);
						if (nn && nn.trim()) callTokenRename(t.id, nn.trim()).then(refresh);
					}
				}, _('Rename')));

				if (t.type === 'TEMPORARY' && t.status !== 'REVOKED') {
					acts.appendChild(document.createTextNode(' '));
					acts.appendChild(E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function() {
							var d = prompt(_('Extend by how many days?'), '15');
							if (d && parseInt(d, 10) > 0) callTokenExtend(t.id, parseInt(d, 10) * 86400).then(refresh);
						}
					}, _('+Days')));
				}

				if (t.status !== 'REVOKED') {
					acts.appendChild(document.createTextNode(' '));
					acts.appendChild(E('button', {
						'class': 'cbi-button',
						'click': function() {
							callTokenRegen(t.id).then(function(r) { showCodeModal(_('Token Regenerated'), r.code); });
						}
					}, _('Regen')));
					acts.appendChild(document.createTextNode(' '));
					acts.appendChild(E('button', {
						'class': 'cbi-button',
						'click': function() {
							callTokenDisable(t.id, t.status === 'ACTIVE').then(refresh);
						}
					}, t.status === 'ACTIVE' ? _('Disable') : _('Enable')));
					acts.appendChild(document.createTextNode(' '));
					acts.appendChild(E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function() {
							if (confirm(_('Revoke token "' + t.name + '"? Active devices will be disconnected immediately.')))
								callTokenRevoke(t.id).then(refresh);
						}
					}, _('Revoke')));
				}

				tbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, String(t.id).padStart(6, '0')),
					E('td', { 'class': 'td' }, t.name),
					E('td', { 'class': 'td' }, t.type),
					E('td', { 'class': 'td' }, t.type === 'MASTER' ? _('Never') : fmtUtc(t.expires_at)),
					E('td', { 'class': 'td' }, t.status),
					E('td', { 'class': 'td' }, String(t.active_sessions || 0) + ' / ' + String(t.max_devices)),
					E('td', { 'class': 'td' }, acts)
				]));
			});

			container.innerHTML = '';
			container.appendChild(E('h2', {}, _('AccessGate – Token Manager')));
			container.appendChild(E('div', { 'style': 'margin-bottom:12px' }, [
				E('button', { 'class': 'cbi-button cbi-button-positive', 'click': openCreateModal }, _('Create Token')),
				' ',
				E('button', { 'class': 'cbi-button', 'click': function() { filterMode = 'ALL'; refresh(); } }, _('All Tokens')),
				' ',
				E('button', { 'class': 'cbi-button', 'click': function() { filterMode = 'REVOKED'; refresh(); } }, _('Revoked Tokens'))
			]));
			container.appendChild(tbl);
		};

		draw(tokens);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
