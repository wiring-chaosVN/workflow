'use strict';
'require view';
'require form';
'require uci';
'require rpc';

var callReload = rpc.declare({ object: 'accessgate', method: 'policy_reload', expect: {} });

return view.extend({
	load: function() {
		return uci.load('accessgate');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('accessgate', _('AccessGate – Traffic Control'),
			_('Configure download and upload limits (Kbps) enforced via nftables + tc HTB/fq_codel.'));

		s = m.section(form.NamedSection, 'settings', 'accessgate', _('Bandwidth Policies'));
		s.anonymous = true;

		o = s.option(form.Value, 'basic_down_kbps', _('Basic Policy Download (Kbps)'));
		o.datatype = 'uinteger';
		o.default = '256';

		o = s.option(form.Value, 'basic_up_kbps', _('Basic Policy Upload (Kbps)'));
		o.datatype = 'uinteger';
		o.default = '128';

		o = s.option(form.Value, 'full_down_kbps', _('Full Policy Download (Kbps)'));
		o.datatype = 'uinteger';
		o.default = '100000';

		o = s.option(form.Value, 'full_up_kbps', _('Full Policy Upload (Kbps)'));
		o.datatype = 'uinteger';
		o.default = '50000';

		return m.render();
	},

	handleSaveApply: function(ev) {
		return this.super('handleSaveApply', ev).then(function() {
			return callReload();
		});
	}
});
