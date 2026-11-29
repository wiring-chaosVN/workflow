'use strict';
'require view';
'require form';
'require uci';
'require rpc';

var callReload = rpc.declare({ object: 'accessgate', method: 'policy_reload', expect: {} });

return view.extend({
	load: function() { return uci.load('accessgate'); },

	render: function() {
		var m, s, o;

		m = new form.Map('accessgate', _('AccessGate – Settings'),
			_('Core daemon settings for Captive Portal integration and session timeouts.'));

		s = m.section(form.NamedSection, 'settings', 'accessgate', _('General Settings'));
		s.anonymous = true;

		o = s.option(form.Value, 'interface', _('Guest Bridge Interface'));
		o.default = 'br-guest';

		o = s.option(form.Value, 'portal_title', _('Captive Portal Title'));
		o.default = 'AC1000HI Wi-Fi AccessGate';

		o = s.option(form.Value, 'idle_timeout_sec', _('Session Idle Timeout (seconds)'));
		o.datatype = 'uinteger';
		o.default = '1800';

		o = s.option(form.Value, 'session_timeout_min', _('openNDS Re-auth Timeout (minutes, 0=unlimited)'));
		o.datatype = 'uinteger';
		o.default = '0';

		o = s.option(form.Value, 'db_path', _('SQLite Database Path'));
		o.default = '/etc/accessgate/accessgate.db';

		return m.render();
	},

	handleSaveApply: function(ev) {
		return this.super('handleSaveApply', ev).then(function() {
			return callReload();
		});
	}
});
