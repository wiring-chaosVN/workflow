#include "core.h"
#include "crypto.h"
#include "time_sync.h"

#include <stdio.h>
#include <string.h>

#define MAX_BATCH_SESS 256
#define MAX_BATCH_TOKS 512

static void notify_policy(struct ag_core *core, const char *ip, const char *mac, bool allow_full)
{
	if (core->hooks.apply_client)
		core->hooks.apply_client(ip, mac, allow_full, core->hooks.userdata);
}

void ag_core_init(struct ag_core *core, struct ag_db *db, const struct ag_policy_hooks *hooks, const struct ag_config *cfg)
{
	memset(core, 0, sizeof(*core));
	core->db = db;
	if (hooks)
		core->hooks = *hooks;
	if (cfg)
		core->cfg = *cfg;
}

static void expire_and_revoke_sessions(struct ag_core *core, int64_t token_id, uint64_t now, const char *audit_evt, const char *reason)
{
	struct ag_session ended[MAX_BATCH_SESS];
	int count = 0;
	int i;

	if (ag_db_end_sessions_for_token(core->db, token_id, ended, MAX_BATCH_SESS, &count) == 0) {
		for (i = 0; i < count; i++) {
			notify_policy(core, ended[i].client_ip, ended[i].mac, false);
		}
	}
	if (audit_evt) {
		char details[AG_DETAILS_MAX];
		snprintf(details, sizeof(details), "%s (sessions_revoked=%d)", reason ? reason : "", count);
		ag_db_add_audit(core->db, audit_evt, token_id, now, details);
	}
}

int ag_core_reconcile_on_boot(struct ag_core *core)
{
	struct ag_token toks[MAX_BATCH_TOKS];
	int n = 0, i;
	uint64_t now = ag_time_now_utc();
	bool synced = ag_time_is_synced();

	if (synced && now >= AG_MIN_VALID_UTC)
		ag_db_meta_set_u64(core->db, "last_known_utc", now);

	if (ag_db_list_tokens(core->db, -1, toks, MAX_BATCH_TOKS, &n) != 0)
		return -1;

	for (i = 0; i < n; i++) {
		if (toks[i].status == AG_STATUS_ACTIVE &&
		    toks[i].type == AG_TOKEN_TEMPORARY &&
		    toks[i].expires_at > 0 &&
		    synced && now >= toks[i].expires_at) {
			ag_db_update_token_status(core->db, toks[i].id, AG_STATUS_EXPIRED);
			expire_and_revoke_sessions(core, toks[i].id, now, "TOKEN_EXPIRED", "Expired on boot reconciliation");
		} else if (toks[i].status == AG_STATUS_REVOKED ||
		           toks[i].status == AG_STATUS_EXPIRED ||
		           toks[i].status == AG_STATUS_DISABLED) {
			expire_and_revoke_sessions(core, toks[i].id, now, NULL, NULL);
		} else if (!synced && toks[i].type == AG_TOKEN_TEMPORARY) {
			/* Do not restore temporary FULL sessions when UTC clock is untrusted */
			expire_and_revoke_sessions(core, toks[i].id, now, NULL, NULL);
		}
	}
	return 0;
}

int ag_core_sweep(struct ag_core *core)
{
	struct ag_token toks[MAX_BATCH_TOKS];
	struct ag_session sess[MAX_BATCH_SESS];
	int n = 0, i;
	uint64_t now = ag_time_now_utc();
	bool synced = ag_time_is_synced();

	if (synced && now >= AG_MIN_VALID_UTC)
		ag_db_meta_set_u64(core->db, "last_known_utc", now);

	if (ag_db_list_tokens(core->db, AG_STATUS_ACTIVE, toks, MAX_BATCH_TOKS, &n) == 0) {
		for (i = 0; i < n; i++) {
			if (toks[i].type == AG_TOKEN_TEMPORARY &&
			    toks[i].expires_at > 0 &&
			    synced && now >= toks[i].expires_at) {
				ag_db_update_token_status(core->db, toks[i].id, AG_STATUS_EXPIRED);
				expire_and_revoke_sessions(core, toks[i].id, now, "TOKEN_EXPIRED", "Temporary token reached UTC expiry");
			}
		}
	}

	if (core->cfg.idle_timeout_sec > 0 &&
	    ag_db_list_active_sessions(core->db, sess, MAX_BATCH_SESS, &n) == 0) {
		for (i = 0; i < n; i++) {
			if (now > sess[i].last_seen &&
			    (now - sess[i].last_seen) >= (uint64_t)core->cfg.idle_timeout_sec) {
				if (ag_db_end_session(core->db, sess[i].session_id) == 0) {
					notify_policy(core, sess[i].client_ip, sess[i].mac, false);
					ag_db_add_audit(core->db, "SESSION_IDLE", sess[i].token_id, now, sess[i].mac);
				}
			}
		}
	}

	return 0;
}

int ag_core_token_create(struct ag_core *core, const char *name, int type, uint64_t duration_sec,
                         int max_devices, int64_t *out_id, char *out_code, size_t out_code_sz)
{
	struct ag_token tok;
	uint64_t now = ag_time_now_utc();
	char details[AG_DETAILS_MAX];

	if (!name || !name[0] || max_devices < 1)
		return -1;
	if (type != AG_TOKEN_TEMPORARY && type != AG_TOKEN_MASTER)
		return -1;
	if (type == AG_TOKEN_TEMPORARY && duration_sec == 0)
		return -1;

	memset(&tok, 0, sizeof(tok));
	snprintf(tok.name, sizeof(tok.name), "%s", name);
	if (ag_crypto_gen_token(out_code, out_code_sz) != 0)
		return -1;
	if (ag_crypto_hash_token(out_code, tok.code_hash, sizeof(tok.code_hash)) != 0)
		return -1;

	tok.type = type;
	tok.created_at = now;
	tok.expires_at = (type == AG_TOKEN_MASTER) ? 0 : (now + duration_sec);
	tok.status = AG_STATUS_ACTIVE;
	tok.max_devices = max_devices;

	if (ag_db_insert_token(core->db, &tok, out_id) != 0)
		return -1;

	snprintf(details, sizeof(details), "name=%s type=%s max_devices=%d",
	         tok.name, type == AG_TOKEN_MASTER ? "MASTER" : "TEMPORARY", max_devices);
	ag_db_add_audit(core->db, "TOKEN_CREATE", *out_id, now, details);
	return 0;
}

int ag_core_token_rename(struct ag_core *core, int64_t id, const char *new_name)
{
	uint64_t now = ag_time_now_utc();
	char details[AG_DETAILS_MAX];

	if (!new_name || !new_name[0])
		return -1;
	if (ag_db_update_token_name(core->db, id, new_name) != 0)
		return -1;
	snprintf(details, sizeof(details), "new_name=%s", new_name);
	ag_db_add_audit(core->db, "TOKEN_RENAME", id, now, details);
	return 0;
}

int ag_core_token_extend(struct ag_core *core, int64_t id, uint64_t val_sec, bool is_relative)
{
	struct ag_token tok;
	uint64_t now = ag_time_now_utc();
	bool synced = ag_time_is_synced();
	uint64_t new_exp;
	int new_status;
	char details[AG_DETAILS_MAX];

	if (ag_db_get_token(core->db, id, &tok) != 0)
		return -1;
	if (tok.type == AG_TOKEN_MASTER || tok.status == AG_STATUS_REVOKED)
		return -1;

	if (is_relative) {
		uint64_t base = (tok.expires_at > now) ? tok.expires_at : now;
		new_exp = base + val_sec;
	} else {
		new_exp = val_sec;
	}

	if (synced && now >= new_exp) {
		new_status = AG_STATUS_EXPIRED;
		if (ag_db_update_token_expiry(core->db, id, new_exp, new_status) != 0)
			return -1;
		snprintf(details, sizeof(details), "new_expires_at=%llu (already passed -> expired)",
		         (unsigned long long)new_exp);
		expire_and_revoke_sessions(core, id, now, "TOKEN_EXTEND_EXPIRED", details);
	} else {
		new_status = (tok.status == AG_STATUS_DISABLED) ? AG_STATUS_DISABLED : AG_STATUS_ACTIVE;
		if (ag_db_update_token_expiry(core->db, id, new_exp, new_status) != 0)
			return -1;
		snprintf(details, sizeof(details), "old_expires_at=%llu new_expires_at=%llu",
		         (unsigned long long)tok.expires_at, (unsigned long long)new_exp);
		ag_db_add_audit(core->db, "TOKEN_EXTEND", id, now, details);
	}
	return 0;
}

int ag_core_token_revoke(struct ag_core *core, int64_t id)
{
	struct ag_token tok;
	uint64_t now = ag_time_now_utc();
	char details[AG_DETAILS_MAX];

	if (ag_db_get_token(core->db, id, &tok) != 0)
		return -1;
	if (ag_db_update_token_status(core->db, id, AG_STATUS_REVOKED) != 0)
		return -1;

	snprintf(details, sizeof(details), "Revoked token '%s'", tok.name);
	expire_and_revoke_sessions(core, id, now, "TOKEN_REVOKED", details);
	return 0;
}

int ag_core_token_disable(struct ag_core *core, int64_t id, bool disable)
{
	struct ag_token tok;
	uint64_t now = ag_time_now_utc();

	if (ag_db_get_token(core->db, id, &tok) != 0)
		return -1;
	if (tok.status == AG_STATUS_REVOKED || tok.status == AG_STATUS_EXPIRED)
		return -1;

	if (disable) {
		if (ag_db_update_token_status(core->db, id, AG_STATUS_DISABLED) != 0)
			return -1;
		expire_and_revoke_sessions(core, id, now, "TOKEN_DISABLED", tok.name);
	} else {
		if (ag_db_update_token_status(core->db, id, AG_STATUS_ACTIVE) != 0)
			return -1;
		ag_db_add_audit(core->db, "TOKEN_ENABLED", id, now, tok.name);
	}
	return 0;
}

int ag_core_token_regenerate(struct ag_core *core, int64_t id, char *out_code, size_t out_code_sz)
{
	struct ag_token tok;
	char new_hash[AG_HASH_MAX];
	uint64_t now = ag_time_now_utc();

	if (ag_db_get_token(core->db, id, &tok) != 0)
		return -1;
	if (tok.status == AG_STATUS_REVOKED)
		return -1;
	if (ag_crypto_gen_token(out_code, out_code_sz) != 0)
		return -1;
	if (ag_crypto_hash_token(out_code, new_hash, sizeof(new_hash)) != 0)
		return -1;
	if (ag_db_update_token_hash(core->db, id, new_hash) != 0)
		return -1;

	ag_db_add_audit(core->db, "TOKEN_REGENERATED", id, now, tok.name);
	return 0;
}

enum ag_auth_result ag_core_auth_verify(struct ag_core *core, const char *mode, const char *token_code,
                                        const char *mac, const char *ip, const char *hostname,
                                        struct ag_session *out_session)
{
	int64_t client_id = 0;
	struct ag_session existing;
	bool has_existing = false;
	uint64_t now = ag_time_now_utc();
	bool synced = ag_time_is_synced();

	if (!mode || !mac || !mac[0] || !ip || !ip[0])
		return AG_AUTH_ERR_INTERNAL;

	if (ag_db_upsert_client(core->db, mac, hostname, &client_id) != 0)
		return AG_AUTH_ERR_INTERNAL;

	has_existing = (ag_db_find_active_client_session(core->db, client_id, &existing) == 0);

	if (strcmp(mode, "basic") == 0) {
		if (has_existing && existing.state == AG_SESS_FULL) {
			/* Keep FULL unless explicitly revoked */
			ag_db_touch_session(core->db, existing.session_id, ip, now, AG_SESS_FULL);
			notify_policy(core, ip, mac, true);
			if (out_session) {
				*out_session = existing;
				snprintf(out_session->client_ip, sizeof(out_session->client_ip), "%s", ip);
				out_session->last_seen = now;
			}
			return AG_AUTH_OK_FULL;
		}
		if (has_existing && existing.state == AG_SESS_BASIC) {
			ag_db_touch_session(core->db, existing.session_id, ip, now, AG_SESS_BASIC);
			if (out_session)
				*out_session = existing;
		} else {
			struct ag_session s;
			memset(&s, 0, sizeof(s));
			if (ag_crypto_gen_session_id(s.session_id, sizeof(s.session_id)) != 0)
				return AG_AUTH_ERR_INTERNAL;
			s.token_id = 0;
			s.client_id = client_id;
			snprintf(s.client_ip, sizeof(s.client_ip), "%s", ip);
			snprintf(s.mac, sizeof(s.mac), "%s", mac);
			s.created_at = now;
			s.last_seen = now;
			s.state = AG_SESS_BASIC;
			if (ag_db_insert_session(core->db, &s) != 0)
				return AG_AUTH_ERR_INTERNAL;
			if (out_session)
				*out_session = s;
		}
		notify_policy(core, ip, mac, false);
		ag_db_add_audit(core->db, "AUTH_BASIC", client_id, now, ip);
		return AG_AUTH_OK_BASIC;
	}

	if (strcmp(mode, "token") == 0) {
		struct ag_token toks[MAX_BATCH_TOKS];
		struct ag_token *matched = NULL;
		int n = 0, i, active_slots = 0;
		char details[AG_DETAILS_MAX];

		if (!token_code || !token_code[0])
			return AG_AUTH_ERR_INVALID;

		if (ag_db_list_tokens(core->db, -1, toks, MAX_BATCH_TOKS, &n) != 0)
			return AG_AUTH_ERR_INTERNAL;

		for (i = 0; i < n; i++) {
			if (ag_crypto_verify_token(token_code, toks[i].code_hash)) {
				matched = &toks[i];
				break;
			}
		}

		if (!matched) {
			ag_db_add_audit(core->db, "AUTH_FAIL_INVALID", client_id, now, mac);
			return AG_AUTH_ERR_INVALID;
		}
		if (matched->status == AG_STATUS_REVOKED) {
			ag_db_add_audit(core->db, "AUTH_FAIL_REVOKED", matched->id, now, mac);
			return AG_AUTH_ERR_REVOKED;
		}
		if (matched->status == AG_STATUS_DISABLED) {
			ag_db_add_audit(core->db, "AUTH_FAIL_DISABLED", matched->id, now, mac);
			return AG_AUTH_ERR_DISABLED;
		}
		if (matched->status == AG_STATUS_EXPIRED) {
			ag_db_add_audit(core->db, "AUTH_FAIL_EXPIRED", matched->id, now, mac);
			return AG_AUTH_ERR_EXPIRED;
		}

		/* Time synchronization & expiry check */
		if (matched->type == AG_TOKEN_TEMPORARY) {
			if (!synced) {
				ag_db_add_audit(core->db, "AUTH_FAIL_TIME_UNSYNCED", matched->id, now, mac);
				return AG_AUTH_ERR_TIME_UNSYNCED;
			}
			if (matched->expires_at > 0 && now >= matched->expires_at) {
				ag_db_update_token_status(core->db, matched->id, AG_STATUS_EXPIRED);
				expire_and_revoke_sessions(core, matched->id, now, "TOKEN_EXPIRED", "Expired during auth");
				return AG_AUTH_ERR_EXPIRED;
			}
		}

		/* Reuse slot if this client already holds a FULL session on this exact token */
		if (has_existing && existing.state == AG_SESS_FULL && existing.token_id == matched->id) {
			ag_db_touch_session(core->db, existing.session_id, ip, now, AG_SESS_FULL);
			notify_policy(core, ip, mac, true);
			if (out_session) {
				*out_session = existing;
				snprintf(out_session->client_ip, sizeof(out_session->client_ip), "%s", ip);
				out_session->last_seen = now;
			}
			return AG_AUTH_OK_FULL;
		}

		if (ag_db_count_active_full_sessions_for_token(core->db, matched->id, &active_slots) != 0)
			return AG_AUTH_ERR_INTERNAL;
		if (active_slots >= matched->max_devices) {
			snprintf(details, sizeof(details), "mac=%s slots=%d/%d", mac, active_slots, matched->max_devices);
			ag_db_add_audit(core->db, "AUTH_FAIL_MAX_DEVICES", matched->id, now, details);
			return AG_AUTH_ERR_MAX_DEVICES;
		}

		if (has_existing)
			ag_db_end_session(core->db, existing.session_id);

		{
			struct ag_session s;
			memset(&s, 0, sizeof(s));
			if (ag_crypto_gen_session_id(s.session_id, sizeof(s.session_id)) != 0)
				return AG_AUTH_ERR_INTERNAL;
			s.token_id = matched->id;
			s.client_id = client_id;
			snprintf(s.client_ip, sizeof(s.client_ip), "%s", ip);
			snprintf(s.mac, sizeof(s.mac), "%s", mac);
			snprintf(s.token_name, sizeof(s.token_name), "%s", matched->name);
			s.token_type = matched->type;
			s.created_at = now;
			s.last_seen = now;
			s.state = AG_SESS_FULL;
			if (ag_db_insert_session(core->db, &s) != 0)
				return AG_AUTH_ERR_INTERNAL;
			if (out_session)
				*out_session = s;
		}

		notify_policy(core, ip, mac, true);
		snprintf(details, sizeof(details), "token=%s ip=%s mac=%s", matched->name, ip, mac);
		ag_db_add_audit(core->db, "AUTH_FULL", matched->id, now, details);
		return AG_AUTH_OK_FULL;
	}

	return AG_AUTH_ERR_INVALID;
}

int ag_core_session_kick(struct ag_core *core, const char *session_id, const char *mac)
{
	struct ag_session sess[MAX_BATCH_SESS];
	int n = 0, i;
	uint64_t now = ag_time_now_utc();

	if (mac && mac[0]) {
		if (ag_db_end_sessions_for_mac(core->db, mac, sess, MAX_BATCH_SESS, &n) == 0) {
			for (i = 0; i < n; i++)
				notify_policy(core, sess[i].client_ip, sess[i].mac, false);
			if (n > 0)
				ag_db_add_audit(core->db, "SESSION_DISCONNECT", 0, now, mac);
			return 0;
		}
		return -1;
	}

	if (session_id && session_id[0]) {
		if (ag_db_list_active_sessions(core->db, sess, MAX_BATCH_SESS, &n) == 0) {
			for (i = 0; i < n; i++) {
				if (strcmp(sess[i].session_id, session_id) == 0) {
					ag_db_end_session(core->db, session_id);
					notify_policy(core, sess[i].client_ip, sess[i].mac, false);
					ag_db_add_audit(core->db, "SESSION_KICK", sess[i].token_id, now, sess[i].mac);
					return 0;
				}
			}
		}
		return -1;
	}

	return -1;
}

int ag_core_get_status(struct ag_core *core, struct ag_status *out)
{
	uint64_t last_utc = 0;

	memset(out, 0, sizeof(*out));
	if (ag_db_get_counts(core->db, out) != 0)
		return -1;
	ag_db_meta_get_u64(core->db, "last_known_utc", &last_utc);
	out->utc_now = ag_time_now_utc();
	out->last_known_utc = last_utc;
	out->time_synced = ag_time_is_synced();
	out->cfg = core->cfg;
	return 0;
}
