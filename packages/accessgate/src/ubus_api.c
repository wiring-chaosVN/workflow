#include "ubus_api.h"
#include "policy.h"
#include "time_sync.h"

#include <libubox/blobmsg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static struct ag_core *g_core = NULL;
static struct blob_buf b;

static const char *status_str(int s)
{
	switch (s) {
	case AG_STATUS_ACTIVE: return "ACTIVE";
	case AG_STATUS_EXPIRED: return "EXPIRED";
	case AG_STATUS_REVOKED: return "REVOKED";
	case AG_STATUS_DISABLED: return "DISABLED";
	default: return "UNKNOWN";
	}
}

static const char *type_str(int t)
{
	return t == AG_TOKEN_MASTER ? "MASTER" : "TEMPORARY";
}

static const char *state_str(int st)
{
	switch (st) {
	case AG_SESS_PREAUTH: return "PREAUTH";
	case AG_SESS_BASIC: return "BASIC";
	case AG_SESS_FULL: return "FULL";
	case AG_SESS_ENDED: return "ENDED";
	default: return "UNKNOWN";
	}
}

static const char *auth_err_str(enum ag_auth_result r)
{
	switch (r) {
	case AG_AUTH_OK_FULL: return "ok_full";
	case AG_AUTH_OK_BASIC: return "ok_basic";
	case AG_AUTH_ERR_INVALID: return "invalid_token";
	case AG_AUTH_ERR_EXPIRED: return "token_expired";
	case AG_AUTH_ERR_REVOKED: return "token_revoked";
	case AG_AUTH_ERR_DISABLED: return "token_disabled";
	case AG_AUTH_ERR_MAX_DEVICES: return "max_devices_reached";
	case AG_AUTH_ERR_TIME_UNSYNCED: return "ntp_time_unsynced";
	default: return "internal_error";
	}
}

static int rpc_status(struct ubus_context *ctx, struct ubus_object *obj,
                      struct ubus_request_data *req, const char *method,
                      struct blob_attr *msg)
{
	struct ag_status st;
	void *tbl;

	(void)obj; (void)method; (void)msg;
	if (ag_core_get_status(g_core, &st) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);
	blobmsg_add_u32(&b, "total_tokens", (uint32_t)st.total_tokens);
	blobmsg_add_u32(&b, "active_tokens", (uint32_t)st.active_tokens);
	blobmsg_add_u32(&b, "expired_tokens", (uint32_t)st.expired_tokens);
	blobmsg_add_u32(&b, "revoked_tokens", (uint32_t)st.revoked_tokens);
	blobmsg_add_u32(&b, "active_full_sessions", (uint32_t)st.active_full_sessions);
	blobmsg_add_u32(&b, "active_basic_sessions", (uint32_t)st.active_basic_sessions);
	blobmsg_add_u32(&b, "total_clients", (uint32_t)st.total_clients);
	blobmsg_add_u64(&b, "utc_now", st.utc_now);
	blobmsg_add_u64(&b, "last_known_utc", st.last_known_utc);
	blobmsg_add_u8(&b, "time_synced", st.time_synced);

	tbl = blobmsg_open_table(&b, "traffic");
	blobmsg_add_string(&b, "interface", st.cfg.interface);
	blobmsg_add_u32(&b, "basic_down_kbps", (uint32_t)st.cfg.basic_down_kbps);
	blobmsg_add_u32(&b, "basic_up_kbps", (uint32_t)st.cfg.basic_up_kbps);
	blobmsg_add_u32(&b, "full_down_kbps", (uint32_t)st.cfg.full_down_kbps);
	blobmsg_add_u32(&b, "full_up_kbps", (uint32_t)st.cfg.full_up_kbps);
	blobmsg_close_table(&b, tbl);

	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TOK_LIST_STATUS, _TOK_LIST_MAX };
static const struct blobmsg_policy tok_list_pol[_TOK_LIST_MAX] = {
	[TOK_LIST_STATUS] = { .name = "status", .type = BLOBMSG_TYPE_INT32 },
};

static int rpc_token_list(struct ubus_context *ctx, struct ubus_object *obj,
                          struct ubus_request_data *req, const char *method,
                          struct blob_attr *msg)
{
	struct blob_attr *tb[_TOK_LIST_MAX];
	struct ag_token toks[256];
	int filter = -1, count = 0, i;
	void *arr;

	(void)obj; (void)method;
	blobmsg_parse(tok_list_pol, _TOK_LIST_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[TOK_LIST_STATUS])
		filter = (int)blobmsg_get_u32(tb[TOK_LIST_STATUS]);

	if (ag_db_list_tokens(g_core->db, filter, toks, 256, &count) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);
	arr = blobmsg_open_array(&b, "tokens");
	for (i = 0; i < count; i++) {
		void *row = blobmsg_open_table(&b, NULL);
		blobmsg_add_u64(&b, "id", (uint64_t)toks[i].id);
		blobmsg_add_string(&b, "name", toks[i].name);
		blobmsg_add_string(&b, "type", type_str(toks[i].type));
		blobmsg_add_u32(&b, "type_code", (uint32_t)toks[i].type);
		blobmsg_add_u64(&b, "created_at", toks[i].created_at);
		blobmsg_add_u64(&b, "expires_at", toks[i].expires_at);
		blobmsg_add_string(&b, "status", status_str(toks[i].status));
		blobmsg_add_u32(&b, "status_code", (uint32_t)toks[i].status);
		blobmsg_add_u32(&b, "max_devices", (uint32_t)toks[i].max_devices);
		blobmsg_add_u32(&b, "active_sessions", (uint32_t)toks[i].active_sessions);
		blobmsg_close_table(&b, row);
	}
	blobmsg_close_array(&b, arr);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TC_NAME, TC_TYPE, TC_DUR, TC_MAXDEV, _TC_MAX };
static const struct blobmsg_policy tok_create_pol[_TC_MAX] = {
	[TC_NAME] = { .name = "name", .type = BLOBMSG_TYPE_STRING },
	[TC_TYPE] = { .name = "type", .type = BLOBMSG_TYPE_STRING },
	[TC_DUR] = { .name = "duration_sec", .type = BLOBMSG_TYPE_INT64 },
	[TC_MAXDEV] = { .name = "max_devices", .type = BLOBMSG_TYPE_INT32 },
};

static int rpc_token_create(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct blob_attr *tb[_TC_MAX];
	const char *name;
	const char *type_s = "TEMPORARY";
	uint64_t dur = 30ULL * 86400ULL;
	int max_dev = 1;
	int type = AG_TOKEN_TEMPORARY;
	int64_t id = 0;
	char code[32] = {0};
	struct ag_token tok;

	(void)obj; (void)method;
	blobmsg_parse(tok_create_pol, _TC_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TC_NAME])
		return UBUS_STATUS_INVALID_ARGUMENT;

	name = blobmsg_get_string(tb[TC_NAME]);
	if (tb[TC_TYPE]) {
		type_s = blobmsg_get_string(tb[TC_TYPE]);
		if (strcasecmp(type_s, "MASTER") == 0)
			type = AG_TOKEN_MASTER;
	}
	if (tb[TC_DUR])
		dur = (uint64_t)blobmsg_get_u64(tb[TC_DUR]);
	if (tb[TC_MAXDEV])
		max_dev = (int)blobmsg_get_u32(tb[TC_MAXDEV]);

	if (ag_core_token_create(g_core, name, type, dur, max_dev, &id, code, sizeof(code)) != 0)
		return UBUS_STATUS_INVALID_ARGUMENT;

	ag_db_get_token(g_core->db, id, &tok);
	blob_buf_init(&b, 0);
	blobmsg_add_u64(&b, "id", (uint64_t)id);
	blobmsg_add_string(&b, "code", code);
	blobmsg_add_string(&b, "name", tok.name);
	blobmsg_add_string(&b, "type", type_str(tok.type));
	blobmsg_add_u64(&b, "created_at", tok.created_at);
	blobmsg_add_u64(&b, "expires_at", tok.expires_at);
	blobmsg_add_string(&b, "status", status_str(tok.status));
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TR_ID, TR_NAME, _TR_MAX };
static const struct blobmsg_policy tok_rename_pol[_TR_MAX] = {
	[TR_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT64 },
	[TR_NAME] = { .name = "name", .type = BLOBMSG_TYPE_STRING },
};

static int rpc_token_rename(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct blob_attr *tb[_TR_MAX];

	(void)obj; (void)method;
	blobmsg_parse(tok_rename_pol, _TR_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TR_ID] || !tb[TR_NAME])
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (ag_core_token_rename(g_core, (int64_t)blobmsg_get_u64(tb[TR_ID]), blobmsg_get_string(tb[TR_NAME])) != 0)
		return UBUS_STATUS_NOT_FOUND;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TE_ID, TE_ADD, TE_ABS, _TE_MAX };
static const struct blobmsg_policy tok_extend_pol[_TE_MAX] = {
	[TE_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT64 },
	[TE_ADD] = { .name = "add_seconds", .type = BLOBMSG_TYPE_INT64 },
	[TE_ABS] = { .name = "expires_at", .type = BLOBMSG_TYPE_INT64 },
};

static int rpc_token_extend(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct blob_attr *tb[_TE_MAX];
	int64_t id;
	int rc;

	(void)obj; (void)method;
	blobmsg_parse(tok_extend_pol, _TE_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TE_ID] || (!tb[TE_ADD] && !tb[TE_ABS]))
		return UBUS_STATUS_INVALID_ARGUMENT;

	id = (int64_t)blobmsg_get_u64(tb[TE_ID]);
	if (tb[TE_ABS])
		rc = ag_core_token_extend(g_core, id, (uint64_t)blobmsg_get_u64(tb[TE_ABS]), false);
	else
		rc = ag_core_token_extend(g_core, id, (uint64_t)blobmsg_get_u64(tb[TE_ADD]), true);

	if (rc != 0)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TID_ID, _TID_MAX };
static const struct blobmsg_policy tok_id_pol[_TID_MAX] = {
	[TID_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT64 },
};

static int rpc_token_revoke(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct blob_attr *tb[_TID_MAX];

	(void)obj; (void)method;
	blobmsg_parse(tok_id_pol, _TID_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TID_ID])
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (ag_core_token_revoke(g_core, (int64_t)blobmsg_get_u64(tb[TID_ID])) != 0)
		return UBUS_STATUS_NOT_FOUND;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { TDIS_ID, TDIS_FLAG, _TDIS_MAX };
static const struct blobmsg_policy tok_dis_pol[_TDIS_MAX] = {
	[TDIS_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT64 },
	[TDIS_FLAG] = { .name = "disabled", .type = BLOBMSG_TYPE_BOOL },
};

static int rpc_token_disable(struct ubus_context *ctx, struct ubus_object *obj,
                             struct ubus_request_data *req, const char *method,
                             struct blob_attr *msg)
{
	struct blob_attr *tb[_TDIS_MAX];
	bool dis = true;

	(void)obj; (void)method;
	blobmsg_parse(tok_dis_pol, _TDIS_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TDIS_ID])
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (tb[TDIS_FLAG])
		dis = blobmsg_get_bool(tb[TDIS_FLAG]);
	if (ag_core_token_disable(g_core, (int64_t)blobmsg_get_u64(tb[TDIS_ID]), dis) != 0)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_token_regenerate(struct ubus_context *ctx, struct ubus_object *obj,
                                struct ubus_request_data *req, const char *method,
                                struct blob_attr *msg)
{
	struct blob_attr *tb[_TID_MAX];
	char code[32] = {0};

	(void)obj; (void)method;
	blobmsg_parse(tok_id_pol, _TID_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[TID_ID])
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (ag_core_token_regenerate(g_core, (int64_t)blobmsg_get_u64(tb[TID_ID]), code, sizeof(code)) != 0)
		return UBUS_STATUS_INVALID_ARGUMENT;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	blobmsg_add_string(&b, "code", code);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_session_list(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct ag_session sess[256];
	int count = 0, i;
	void *arr;

	(void)obj; (void)method; (void)msg;
	if (ag_db_list_active_sessions(g_core->db, sess, 256, &count) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);
	arr = blobmsg_open_array(&b, "sessions");
	for (i = 0; i < count; i++) {
		void *row = blobmsg_open_table(&b, NULL);
		blobmsg_add_string(&b, "session_id", sess[i].session_id);
		blobmsg_add_u64(&b, "token_id", (uint64_t)sess[i].token_id);
		blobmsg_add_string(&b, "token_name", sess[i].token_name);
		blobmsg_add_string(&b, "mac", sess[i].mac);
		blobmsg_add_string(&b, "hostname", sess[i].hostname);
		blobmsg_add_string(&b, "client_ip", sess[i].client_ip);
		blobmsg_add_u64(&b, "created_at", sess[i].created_at);
		blobmsg_add_u64(&b, "last_seen", sess[i].last_seen);
		blobmsg_add_string(&b, "state", state_str(sess[i].state));
		blobmsg_close_table(&b, row);
	}
	blobmsg_close_array(&b, arr);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { SK_SID, SK_MAC, _SK_MAX };
static const struct blobmsg_policy sess_kick_pol[_SK_MAX] = {
	[SK_SID] = { .name = "session_id", .type = BLOBMSG_TYPE_STRING },
	[SK_MAC] = { .name = "mac", .type = BLOBMSG_TYPE_STRING },
};

static int rpc_session_kick(struct ubus_context *ctx, struct ubus_object *obj,
                            struct ubus_request_data *req, const char *method,
                            struct blob_attr *msg)
{
	struct blob_attr *tb[_SK_MAX];
	const char *sid = NULL, *mac = NULL;

	(void)obj; (void)method;
	blobmsg_parse(sess_kick_pol, _SK_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[SK_SID]) sid = blobmsg_get_string(tb[SK_SID]);
	if (tb[SK_MAC]) mac = blobmsg_get_string(tb[SK_MAC]);
	if ((!sid || !sid[0]) && (!mac || !mac[0]))
		return UBUS_STATUS_INVALID_ARGUMENT;

	ag_core_session_kick(g_core, sid, mac);
	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_client_list(struct ubus_context *ctx, struct ubus_object *obj,
                           struct ubus_request_data *req, const char *method,
                           struct blob_attr *msg)
{
	struct ag_client cls[256];
	int count = 0, i;
	void *arr;

	(void)obj; (void)method; (void)msg;
	if (ag_db_list_clients(g_core->db, cls, 256, &count) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);
	arr = blobmsg_open_array(&b, "clients");
	for (i = 0; i < count; i++) {
		void *row = blobmsg_open_table(&b, NULL);
		blobmsg_add_u64(&b, "client_id", (uint64_t)cls[i].client_id);
		blobmsg_add_string(&b, "mac", cls[i].mac);
		blobmsg_add_string(&b, "hostname", cls[i].hostname);
		blobmsg_add_string(&b, "client_ip", cls[i].client_ip);
		blobmsg_add_string(&b, "state", state_str(cls[i].state));
		blobmsg_add_string(&b, "token_name", cls[i].token_name);
		blobmsg_add_u64(&b, "last_seen", cls[i].last_seen);
		blobmsg_close_table(&b, row);
	}
	blobmsg_close_array(&b, arr);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { AV_MODE, AV_TOK, AV_MAC, AV_IP, AV_HOST, _AV_MAX };
static const struct blobmsg_policy auth_ver_pol[_AV_MAX] = {
	[AV_MODE] = { .name = "mode", .type = BLOBMSG_TYPE_STRING },
	[AV_TOK] = { .name = "token", .type = BLOBMSG_TYPE_STRING },
	[AV_MAC] = { .name = "mac", .type = BLOBMSG_TYPE_STRING },
	[AV_IP] = { .name = "ip", .type = BLOBMSG_TYPE_STRING },
	[AV_HOST] = { .name = "hostname", .type = BLOBMSG_TYPE_STRING },
};

static int rpc_auth_verify(struct ubus_context *ctx, struct ubus_object *obj,
                           struct ubus_request_data *req, const char *method,
                           struct blob_attr *msg)
{
	struct blob_attr *tb[_AV_MAX];
	const char *mode, *tok = "", *mac, *ip, *host = "";
	struct ag_session sess;
	enum ag_auth_result res;
	bool allow;
	int down_kbps, up_kbps;

	(void)obj; (void)method;
	blobmsg_parse(auth_ver_pol, _AV_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[AV_MODE] || !tb[AV_MAC] || !tb[AV_IP])
		return UBUS_STATUS_INVALID_ARGUMENT;

	mode = blobmsg_get_string(tb[AV_MODE]);
	mac = blobmsg_get_string(tb[AV_MAC]);
	ip = blobmsg_get_string(tb[AV_IP]);
	if (tb[AV_TOK]) tok = blobmsg_get_string(tb[AV_TOK]);
	if (tb[AV_HOST]) host = blobmsg_get_string(tb[AV_HOST]);

	memset(&sess, 0, sizeof(sess));
	res = ag_core_auth_verify(g_core, mode, tok, mac, ip, host, &sess);
	allow = (res == AG_AUTH_OK_FULL || res == AG_AUTH_OK_BASIC);
	down_kbps = (res == AG_AUTH_OK_FULL) ? g_core->cfg.full_down_kbps : g_core->cfg.basic_down_kbps;
	up_kbps = (res == AG_AUTH_OK_FULL) ? g_core->cfg.full_up_kbps : g_core->cfg.basic_up_kbps;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "allowed", allow);
	blobmsg_add_string(&b, "policy", res == AG_AUTH_OK_FULL ? "FULL" : "BASIC");
	blobmsg_add_string(&b, "reason", auth_err_str(res));
	blobmsg_add_u32(&b, "down_kbps", (uint32_t)down_kbps);
	blobmsg_add_u32(&b, "up_kbps", (uint32_t)up_kbps);
	blobmsg_add_u32(&b, "session_timeout_min", (uint32_t)g_core->cfg.session_timeout_min);
	if (allow) {
		blobmsg_add_string(&b, "session_id", sess.session_id);
		blobmsg_add_string(&b, "token_name", sess.token_name);
	}
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

enum { AU_LIM, AU_OFF, _AU_MAX };
static const struct blobmsg_policy audit_pol[_AU_MAX] = {
	[AU_LIM] = { .name = "limit", .type = BLOBMSG_TYPE_INT32 },
	[AU_OFF] = { .name = "offset", .type = BLOBMSG_TYPE_INT32 },
};

static int rpc_audit_list(struct ubus_context *ctx, struct ubus_object *obj,
                          struct ubus_request_data *req, const char *method,
                          struct blob_attr *msg)
{
	struct blob_attr *tb[_AU_MAX];
	struct ag_audit_entry entries[200];
	int limit = 100, offset = 0, count = 0, i;
	void *arr;

	(void)obj; (void)method;
	blobmsg_parse(audit_pol, _AU_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[AU_LIM]) {
		limit = (int)blobmsg_get_u32(tb[AU_LIM]);
		if (limit < 1 || limit > 200) limit = 100;
	}
	if (tb[AU_OFF])
		offset = (int)blobmsg_get_u32(tb[AU_OFF]);

	if (ag_db_list_audit(g_core->db, limit, offset, entries, &count) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;

	blob_buf_init(&b, 0);
	arr = blobmsg_open_array(&b, "audit_logs");
	for (i = 0; i < count; i++) {
		void *row = blobmsg_open_table(&b, NULL);
		blobmsg_add_u64(&b, "id", (uint64_t)entries[i].id);
		blobmsg_add_string(&b, "event", entries[i].event);
		blobmsg_add_u64(&b, "target_id", (uint64_t)entries[i].target_id);
		blobmsg_add_u64(&b, "timestamp", entries[i].timestamp);
		blobmsg_add_string(&b, "details", entries[i].details);
		blobmsg_close_table(&b, row);
	}
	blobmsg_close_array(&b, arr);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_time_status(struct ubus_context *ctx, struct ubus_object *obj,
                           struct ubus_request_data *req, const char *method,
                           struct blob_attr *msg)
{
	uint64_t last_utc = 0;

	(void)obj; (void)method; (void)msg;
	ag_db_meta_get_u64(g_core->db, "last_known_utc", &last_utc);
	blob_buf_init(&b, 0);
	blobmsg_add_u64(&b, "utc_now", ag_time_now_utc());
	blobmsg_add_u64(&b, "last_known_utc", last_utc);
	blobmsg_add_u8(&b, "time_synced", ag_time_is_synced());
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_time_synced(struct ubus_context *ctx, struct ubus_object *obj,
                           struct ubus_request_data *req, const char *method,
                           struct blob_attr *msg)
{
	(void)obj; (void)method; (void)msg;
	ag_time_set_ntp_synced(true);
	ag_core_sweep(g_core);
	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "time_synced", ag_time_is_synced());
	blobmsg_add_u64(&b, "utc_now", ag_time_now_utc());
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int rpc_policy_reload(struct ubus_context *ctx, struct ubus_object *obj,
                             struct ubus_request_data *req, const char *method,
                             struct blob_attr *msg)
{
	(void)obj; (void)method; (void)msg;
	ag_policy_load_uci(&g_core->cfg);
	ag_policy_init_tc_nft(&g_core->cfg);
	ag_db_add_audit(g_core->db, "POLICY_RELOAD", 0, ag_time_now_utc(), "Reloaded UCI traffic/accessgate config");
	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", 1);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static const struct ubus_method ag_methods[] = {
	UBUS_METHOD_NOARG("status", rpc_status),
	UBUS_METHOD("token_list", rpc_token_list, tok_list_pol),
	UBUS_METHOD("token_create", rpc_token_create, tok_create_pol),
	UBUS_METHOD("token_rename", rpc_token_rename, tok_rename_pol),
	UBUS_METHOD("token_extend", rpc_token_extend, tok_extend_pol),
	UBUS_METHOD("token_revoke", rpc_token_revoke, tok_id_pol),
	UBUS_METHOD("token_disable", rpc_token_disable, tok_dis_pol),
	UBUS_METHOD("token_regenerate", rpc_token_regenerate, tok_id_pol),
	UBUS_METHOD_NOARG("session_list", rpc_session_list),
	UBUS_METHOD("session_kick", rpc_session_kick, sess_kick_pol),
	UBUS_METHOD("session_disconnect", rpc_session_kick, sess_kick_pol),
	UBUS_METHOD_NOARG("client_list", rpc_client_list),
	UBUS_METHOD("auth_verify", rpc_auth_verify, auth_ver_pol),
	UBUS_METHOD("audit_list", rpc_audit_list, audit_pol),
	UBUS_METHOD_NOARG("time_status", rpc_time_status),
	UBUS_METHOD_NOARG("time_synced", rpc_time_synced),
	UBUS_METHOD_NOARG("policy_reload", rpc_policy_reload),
};

static struct ubus_object_type ag_obj_type = UBUS_OBJECT_TYPE("accessgate", ag_methods);

static struct ubus_object ag_obj = {
	.name = "accessgate",
	.type = &ag_obj_type,
	.methods = ag_methods,
	.n_methods = ARRAY_SIZE(ag_methods),
};

int ag_ubus_init(struct ubus_context *ctx, struct ag_core *core)
{
	g_core = core;
	return ubus_add_object(ctx, &ag_obj);
}

void ag_ubus_cleanup(void)
{
	blob_buf_free(&b);
}
