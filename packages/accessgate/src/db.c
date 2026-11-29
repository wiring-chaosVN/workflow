#include "db.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *SCHEMA_SQL =
	"PRAGMA foreign_keys = ON;"
	"PRAGMA journal_mode = WAL;"
	"PRAGMA synchronous = NORMAL;"
	"CREATE TABLE IF NOT EXISTS meta ("
	"  key TEXT PRIMARY KEY,"
	"  value TEXT NOT NULL"
	");"
	"CREATE TABLE IF NOT EXISTS tokens ("
	"  id INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  name TEXT NOT NULL,"
	"  code_hash TEXT NOT NULL UNIQUE,"
	"  type INTEGER NOT NULL,"
	"  created_at INTEGER NOT NULL,"
	"  expires_at INTEGER NOT NULL,"
	"  status INTEGER NOT NULL,"
	"  max_devices INTEGER NOT NULL DEFAULT 1"
	");"
	"CREATE TABLE IF NOT EXISTS clients ("
	"  client_id INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  mac TEXT NOT NULL UNIQUE,"
	"  hostname TEXT NOT NULL DEFAULT ''"
	");"
	"CREATE TABLE IF NOT EXISTS sessions ("
	"  session_id TEXT PRIMARY KEY,"
	"  token_id INTEGER,"
	"  client_id INTEGER NOT NULL,"
	"  client_ip TEXT NOT NULL,"
	"  created_at INTEGER NOT NULL,"
	"  last_seen INTEGER NOT NULL,"
	"  state INTEGER NOT NULL,"
	"  FOREIGN KEY(token_id) REFERENCES tokens(id),"
	"  FOREIGN KEY(client_id) REFERENCES clients(client_id)"
	");"
	"CREATE TABLE IF NOT EXISTS audit_logs ("
	"  id INTEGER PRIMARY KEY AUTOINCREMENT,"
	"  event TEXT NOT NULL,"
	"  target_id INTEGER NOT NULL DEFAULT 0,"
	"  timestamp INTEGER NOT NULL,"
	"  details TEXT NOT NULL DEFAULT ''"
	");"
	"CREATE INDEX IF NOT EXISTS idx_sessions_token_state ON sessions(token_id, state);"
	"CREATE INDEX IF NOT EXISTS idx_sessions_client_state ON sessions(client_id, state);"
	"CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);";

static void safe_copy(char *dst, size_t dst_sz, const unsigned char *src)
{
	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	snprintf(dst, dst_sz, "%s", (const char *)src);
}

int ag_db_open(struct ag_db *db, const char *path)
{
	char *errmsg = NULL;
	int rc;

	if (!db || !path)
		return -1;
	db->conn = NULL;

	rc = sqlite3_open(path, &db->conn);
	if (rc != SQLITE_OK) {
		if (db->conn) {
			sqlite3_close(db->conn);
			db->conn = NULL;
		}
		return -1;
	}

	sqlite3_busy_timeout(db->conn, 3000);
	rc = sqlite3_exec(db->conn, SCHEMA_SQL, NULL, NULL, &errmsg);
	if (rc != SQLITE_OK) {
		if (errmsg)
			sqlite3_free(errmsg);
		sqlite3_close(db->conn);
		db->conn = NULL;
		return -1;
	}
	return 0;
}

void ag_db_close(struct ag_db *db)
{
	if (db && db->conn) {
		sqlite3_close(db->conn);
		db->conn = NULL;
	}
}

int ag_db_meta_get_u64(struct ag_db *db, const char *key, uint64_t *val)
{
	sqlite3_stmt *st = NULL;
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn, "SELECT value FROM meta WHERE key = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	if (sqlite3_step(st) == SQLITE_ROW) {
		const char *txt = (const char *)sqlite3_column_text(st, 0);
		if (txt) {
			*val = strtoull(txt, NULL, 10);
			rc = 0;
		}
	}
	sqlite3_finalize(st);
	return rc;
}

int ag_db_meta_set_u64(struct ag_db *db, const char *key, uint64_t val)
{
	sqlite3_stmt *st = NULL;
	char buf[32];
	int rc;

	snprintf(buf, sizeof(buf), "%llu", (unsigned long long)val);
	if (sqlite3_prepare_v2(db->conn,
	    "INSERT INTO meta(key, value) VALUES(?, ?) "
	    "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 2, buf, -1, SQLITE_TRANSIENT);
	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_insert_token(struct ag_db *db, const struct ag_token *tok, int64_t *out_id)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn,
	    "INSERT INTO tokens(name, code_hash, type, created_at, expires_at, status, max_devices) "
	    "VALUES(?, ?, ?, ?, ?, ?, ?);",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(st, 1, tok->name, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 2, tok->code_hash, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int(st, 3, tok->type);
	sqlite3_bind_int64(st, 4, (sqlite3_int64)tok->created_at);
	sqlite3_bind_int64(st, 5, (sqlite3_int64)tok->expires_at);
	sqlite3_bind_int(st, 6, tok->status);
	sqlite3_bind_int(st, 7, tok->max_devices);

	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	if (rc == 0 && out_id)
		*out_id = sqlite3_last_insert_rowid(db->conn);
	sqlite3_finalize(st);
	return rc;
}

int ag_db_get_token(struct ag_db *db, int64_t id, struct ag_token *out)
{
	sqlite3_stmt *st = NULL;
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT t.id, t.name, t.code_hash, t.type, t.created_at, t.expires_at, t.status, t.max_devices, "
	    "(SELECT COUNT(*) FROM sessions s WHERE s.token_id = t.id AND s.state = 2) "
	    "FROM tokens t WHERE t.id = ?;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_int64(st, 1, id);
	if (sqlite3_step(st) == SQLITE_ROW) {
		memset(out, 0, sizeof(*out));
		out->id = sqlite3_column_int64(st, 0);
		safe_copy(out->name, sizeof(out->name), sqlite3_column_text(st, 1));
		safe_copy(out->code_hash, sizeof(out->code_hash), sqlite3_column_text(st, 2));
		out->type = sqlite3_column_int(st, 3);
		out->created_at = (uint64_t)sqlite3_column_int64(st, 4);
		out->expires_at = (uint64_t)sqlite3_column_int64(st, 5);
		out->status = sqlite3_column_int(st, 6);
		out->max_devices = sqlite3_column_int(st, 7);
		out->active_sessions = sqlite3_column_int(st, 8);
		rc = 0;
	}
	sqlite3_finalize(st);
	return rc;
}

int ag_db_update_token_name(struct ag_db *db, int64_t id, const char *name)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn, "UPDATE tokens SET name = ? WHERE id = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 2, id);
	rc = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db->conn) > 0) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_update_token_expiry(struct ag_db *db, int64_t id, uint64_t expires_at, int status)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn, "UPDATE tokens SET expires_at = ?, status = ? WHERE id = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, (sqlite3_int64)expires_at);
	sqlite3_bind_int(st, 2, status);
	sqlite3_bind_int64(st, 3, id);
	rc = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db->conn) > 0) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_update_token_status(struct ag_db *db, int64_t id, int status)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn, "UPDATE tokens SET status = ? WHERE id = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int(st, 1, status);
	sqlite3_bind_int64(st, 2, id);
	rc = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db->conn) > 0) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_update_token_hash(struct ag_db *db, int64_t id, const char *code_hash)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn, "UPDATE tokens SET code_hash = ? WHERE id = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, code_hash, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 2, id);
	rc = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db->conn) > 0) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_list_tokens(struct ag_db *db, int status_filter, struct ag_token *out, int max_out, int *count)
{
	sqlite3_stmt *st = NULL;
	const char *sql;
	int n = 0;

	if (status_filter >= 0) {
		sql = "SELECT t.id, t.name, t.code_hash, t.type, t.created_at, t.expires_at, t.status, t.max_devices, "
		      "(SELECT COUNT(*) FROM sessions s WHERE s.token_id = t.id AND s.state = 2) "
		      "FROM tokens t WHERE t.status = ? ORDER BY t.id DESC LIMIT ?;";
	} else {
		sql = "SELECT t.id, t.name, t.code_hash, t.type, t.created_at, t.expires_at, t.status, t.max_devices, "
		      "(SELECT COUNT(*) FROM sessions s WHERE s.token_id = t.id AND s.state = 2) "
		      "FROM tokens t ORDER BY t.id DESC LIMIT ?;";
	}

	if (sqlite3_prepare_v2(db->conn, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;

	if (status_filter >= 0) {
		sqlite3_bind_int(st, 1, status_filter);
		sqlite3_bind_int(st, 2, max_out);
	} else {
		sqlite3_bind_int(st, 1, max_out);
	}

	while (n < max_out && sqlite3_step(st) == SQLITE_ROW) {
		struct ag_token *t = &out[n++];
		memset(t, 0, sizeof(*t));
		t->id = sqlite3_column_int64(st, 0);
		safe_copy(t->name, sizeof(t->name), sqlite3_column_text(st, 1));
		safe_copy(t->code_hash, sizeof(t->code_hash), sqlite3_column_text(st, 2));
		t->type = sqlite3_column_int(st, 3);
		t->created_at = (uint64_t)sqlite3_column_int64(st, 4);
		t->expires_at = (uint64_t)sqlite3_column_int64(st, 5);
		t->status = sqlite3_column_int(st, 6);
		t->max_devices = sqlite3_column_int(st, 7);
		t->active_sessions = sqlite3_column_int(st, 8);
	}
	*count = n;
	sqlite3_finalize(st);
	return 0;
}

int ag_db_upsert_client(struct ag_db *db, const char *mac, const char *hostname, int64_t *out_client_id)
{
	sqlite3_stmt *st = NULL;
	const char *hn = hostname ? hostname : "";
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn,
	    "INSERT INTO clients(mac, hostname) VALUES(?, ?) "
	    "ON CONFLICT(mac) DO UPDATE SET hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE clients.hostname END;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 2, hn, -1, SQLITE_TRANSIENT);
	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	sqlite3_finalize(st);
	if (rc != 0)
		return -1;

	if (sqlite3_prepare_v2(db->conn, "SELECT client_id FROM clients WHERE mac = ?;", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
	rc = -1;
	if (sqlite3_step(st) == SQLITE_ROW) {
		*out_client_id = sqlite3_column_int64(st, 0);
		rc = 0;
	}
	sqlite3_finalize(st);
	return rc;
}

int ag_db_list_clients(struct ag_db *db, struct ag_client *out, int max_out, int *count)
{
	sqlite3_stmt *st = NULL;
	int n = 0;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT c.client_id, c.mac, c.hostname, "
	    "COALESCE(s.client_ip, ''), COALESCE(s.state, 0), COALESCE(t.name, ''), COALESCE(s.last_seen, 0) "
	    "FROM clients c "
	    "LEFT JOIN sessions s ON s.client_id = c.client_id AND s.state IN (1, 2) "
	    "LEFT JOIN tokens t ON t.id = s.token_id "
	    "ORDER BY c.client_id DESC LIMIT ?;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_int(st, 1, max_out);
	while (n < max_out && sqlite3_step(st) == SQLITE_ROW) {
		struct ag_client *c = &out[n++];
		memset(c, 0, sizeof(*c));
		c->client_id = sqlite3_column_int64(st, 0);
		safe_copy(c->mac, sizeof(c->mac), sqlite3_column_text(st, 1));
		safe_copy(c->hostname, sizeof(c->hostname), sqlite3_column_text(st, 2));
		safe_copy(c->client_ip, sizeof(c->client_ip), sqlite3_column_text(st, 3));
		c->state = sqlite3_column_int(st, 4);
		safe_copy(c->token_name, sizeof(c->token_name), sqlite3_column_text(st, 5));
		c->last_seen = (uint64_t)sqlite3_column_int64(st, 6);
	}
	*count = n;
	sqlite3_finalize(st);
	return 0;
}

int ag_db_count_active_full_sessions_for_token(struct ag_db *db, int64_t token_id, int *count)
{
	sqlite3_stmt *st = NULL;
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT COUNT(*) FROM sessions WHERE token_id = ? AND state = 2;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, token_id);
	if (sqlite3_step(st) == SQLITE_ROW) {
		*count = sqlite3_column_int(st, 0);
		rc = 0;
	}
	sqlite3_finalize(st);
	return rc;
}

int ag_db_find_active_client_session(struct ag_db *db, int64_t client_id, struct ag_session *out)
{
	sqlite3_stmt *st = NULL;
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT s.session_id, COALESCE(s.token_id, 0), s.client_id, c.mac, c.hostname, "
	    "s.client_ip, COALESCE(t.name, ''), COALESCE(t.type, 0), s.created_at, s.last_seen, s.state "
	    "FROM sessions s "
	    "JOIN clients c ON c.client_id = s.client_id "
	    "LEFT JOIN tokens t ON t.id = s.token_id "
	    "WHERE s.client_id = ? AND s.state IN (1, 2) ORDER BY s.last_seen DESC LIMIT 1;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_int64(st, 1, client_id);
	if (sqlite3_step(st) == SQLITE_ROW) {
		memset(out, 0, sizeof(*out));
		safe_copy(out->session_id, sizeof(out->session_id), sqlite3_column_text(st, 0));
		out->token_id = sqlite3_column_int64(st, 1);
		out->client_id = sqlite3_column_int64(st, 2);
		safe_copy(out->mac, sizeof(out->mac), sqlite3_column_text(st, 3));
		safe_copy(out->hostname, sizeof(out->hostname), sqlite3_column_text(st, 4));
		safe_copy(out->client_ip, sizeof(out->client_ip), sqlite3_column_text(st, 5));
		safe_copy(out->token_name, sizeof(out->token_name), sqlite3_column_text(st, 6));
		out->token_type = sqlite3_column_int(st, 7);
		out->created_at = (uint64_t)sqlite3_column_int64(st, 8);
		out->last_seen = (uint64_t)sqlite3_column_int64(st, 9);
		out->state = sqlite3_column_int(st, 10);
		rc = 0;
	}
	sqlite3_finalize(st);
	return rc;
}

int ag_db_insert_session(struct ag_db *db, const struct ag_session *sess)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn,
	    "INSERT INTO sessions(session_id, token_id, client_id, client_ip, created_at, last_seen, state) "
	    "VALUES(?, ?, ?, ?, ?, ?, ?);",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(st, 1, sess->session_id, -1, SQLITE_TRANSIENT);
	if (sess->token_id > 0)
		sqlite3_bind_int64(st, 2, sess->token_id);
	else
		sqlite3_bind_null(st, 2);
	sqlite3_bind_int64(st, 3, sess->client_id);
	sqlite3_bind_text(st, 4, sess->client_ip, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 5, (sqlite3_int64)sess->created_at);
	sqlite3_bind_int64(st, 6, (sqlite3_int64)sess->last_seen);
	sqlite3_bind_int(st, 7, sess->state);

	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_touch_session(struct ag_db *db, const char *session_id, const char *client_ip, uint64_t last_seen, int state)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn,
	    "UPDATE sessions SET client_ip = ?, last_seen = ?, state = ? WHERE session_id = ?;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(st, 1, client_ip, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 2, (sqlite3_int64)last_seen);
	sqlite3_bind_int(st, 3, state);
	sqlite3_bind_text(st, 4, session_id, -1, SQLITE_TRANSIENT);
	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_end_session(struct ag_db *db, const char *session_id)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn,
	    "UPDATE sessions SET state = 3 WHERE session_id = ? AND state != 3;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, session_id, -1, SQLITE_TRANSIENT);
	rc = (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db->conn) > 0) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

static int collect_and_end_sessions(struct ag_db *db, const char *select_sql, const char *update_sql,
    int64_t id_param, const char *str_param, struct ag_session *ended_out, int max_out, int *ended_count)
{
	sqlite3_stmt *st = NULL;
	int n = 0;

	if (sqlite3_prepare_v2(db->conn, select_sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	if (str_param)
		sqlite3_bind_text(st, 1, str_param, -1, SQLITE_TRANSIENT);
	else
		sqlite3_bind_int64(st, 1, id_param);

	while (n < max_out && sqlite3_step(st) == SQLITE_ROW) {
		struct ag_session *s = &ended_out[n++];
		memset(s, 0, sizeof(*s));
		safe_copy(s->session_id, sizeof(s->session_id), sqlite3_column_text(st, 0));
		s->token_id = sqlite3_column_int64(st, 1);
		s->client_id = sqlite3_column_int64(st, 2);
		safe_copy(s->mac, sizeof(s->mac), sqlite3_column_text(st, 3));
		safe_copy(s->client_ip, sizeof(s->client_ip), sqlite3_column_text(st, 4));
		s->state = sqlite3_column_int(st, 5);
	}
	sqlite3_finalize(st);
	if (ended_count)
		*ended_count = n;

	if (sqlite3_prepare_v2(db->conn, update_sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	if (str_param)
		sqlite3_bind_text(st, 1, str_param, -1, SQLITE_TRANSIENT);
	else
		sqlite3_bind_int64(st, 1, id_param);
	sqlite3_step(st);
	sqlite3_finalize(st);
	return 0;
}

int ag_db_end_sessions_for_token(struct ag_db *db, int64_t token_id, struct ag_session *ended_out, int max_out, int *ended_count)
{
	return collect_and_end_sessions(
		db,
		"SELECT s.session_id, COALESCE(s.token_id, 0), s.client_id, c.mac, s.client_ip, s.state "
		"FROM sessions s JOIN clients c ON c.client_id = s.client_id "
		"WHERE s.token_id = ? AND s.state IN (1, 2);",
		"UPDATE sessions SET state = 3 WHERE token_id = ? AND state IN (1, 2);",
		token_id, NULL, ended_out, max_out, ended_count);
}

int ag_db_end_sessions_for_mac(struct ag_db *db, const char *mac, struct ag_session *ended_out, int max_out, int *ended_count)
{
	return collect_and_end_sessions(
		db,
		"SELECT s.session_id, COALESCE(s.token_id, 0), s.client_id, c.mac, s.client_ip, s.state "
		"FROM sessions s JOIN clients c ON c.client_id = s.client_id "
		"WHERE LOWER(c.mac) = LOWER(?) AND s.state IN (1, 2);",
		"UPDATE sessions SET state = 3 WHERE state IN (1, 2) AND client_id IN "
		"(SELECT client_id FROM clients WHERE LOWER(mac) = LOWER(?));",
		0, mac, ended_out, max_out, ended_count);
}

int ag_db_list_active_sessions(struct ag_db *db, struct ag_session *out, int max_out, int *count)
{
	sqlite3_stmt *st = NULL;
	int n = 0;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT s.session_id, COALESCE(s.token_id, 0), s.client_id, c.mac, c.hostname, "
	    "s.client_ip, COALESCE(t.name, ''), COALESCE(t.type, 0), s.created_at, s.last_seen, s.state "
	    "FROM sessions s "
	    "JOIN clients c ON c.client_id = s.client_id "
	    "LEFT JOIN tokens t ON t.id = s.token_id "
	    "WHERE s.state IN (1, 2) ORDER BY s.created_at DESC LIMIT ?;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_int(st, 1, max_out);
	while (n < max_out && sqlite3_step(st) == SQLITE_ROW) {
		struct ag_session *s = &out[n++];
		memset(s, 0, sizeof(*s));
		safe_copy(s->session_id, sizeof(s->session_id), sqlite3_column_text(st, 0));
		s->token_id = sqlite3_column_int64(st, 1);
		s->client_id = sqlite3_column_int64(st, 2);
		safe_copy(s->mac, sizeof(s->mac), sqlite3_column_text(st, 3));
		safe_copy(s->hostname, sizeof(s->hostname), sqlite3_column_text(st, 4));
		safe_copy(s->client_ip, sizeof(s->client_ip), sqlite3_column_text(st, 5));
		safe_copy(s->token_name, sizeof(s->token_name), sqlite3_column_text(st, 6));
		s->token_type = sqlite3_column_int(st, 7);
		s->created_at = (uint64_t)sqlite3_column_int64(st, 8);
		s->last_seen = (uint64_t)sqlite3_column_int64(st, 9);
		s->state = sqlite3_column_int(st, 10);
	}
	*count = n;
	sqlite3_finalize(st);
	return 0;
}

int ag_db_add_audit(struct ag_db *db, const char *event, int64_t target_id, uint64_t ts, const char *details)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db->conn,
	    "INSERT INTO audit_logs(event, target_id, timestamp, details) VALUES(?, ?, ?, ?);",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(st, 1, event, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 2, target_id);
	sqlite3_bind_int64(st, 3, (sqlite3_int64)ts);
	sqlite3_bind_text(st, 4, details ? details : "", -1, SQLITE_TRANSIENT);
	rc = (sqlite3_step(st) == SQLITE_DONE) ? 0 : -1;
	sqlite3_finalize(st);
	return rc;
}

int ag_db_list_audit(struct ag_db *db, int limit, int offset, struct ag_audit_entry *out, int *count)
{
	sqlite3_stmt *st = NULL;
	int n = 0;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT id, event, target_id, timestamp, details FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?;",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_int(st, 1, limit);
	sqlite3_bind_int(st, 2, offset);
	while (n < limit && sqlite3_step(st) == SQLITE_ROW) {
		struct ag_audit_entry *a = &out[n++];
		memset(a, 0, sizeof(*a));
		a->id = sqlite3_column_int64(st, 0);
		safe_copy(a->event, sizeof(a->event), sqlite3_column_text(st, 1));
		a->target_id = sqlite3_column_int64(st, 2);
		a->timestamp = (uint64_t)sqlite3_column_int64(st, 3);
		safe_copy(a->details, sizeof(a->details), sqlite3_column_text(st, 4));
	}
	*count = n;
	sqlite3_finalize(st);
	return 0;
}

int ag_db_get_counts(struct ag_db *db, struct ag_status *st_out)
{
	sqlite3_stmt *st = NULL;
	int rc = -1;

	if (sqlite3_prepare_v2(db->conn,
	    "SELECT "
	    "(SELECT COUNT(*) FROM tokens),"
	    "(SELECT COUNT(*) FROM tokens WHERE status = 0),"
	    "(SELECT COUNT(*) FROM tokens WHERE status = 1),"
	    "(SELECT COUNT(*) FROM tokens WHERE status = 2),"
	    "(SELECT COUNT(*) FROM sessions WHERE state = 2),"
	    "(SELECT COUNT(*) FROM sessions WHERE state = 1),"
	    "(SELECT COUNT(*) FROM clients);",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;

	if (sqlite3_step(st) == SQLITE_ROW) {
		st_out->total_tokens = sqlite3_column_int(st, 0);
		st_out->active_tokens = sqlite3_column_int(st, 1);
		st_out->expired_tokens = sqlite3_column_int(st, 2);
		st_out->revoked_tokens = sqlite3_column_int(st, 3);
		st_out->active_full_sessions = sqlite3_column_int(st, 4);
		st_out->active_basic_sessions = sqlite3_column_int(st, 5);
		st_out->total_clients = sqlite3_column_int(st, 6);
		rc = 0;
	}
	sqlite3_finalize(st);
	return rc;
}
