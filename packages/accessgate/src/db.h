#ifndef AG_DB_H
#define AG_DB_H

#include "accessgate.h"
#include <sqlite3.h>

struct ag_db {
	sqlite3 *conn;
};

int ag_db_open(struct ag_db *db, const char *path);
void ag_db_close(struct ag_db *db);

int ag_db_meta_get_u64(struct ag_db *db, const char *key, uint64_t *val);
int ag_db_meta_set_u64(struct ag_db *db, const char *key, uint64_t val);

int ag_db_insert_token(struct ag_db *db, const struct ag_token *tok, int64_t *out_id);
int ag_db_get_token(struct ag_db *db, int64_t id, struct ag_token *out);
int ag_db_update_token_name(struct ag_db *db, int64_t id, const char *name);
int ag_db_update_token_expiry(struct ag_db *db, int64_t id, uint64_t expires_at, int status);
int ag_db_update_token_status(struct ag_db *db, int64_t id, int status);
int ag_db_update_token_hash(struct ag_db *db, int64_t id, const char *code_hash);
int ag_db_list_tokens(struct ag_db *db, int status_filter, struct ag_token *out, int max_out, int *count);

int ag_db_upsert_client(struct ag_db *db, const char *mac, const char *hostname, int64_t *out_client_id);
int ag_db_list_clients(struct ag_db *db, struct ag_client *out, int max_out, int *count);

int ag_db_count_active_full_sessions_for_token(struct ag_db *db, int64_t token_id, int *count);
int ag_db_find_active_client_session(struct ag_db *db, int64_t client_id, struct ag_session *out);
int ag_db_insert_session(struct ag_db *db, const struct ag_session *sess);
int ag_db_touch_session(struct ag_db *db, const char *session_id, const char *client_ip, uint64_t last_seen, int state);
int ag_db_end_session(struct ag_db *db, const char *session_id);
int ag_db_end_sessions_for_token(struct ag_db *db, int64_t token_id, struct ag_session *ended_out, int max_out, int *ended_count);
int ag_db_end_sessions_for_mac(struct ag_db *db, const char *mac, struct ag_session *ended_out, int max_out, int *ended_count);
int ag_db_list_active_sessions(struct ag_db *db, struct ag_session *out, int max_out, int *count);

int ag_db_add_audit(struct ag_db *db, const char *event, int64_t target_id, uint64_t ts, const char *details);
int ag_db_list_audit(struct ag_db *db, int limit, int offset, struct ag_audit_entry *out, int *count);

int ag_db_get_counts(struct ag_db *db, struct ag_status *st);

#endif
