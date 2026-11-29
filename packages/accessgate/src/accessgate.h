#ifndef ACCESSGATE_H
#define ACCESSGATE_H

#include <stdbool.h>
#include <stdint.h>

#define AG_CODE_LEN        14 /* XXXX-XXXX-XXXX */
#define AG_NAME_MAX        128
#define AG_HASH_MAX        128
#define AG_SID_MAX         40
#define AG_MAC_MAX         20
#define AG_IP_MAX          46
#define AG_HOST_MAX        128
#define AG_DETAILS_MAX     256
#define AG_MIN_VALID_UTC   1767225600ULL /* 2026-01-01 00:00:00 UTC */

enum ag_token_type {
	AG_TOKEN_TEMPORARY = 0,
	AG_TOKEN_MASTER = 1,
};

enum ag_token_status {
	AG_STATUS_ACTIVE = 0,
	AG_STATUS_EXPIRED = 1,
	AG_STATUS_REVOKED = 2,
	AG_STATUS_DISABLED = 3,
};

enum ag_session_state {
	AG_SESS_PREAUTH = 0,
	AG_SESS_BASIC = 1,
	AG_SESS_FULL = 2,
	AG_SESS_ENDED = 3,
};

enum ag_auth_result {
	AG_AUTH_OK_FULL = 0,
	AG_AUTH_OK_BASIC = 1,
	AG_AUTH_ERR_INVALID = -1,
	AG_AUTH_ERR_EXPIRED = -2,
	AG_AUTH_ERR_REVOKED = -3,
	AG_AUTH_ERR_DISABLED = -4,
	AG_AUTH_ERR_MAX_DEVICES = -5,
	AG_AUTH_ERR_TIME_UNSYNCED = -6,
	AG_AUTH_ERR_INTERNAL = -7,
};

struct ag_token {
	int64_t id;
	char name[AG_NAME_MAX];
	char code_hash[AG_HASH_MAX];
	int type;
	uint64_t created_at;
	uint64_t expires_at;
	int status;
	int max_devices;
	int active_sessions;
};

struct ag_session {
	char session_id[AG_SID_MAX];
	int64_t token_id;
	int64_t client_id;
	char mac[AG_MAC_MAX];
	char hostname[AG_HOST_MAX];
	char client_ip[AG_IP_MAX];
	char token_name[AG_NAME_MAX];
	int token_type;
	uint64_t created_at;
	uint64_t last_seen;
	int state;
};

struct ag_client {
	int64_t client_id;
	char mac[AG_MAC_MAX];
	char hostname[AG_HOST_MAX];
	char client_ip[AG_IP_MAX];
	int state;
	char token_name[AG_NAME_MAX];
	uint64_t last_seen;
};

struct ag_audit_entry {
	int64_t id;
	char event[48];
	int64_t target_id;
	uint64_t timestamp;
	char details[AG_DETAILS_MAX];
};

struct ag_config {
	char interface[32];
	char db_path[256];
	char portal_title[128];
	int basic_down_kbps;
	int basic_up_kbps;
	int full_down_kbps;
	int full_up_kbps;
	int idle_timeout_sec;
	int session_timeout_min;
};

struct ag_status {
	int total_tokens;
	int active_tokens;
	int expired_tokens;
	int revoked_tokens;
	int active_full_sessions;
	int active_basic_sessions;
	int total_clients;
	uint64_t utc_now;
	uint64_t last_known_utc;
	bool time_synced;
	struct ag_config cfg;
};

typedef int (*ag_policy_fn)(const char *ip, const char *mac, bool allow_full, void *userdata);

struct ag_policy_hooks {
	ag_policy_fn apply_client;
	void *userdata;
};

#endif
