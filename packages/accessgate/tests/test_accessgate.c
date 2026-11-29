#include "../src/accessgate.h"
#include "../src/core.h"
#include "../src/crypto.h"
#include "../src/db.h"
#include "../src/time_sync.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int g_deauth_calls = 0;
static int g_full_calls = 0;
static char g_last_mac[32] = {0};
static bool g_last_allow = false;

static int mock_policy_cb(const char *ip, const char *mac, bool allow_full, void *userdata)
{
	(void)ip;
	(void)userdata;
	snprintf(g_last_mac, sizeof(g_last_mac), "%s", mac);
	g_last_allow = allow_full;
	if (allow_full)
		g_full_calls++;
	else
		g_deauth_calls++;
	return 0;
}

int main(void)
{
	const char *db_path = "/tmp/test_accessgate.db";
	struct ag_db db;
	struct ag_core core;
	struct ag_config cfg;
	struct ag_policy_hooks hooks = { mock_policy_cb, NULL };
	int64_t id_master = 0, id_temp = 0, id_exp = 0;
	char code_master[32] = {0}, code_temp[32] = {0}, code_exp[32] = {0}, code_regen[32] = {0};
	struct ag_token tok;
	struct ag_session sess;
	struct ag_status st;
	struct ag_audit_entry audits[50];
	int acount = 0;
	uint64_t t0 = 1795900000ULL; /* Nov 2026 UTC */

	unlink(db_path);
	unlink("/tmp/test_accessgate.db-wal");
	unlink("/tmp/test_accessgate.db-shm");

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.interface, sizeof(cfg.interface), "br-guest");
	snprintf(cfg.db_path, sizeof(cfg.db_path), "%s", db_path);
	cfg.basic_down_kbps = 256;
	cfg.basic_up_kbps = 128;
	cfg.full_down_kbps = 100000;
	cfg.full_up_kbps = 50000;
	cfg.idle_timeout_sec = 1800;

	ag_time_set_mock(true, t0, true);
	assert(ag_db_open(&db, db_path) == 0);
	ag_core_init(&core, &db, &hooks, &cfg);

	/* 1. Master token creation, normalization, hashed storage */
	assert(ag_core_token_create(&core, "Nick Main", AG_TOKEN_MASTER, 0, 2,
	                            &id_master, code_master, sizeof(code_master)) == 0);
	assert(id_master == 1);
	assert(strlen(code_master) == 14);
	assert(ag_db_get_token(&db, id_master, &tok) == 0);
	assert(tok.type == AG_TOKEN_MASTER);
	assert(tok.expires_at == 0);
	assert(strcmp(tok.code_hash, code_master) != 0);
	assert(strncmp(tok.code_hash, "v1:", 3) == 0);

	/* 2. Temporary token creation (30 days, max_devices = 2) */
	assert(ag_core_token_create(&core, "Minh Guest", AG_TOKEN_TEMPORARY, 30ULL * 86400ULL, 2,
	                            &id_temp, code_temp, sizeof(code_temp)) == 0);
	assert(id_temp == 2);
	assert(ag_db_get_token(&db, id_temp, &tok) == 0);
	assert(tok.expires_at == t0 + 30ULL * 86400ULL);

	/* 3. Basic policy works before token */
	assert(ag_core_auth_verify(&core, "basic", "", "AA:BB:CC:DD:EE:01", "192.168.50.101", "Phone", &sess) == AG_AUTH_OK_BASIC);
	assert(sess.state == AG_SESS_BASIC);

	/* 4. max_devices = 2 enforcement + normalization test */
	assert(ag_core_auth_verify(&core, "token", code_temp, "AA:BB:CC:DD:EE:01", "192.168.50.101", "Phone", &sess) == AG_AUTH_OK_FULL);
	/* Test lowercase without hyphens on Laptop */
	{
		char compact[32];
		int j = 0, k;
		for (k = 0; code_temp[k]; k++) {
			if (code_temp[k] != '-')
				compact[j++] = (char)(code_temp[k] >= 'A' && code_temp[k] <= 'Z' ? code_temp[k] + 32 : code_temp[k]);
		}
		compact[j] = '\0';
		assert(ag_core_auth_verify(&core, "token", compact, "AA:BB:CC:DD:EE:02", "192.168.50.102", "Laptop", &sess) == AG_AUTH_OK_FULL);
	}
	/* 3rd device rejected */
	assert(ag_core_auth_verify(&core, "token", code_temp, "AA:BB:CC:DD:EE:03", "192.168.50.103", "Tablet", NULL) == AG_AUTH_ERR_MAX_DEVICES);
	/* Same Phone re-auth reuses its slot cleanly */
	assert(ag_core_auth_verify(&core, "token", code_temp, "AA:BB:CC:DD:EE:01", "192.168.50.101", "Phone", &sess) == AG_AUTH_OK_FULL);

	/* 5. Unsynced NTP policy: Master succeeds, Temporary blocked */
	ag_time_set_mock(true, 1000000ULL, false);
	assert(ag_core_auth_verify(&core, "token", code_temp, "AA:BB:CC:DD:EE:04", "192.168.50.104", "GuestNew", NULL) == AG_AUTH_ERR_TIME_UNSYNCED);
	assert(ag_core_auth_verify(&core, "token", code_master, "AA:BB:CC:DD:EE:05", "192.168.50.105", "AdminPhone", &sess) == AG_AUTH_OK_FULL);
	assert(sess.state == AG_SESS_FULL);

	/* Restore synced time */
	ag_time_set_mock(true, t0 + 100, true);

	/* 6. Immediate Revocation: revokes Phone + Laptop and prevents reuse */
	g_deauth_calls = 0;
	assert(ag_core_token_revoke(&core, id_temp) == 0);
	assert(g_deauth_calls == 2);
	assert(ag_db_get_token(&db, id_temp, &tok) == 0);
	assert(tok.status == AG_STATUS_REVOKED);
	assert(ag_core_auth_verify(&core, "token", code_temp, "AA:BB:CC:DD:EE:01", "192.168.50.101", "Phone", NULL) == AG_AUTH_ERR_REVOKED);
	assert(ag_core_token_disable(&core, id_temp, false) != 0); /* cannot re-enable revoked token */

	/* 7. Power-loss / UTC Expiry simulation */
	assert(ag_core_token_create(&core, "Short 2h", AG_TOKEN_TEMPORARY, 7200ULL, 1,
	                            &id_exp, code_exp, sizeof(code_exp)) == 0);
	assert(ag_core_auth_verify(&core, "token", code_exp, "AA:BB:CC:DD:EE:06", "192.168.50.106", "Visitor", &sess) == AG_AUTH_OK_FULL);
	/* Simulate power outage past 2 hours, then boot reconciliation */
	ag_time_set_mock(true, t0 + 100 + 8000ULL, true);
	g_deauth_calls = 0;
	assert(ag_core_reconcile_on_boot(&core) == 0);
	assert(g_deauth_calls == 1);
	assert(ag_db_get_token(&db, id_exp, &tok) == 0);
	assert(tok.status == AG_STATUS_EXPIRED);
	assert(ag_core_auth_verify(&core, "token", code_exp, "AA:BB:CC:DD:EE:06", "192.168.50.106", "Visitor", NULL) == AG_AUTH_ERR_EXPIRED);

	/* 8. Extend token (back to future, then past -> immediate revoke) */
	assert(ag_core_token_extend(&core, id_exp, t0 + 20000ULL, false) == 0);
	assert(ag_db_get_token(&db, id_exp, &tok) == 0);
	assert(tok.status == AG_STATUS_ACTIVE);
	assert(ag_core_auth_verify(&core, "token", code_exp, "AA:BB:CC:DD:EE:06", "192.168.50.106", "Visitor", &sess) == AG_AUTH_OK_FULL);
	g_deauth_calls = 0;
	assert(ag_core_token_extend(&core, id_exp, t0 + 10ULL, false) == 0); /* already past */
	assert(g_deauth_calls == 1);
	assert(ag_db_get_token(&db, id_exp, &tok) == 0);
	assert(tok.status == AG_STATUS_EXPIRED);

	/* 9. Rename & Regenerate Master token */
	assert(ag_core_token_rename(&core, id_master, "Nick Main Renamed") == 0);
	assert(ag_db_get_token(&db, id_master, &tok) == 0);
	assert(strcmp(tok.name, "Nick Main Renamed") == 0);
	assert(ag_core_token_regenerate(&core, id_master, code_regen, sizeof(code_regen)) == 0);
	assert(strcmp(code_regen, code_master) != 0);
	assert(ag_core_auth_verify(&core, "token", code_master, "AA:BB:CC:DD:EE:07", "192.168.50.107", "PC", NULL) == AG_AUTH_ERR_INVALID);
	assert(ag_core_auth_verify(&core, "token", code_regen, "AA:BB:CC:DD:EE:07", "192.168.50.107", "PC", &sess) == AG_AUTH_OK_FULL);

	/* 10. Status & Audit Logs */
	assert(ag_core_get_status(&core, &st) == 0);
	assert(st.total_tokens == 3);
	assert(st.active_tokens == 1);
	assert(st.revoked_tokens == 1);
	assert(st.expired_tokens == 1);
	assert(ag_db_list_audit(&db, 50, 0, audits, &acount) == 0);
	assert(acount >= 10);

	ag_db_close(&db);
	unlink(db_path);
	unlink("/tmp/test_accessgate.db-wal");
	unlink("/tmp/test_accessgate.db-shm");

	printf("ALL 10 ACCESSGATE UNIT & SCENARIO TESTS PASSED (audit_entries=%d)\n", acount);
	return 0;
}
