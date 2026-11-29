#ifndef AG_CORE_H
#define AG_CORE_H

#include "accessgate.h"
#include "db.h"
#include <stddef.h>

struct ag_core {
	struct ag_db *db;
	struct ag_policy_hooks hooks;
	struct ag_config cfg;
};

void ag_core_init(struct ag_core *core, struct ag_db *db, const struct ag_policy_hooks *hooks, const struct ag_config *cfg);
int ag_core_reconcile_on_boot(struct ag_core *core);
int ag_core_sweep(struct ag_core *core);

int ag_core_token_create(struct ag_core *core, const char *name, int type, uint64_t duration_sec,
                         int max_devices, int64_t *out_id, char *out_code, size_t out_code_sz);
int ag_core_token_rename(struct ag_core *core, int64_t id, const char *new_name);
int ag_core_token_extend(struct ag_core *core, int64_t id, uint64_t val_sec, bool is_relative);
int ag_core_token_revoke(struct ag_core *core, int64_t id);
int ag_core_token_disable(struct ag_core *core, int64_t id, bool disable);
int ag_core_token_regenerate(struct ag_core *core, int64_t id, char *out_code, size_t out_code_sz);

enum ag_auth_result ag_core_auth_verify(struct ag_core *core, const char *mode, const char *token_code,
                                        const char *mac, const char *ip, const char *hostname,
                                        struct ag_session *out_session);
int ag_core_session_kick(struct ag_core *core, const char *session_id, const char *mac);
int ag_core_get_status(struct ag_core *core, struct ag_status *out);

#endif
