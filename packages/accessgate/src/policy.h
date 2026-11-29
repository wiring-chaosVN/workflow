#ifndef AG_POLICY_H
#define AG_POLICY_H

#include "accessgate.h"

int ag_policy_load_uci(struct ag_config *cfg);
int ag_policy_init_tc_nft(const struct ag_config *cfg);
int ag_policy_apply_client(const char *ip, const char *mac, bool allow_full, void *userdata);
int ag_policy_sync_ndsctl(struct ag_config *cfg);

#endif
