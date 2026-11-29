#ifndef AG_TIME_SYNC_H
#define AG_TIME_SYNC_H

#include <stdbool.h>
#include <stdint.h>

uint64_t ag_time_now_utc(void);
bool ag_time_is_synced(void);
void ag_time_set_ntp_synced(bool synced);

/* Test hooks for deterministic host unit tests */
void ag_time_set_mock(bool enabled, uint64_t mock_utc, bool mock_synced);

#endif
