#include "time_sync.h"
#include "accessgate.h"

#include <string.h>
#include <sys/timex.h>
#include <time.h>

static bool g_ntp_synced = false;
static bool g_mock_enabled = false;
static uint64_t g_mock_utc = 0;
static bool g_mock_synced = false;

uint64_t ag_time_now_utc(void)
{
	struct timespec ts;

	if (g_mock_enabled)
		return g_mock_utc;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return 0;
	if (ts.tv_sec < 0)
		return 0;
	return (uint64_t)ts.tv_sec;
}

bool ag_time_is_synced(void)
{
	struct timex tx;
	uint64_t now;

	if (g_mock_enabled)
		return g_mock_synced;

	now = ag_time_now_utc();
	if (now < AG_MIN_VALID_UTC)
		return false;

	if (g_ntp_synced)
		return true;

	memset(&tx, 0, sizeof(tx));
	if (adjtimex(&tx) >= 0 && !(tx.status & STA_UNSYNC)) {
		g_ntp_synced = true;
		return true;
	}
	return false;
}

void ag_time_set_ntp_synced(bool synced)
{
	g_ntp_synced = synced;
}

void ag_time_set_mock(bool enabled, uint64_t mock_utc, bool mock_synced)
{
	g_mock_enabled = enabled;
	g_mock_utc = mock_utc;
	g_mock_synced = mock_synced;
}
