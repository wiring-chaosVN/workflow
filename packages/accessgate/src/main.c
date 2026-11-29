#include "accessgate.h"
#include "core.h"
#include "db.h"
#include "policy.h"
#include "ubus_api.h"

#include <libubox/uloop.h>
#include <libubus.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static struct ag_db g_db;
static struct ag_core g_core;
static struct ag_config g_cfg;
static struct ubus_context *g_ubus = NULL;
static struct uloop_timeout g_sweep_timer;

static void sweep_cb(struct uloop_timeout *t)
{
	ag_core_sweep(&g_core);
	uloop_timeout_set(t, 10000);
}

static void sig_handler(int sig)
{
	if (sig == SIGHUP) {
		ag_policy_load_uci(&g_cfg);
		g_core.cfg = g_cfg;
		ag_policy_init_tc_nft(&g_cfg);
	} else {
		uloop_end();
	}
}

int main(int argc, char **argv)
{
	struct ag_policy_hooks hooks;
	const char *db_override = NULL;
	int opt;

	while ((opt = getopt(argc, argv, "d:")) != -1) {
		if (opt == 'd')
			db_override = optarg;
	}

	ag_policy_load_uci(&g_cfg);
	if (db_override)
		snprintf(g_cfg.db_path, sizeof(g_cfg.db_path), "%s", db_override);

	if (ag_db_open(&g_db, g_cfg.db_path) != 0) {
		fprintf(stderr, "accessgated: failed to open db %s\n", g_cfg.db_path);
		return 1;
	}

	hooks.apply_client = ag_policy_apply_client;
	hooks.userdata = &g_cfg;
	ag_core_init(&g_core, &g_db, &hooks, &g_cfg);
	ag_policy_init_tc_nft(&g_cfg);
	ag_core_reconcile_on_boot(&g_core);

	uloop_init();
	g_ubus = ubus_connect(NULL);
	if (!g_ubus) {
		fprintf(stderr, "accessgated: failed to connect to ubus\n");
		ag_db_close(&g_db);
		return 1;
	}
	ubus_add_uloop(g_ubus);

	if (ag_ubus_init(g_ubus, &g_core) != 0) {
		fprintf(stderr, "accessgated: failed to register ubus object\n");
		ubus_free(g_ubus);
		ag_db_close(&g_db);
		return 1;
	}

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);
	signal(SIGHUP, sig_handler);

	g_sweep_timer.cb = sweep_cb;
	uloop_timeout_set(&g_sweep_timer, 10000);

	uloop_run();

	ag_ubus_cleanup();
	ubus_free(g_ubus);
	uloop_done();
	ag_db_close(&g_db);
	return 0;
}
