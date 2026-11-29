#include "policy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static bool is_safe_ip_or_mac(const char *s)
{
	size_t i;

	if (!s || !s[0] || strlen(s) >= AG_IP_MAX)
		return false;
	for (i = 0; s[i]; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!isalnum(c) && c != '.' && c != ':')
			return false;
	}
	return true;
}

static int run_argv(char *const argv[])
{
	pid_t pid = fork();
	int status = 0;

	if (pid < 0)
		return -1;
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) < 0)
		return -1;
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return 0;
	return -1;
}

static void uci_get_str(const char *opt, char *out, size_t out_sz)
{
	char cmd[192];
	FILE *fp;

	snprintf(cmd, sizeof(cmd), "uci -q get accessgate.settings.%s 2>/dev/null", opt);
	fp = popen(cmd, "r");
	if (!fp)
		return;
	if (fgets(cmd, (int)sizeof(cmd), fp)) {
		size_t n = strcspn(cmd, "\r\n");
		cmd[n] = '\0';
		if (n > 0)
			snprintf(out, out_sz, "%s", cmd);
	}
	pclose(fp);
}

static void uci_get_int(const char *opt, int *out, int min_v)
{
	char buf[32] = {0};

	uci_get_str(opt, buf, sizeof(buf));
	if (buf[0]) {
		int v = atoi(buf);
		if (v >= min_v)
			*out = v;
	}
}

int ag_policy_load_uci(struct ag_config *cfg)
{
	snprintf(cfg->interface, sizeof(cfg->interface), "%s", "br-guest");
	snprintf(cfg->db_path, sizeof(cfg->db_path), "%s", "/etc/accessgate/accessgate.db");
	snprintf(cfg->portal_title, sizeof(cfg->portal_title), "%s", "AC1000HI AccessGate");
	cfg->basic_down_kbps = 256;
	cfg->basic_up_kbps = 128;
	cfg->full_down_kbps = 100000;
	cfg->full_up_kbps = 50000;
	cfg->idle_timeout_sec = 1800;
	cfg->session_timeout_min = 0;

	uci_get_str("interface", cfg->interface, sizeof(cfg->interface));
	uci_get_str("db_path", cfg->db_path, sizeof(cfg->db_path));
	uci_get_str("portal_title", cfg->portal_title, sizeof(cfg->portal_title));
	uci_get_int("basic_down_kbps", &cfg->basic_down_kbps, 32);
	uci_get_int("basic_up_kbps", &cfg->basic_up_kbps, 32);
	uci_get_int("full_down_kbps", &cfg->full_down_kbps, 64);
	uci_get_int("full_up_kbps", &cfg->full_up_kbps, 64);
	uci_get_int("idle_timeout_sec", &cfg->idle_timeout_sec, 0);
	uci_get_int("session_timeout_min", &cfg->session_timeout_min, 0);
	return 0;
}

int ag_policy_init_tc_nft(const struct ag_config *cfg)
{
	char bdown[16], bup[16], fdown[16], fup[16];
	char *argv[8];

	snprintf(bdown, sizeof(bdown), "%d", cfg->basic_down_kbps);
	snprintf(bup, sizeof(bup), "%d", cfg->basic_up_kbps);
	snprintf(fdown, sizeof(fdown), "%d", cfg->full_down_kbps);
	snprintf(fup, sizeof(fup), "%d", cfg->full_up_kbps);

	argv[0] = "/usr/lib/accessgate/tc_apply.sh";
	argv[1] = "init";
	argv[2] = (char *)cfg->interface;
	argv[3] = bdown;
	argv[4] = bup;
	argv[5] = fdown;
	argv[6] = fup;
	argv[7] = NULL;
	return run_argv(argv);
}

int ag_policy_apply_client(const char *ip, const char *mac, bool allow_full, void *userdata)
{
	const struct ag_config *cfg = (const struct ag_config *)userdata;
	char *argv_tc[5];
	char *argv_nds[4];

	(void)cfg;
	if (!is_safe_ip_or_mac(ip) || !is_safe_ip_or_mac(mac))
		return -1;

	argv_tc[0] = "/usr/lib/accessgate/tc_apply.sh";
	argv_tc[1] = allow_full ? "grant_full" : "revoke_full";
	argv_tc[2] = (char *)ip;
	argv_tc[3] = (char *)mac;
	argv_tc[4] = NULL;
	run_argv(argv_tc);

	if (!allow_full) {
		argv_nds[0] = "ndsctl";
		argv_nds[1] = "deauth";
		argv_nds[2] = (char *)mac;
		argv_nds[3] = NULL;
		run_argv(argv_nds);
	}
	return 0;
}

int ag_policy_sync_ndsctl(struct ag_config *cfg)
{
	(void)cfg;
	return 0;
}
