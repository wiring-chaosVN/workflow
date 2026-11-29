#!/bin/sh
# binauth.sh - openNDS v10.3.1 BinAuth hook for AccessGate

action="${1:-}"
clientmac="${2:-}"

case "$action" in
	auth_client)
		# FAS already validated via ubus and passed rates to openNDS; allow clean continuation.
		echo "0 0 0 0 0"
		exit 0
		;;
	client_deauth|idle_deauth|timeout_deauth|ndsctl_deauth|shutdown_deauth)
		if [ -n "$clientmac" ]; then
			ubus call accessgate session_disconnect "$(printf '{"mac":"%s"}' "$clientmac")" >/dev/null 2>&1 || true
		fi
		exit 0
		;;
	*)
		exit 0
		;;
esac
