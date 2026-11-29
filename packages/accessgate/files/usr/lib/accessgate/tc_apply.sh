#!/bin/sh
# tc_apply.sh - Idempotent nftables + tc HTB/fq_codel setup for AccessGate (Basic vs Full)
set -eu

CMD="${1:-}"
IFACE="${2:-br-guest}"
BDOWN="${3:-256}"
BUP="${4:-128}"
FDOWN="${5:-100000}"
FUP="${6:-50000}"
IFB="ifb0"

init_qdisc() {
	# Load ifb module if present
	ip link show "$IFB" >/dev/null 2>&1 || ip link add "$IFB" type ifb 2>/dev/null || true
	ip link set dev "$IFB" up 2>/dev/null || true

	# nftables table for client policy marks (0x10 = Basic, 0x20 = Full)
	nft -f - <<NFT_EOF
table inet accessgate
delete table inet accessgate
table inet accessgate {
	set full_clients {
		type ipv4_addr
		flags timeout
	}

	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "$IFACE" ip saddr @full_clients meta mark set 0x20 counter return
		iifname "$IFACE" meta mark set 0x10 counter
	}

	chain postrouting {
		type filter hook postrouting priority mangle; policy accept;
		oifname "$IFACE" ip daddr @full_clients meta mark set 0x20 counter return
		oifname "$IFACE" meta mark set 0x10 counter
	}
}
NFT_EOF

	# Egress on $IFACE = client Download
	tc qdisc del dev "$IFACE" root 2>/dev/null || true
	tc qdisc add dev "$IFACE" root handle 1: htb default 10
	tc class add dev "$IFACE" parent 1: classid 1:1 htb rate "${FDOWN}kbit" ceil "${FDOWN}kbit"
	tc class add dev "$IFACE" parent 1:1 classid 1:10 htb rate "${BDOWN}kbit" ceil "${BDOWN}kbit"
	tc class add dev "$IFACE" parent 1:1 classid 1:20 htb rate "${FDOWN}kbit" ceil "${FDOWN}kbit"
	tc qdisc add dev "$IFACE" parent 1:10 fq_codel
	tc qdisc add dev "$IFACE" parent 1:20 fq_codel
	tc filter add dev "$IFACE" parent 1: protocol ip prio 1 handle 0x20 fw flowid 1:20
	tc filter add dev "$IFACE" parent 1: protocol ip prio 2 handle 0x10 fw flowid 1:10

	# Ingress on $IFACE mirrored to $IFB = client Upload
	if ip link show "$IFB" >/dev/null 2>&1; then
		tc qdisc del dev "$IFACE" ingress 2>/dev/null || true
		tc qdisc add dev "$IFACE" handle ffff: ingress
		tc filter add dev "$IFACE" parent ffff: protocol ip u32 match u32 0 0 action mirred egress redirect dev "$IFB"

		tc qdisc del dev "$IFB" root 2>/dev/null || true
		tc qdisc add dev "$IFB" root handle 1: htb default 10
		tc class add dev "$IFB" parent 1: classid 1:1 htb rate "${FUP}kbit" ceil "${FUP}kbit"
		tc class add dev "$IFB" parent 1:1 classid 1:10 htb rate "${BUP}kbit" ceil "${BUP}kbit"
		tc class add dev "$IFB" parent 1:1 classid 1:20 htb rate "${FUP}kbit" ceil "${FUP}kbit"
		tc qdisc add dev "$IFB" parent 1:10 fq_codel
		tc qdisc add dev "$IFB" parent 1:20 fq_codel
		tc filter add dev "$IFB" parent 1: protocol ip prio 1 handle 0x20 fw flowid 1:20
		tc filter add dev "$IFB" parent 1: protocol ip prio 2 handle 0x10 fw flowid 1:10
	fi
}

case "$CMD" in
	init)
		init_qdisc
		;;
	grant_full)
		IP="${2:-}"
		[ -n "$IP" ] || exit 0
		nft add element inet accessgate full_clients "{ $IP }" 2>/dev/null || true
		;;
	revoke_full)
		IP="${2:-}"
		[ -n "$IP" ] || exit 0
		nft delete element inet accessgate full_clients "{ $IP }" 2>/dev/null || true
		;;
	*)
		exit 0
		;;
esac
