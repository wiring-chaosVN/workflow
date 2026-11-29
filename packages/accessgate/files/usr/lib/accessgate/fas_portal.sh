#!/bin/sh
# fas_portal.sh - openNDS FAS themespec for OpenWrt AccessGate

title="$(uci -q get accessgate.settings.portal_title || echo 'AC1000HI Wi-Fi AccessGate')"
bdown="$(uci -q get accessgate.settings.basic_down_kbps || echo '256')"
bup="$(uci -q get accessgate.settings.basic_up_kbps || echo '128')"
randquery="$(date +%s | sha256sum | awk '{print $1}')"

sessiontimeout="0"
upload_rate="$bup"
download_rate="$bdown"
upload_quota="0"
download_quota="0"
quotas="$sessiontimeout $upload_rate $download_rate $upload_quota $download_quota"

additionalthemevars="token mode"
fasvarlist="$fasvarlist $additionalthemevars"
userinfo="$title"

page_header() {
	echo '<!doctype html><html><head>'
	echo '<meta charset="utf-8">'
	echo '<meta name="viewport" content="width=device-width,initial-scale=1">'
	echo '<meta http-equiv="Cache-Control" content="no-store">'
	echo "<title>$title</title>"
	echo '<style>body{font-family:system-ui,-apple-system,sans-serif;background:#f4f6f8;margin:0;padding:24px;color:#1e293b}'
	echo '.card{max-width:460px;margin:20px auto;background:#fff;border-radius:12px;padding:24px;box-shadow:0 4px 16px rgba(0,0,0,.08)}'
	echo 'h2{margin-top:0;color:#0f172a} .badge{display:inline-block;padding:4px 10px;border-radius:99px;font-size:12px;background:#e2e8f0;color:#334155}'
	echo 'input[type=text]{width:100%;box-sizing:border-box;padding:12px;border:1px solid #cbd5e1;border-radius:8px;font-size:16px;text-transform:uppercase;letter-spacing:1px}'
	echo 'button{width:100%;padding:12px;border:0;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;margin-top:10px}'
	echo '.btn-primary{background:#2563eb;color:#fff} .btn-basic{background:#e2e8f0;color:#1e293b}'
	echo '.err{background:#fee2e2;color:#991b1b;padding:10px;border-radius:8px;margin-bottom:12px;font-size:14px}</style>'
	echo '</head><body><div class="card">'
	echo "<h2>$title</h2>"
}

page_footer() {
	echo '</div></body></html>'
	exit 0
}

reason_text() {
	case "${1:-}" in
		token_expired) echo 'Token đã hết hạn sử dụng.' ;;
		token_revoked) echo 'Token này đã bị thu hồi.' ;;
		token_disabled) echo 'Token đang bị tạm khóa.' ;;
		max_devices_reached) echo 'Token đã đạt giới hạn số thiết bị tối đa.' ;;
		ntp_time_unsynced) echo 'Router chưa đồng bộ thời gian NTP, tạm khóa kích hoạt Temporary Token.' ;;
		*) echo 'Access Token không hợp lệ.' ;;
	esac
}

login_page() {
	page_header
	echo "<p><span class=\"badge\">Basic Access: ${bdown} Kbps Down / ${bup} Kbps Up</span></p>"
	if [ -n "${err_msg:-}" ]; then
		echo "<div class=\"err\"><b>$err_msg</b></div>"
	fi
	echo '<p>Nhập Access Token để dùng tốc độ Full Speed, hoặc chọn tiếp tục với gói Basic.</p>'
	echo '<form action="/opennds_preauth/" method="get">'
	echo "<input type=hidden name=fas value=\"$fas\">"
	echo '<input type=hidden name=mode value="token">'
	echo '<input name="token" type="text" placeholder="XXXX-XXXX-XXXX" autocomplete="one-time-code" required>'
	echo '<button type="submit" class="btn-primary">Kích hoạt Full Speed</button>'
	echo '</form>'
	echo '<form action="/opennds_preauth/" method="get">'
	echo "<input type=hidden name=fas value=\"$fas\">"
	echo '<input type=hidden name=mode value="basic">'
	echo "<button type=\"submit\" class=\"btn-basic\">Tiếp tục gói Basic (${bdown}/${bup} Kbps)</button>"
	echo '</form>'
	page_footer
}

success_page() {
	kind="$1"
	page_header
	if [ "$kind" = "FULL" ]; then
		echo '<h3>Đã kích hoạt Full Policy</h3><p>Thiết bị của bạn đã được cấp tốc độ tối đa theo Access Token.</p>'
	else
		echo "<h3>Đang dùng Basic Policy</h3><p>Tốc độ giới hạn ${bdown} Kbps Down / ${bup} Kbps Up. Bạn có thể mở lại trang cổng để nhập Access Token bất kỳ lúc nào.</p>"
	fi
	echo "<p><a href=\"http://$gatewayfqdn/?$randquery\">Tiếp tục truy cập Internet</a></p>"
	page_footer
}

call_ubus_auth() {
	req_mode="$1"
	req_tok="${2:-}"
	payload=$(printf '{"mode":"%s","token":"%s","mac":"%s","ip":"%s","hostname":"%s"}' \
		"$req_mode" "$req_tok" "${clientmac:-}" "${clientip:-}" "")
	ubus call accessgate auth_verify "$payload" 2>/dev/null || echo '{"allowed":false,"reason":"internal_error"}'
}

generate_splash_sequence() {
	case "${mode:-}" in
		token)
			resp="$(call_ubus_auth "token" "${token:-}")"
			allowed="$(echo "$resp" | jsonfilter -e '@.allowed' 2>/dev/null || echo false)"
			if [ "$allowed" = "true" ]; then
				down_kbps="$(echo "$resp" | jsonfilter -e '@.down_kbps' 2>/dev/null || echo 0)"
				up_kbps="$(echo "$resp" | jsonfilter -e '@.up_kbps' 2>/dev/null || echo 0)"
				sessiontimeout="$(echo "$resp" | jsonfilter -e '@.session_timeout_min' 2>/dev/null || echo 0)"
				upload_rate="$up_kbps"
				download_rate="$down_kbps"
				quotas="$sessiontimeout $upload_rate $download_rate $upload_quota $download_quota"
				auth_log
				success_page "FULL"
			else
				r="$(echo "$resp" | jsonfilter -e '@.reason' 2>/dev/null || echo invalid_token)"
				err_msg="$(reason_text "$r")"
				login_page
			fi
			;;
		basic)
			resp="$(call_ubus_auth "basic" "")"
			upload_rate="$bup"
			download_rate="$bdown"
			quotas="0 $upload_rate $download_rate 0 0"
			auth_log
			success_page "BASIC"
			;;
		*)
			login_page
			;;
	esac
}
