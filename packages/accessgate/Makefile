include $(TOPDIR)/rules.mk

PKG_NAME:=accessgate
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/accessgate
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AccessGate - OpenWrt Token-Based Network Access Control
  DEPENDS:=+libsqlite3 +libubus +libubox +opennds +tc-full +kmod-ifb +kmod-sched-core +kmod-sched-cake +nftables-json +jsonfilter
endef

define Package/accessgate/description
  Token-based network access control integrating openNDS Captive Portal,
  SQLite3 token/session/audit database, UTC time verification, and
  nftables + tc Basic/Full traffic shaping.
endef

define Package/accessgate/conffiles
/etc/config/accessgate
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_MAKE_ENV) $(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -I$(STAGING_DIR)/usr/include -D_GNU_SOURCE -Wall -Wextra" \
		LDFLAGS="$(TARGET_LDFLAGS) -L$(STAGING_DIR)/usr/lib" \
		accessgated
endef

define Package/accessgate/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/accessgated $(1)/usr/sbin/accessgated

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/accessgate $(1)/etc/config/accessgate

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/accessgate $(1)/etc/init.d/accessgate

	$(INSTALL_DIR) $(1)/etc/hotplug.d/ntp
	$(INSTALL_BIN) ./files/etc/hotplug.d/ntp/90-accessgate $(1)/etc/hotplug.d/ntp/90-accessgate

	$(INSTALL_DIR) $(1)/usr/lib/accessgate
	$(INSTALL_BIN) ./files/usr/lib/accessgate/fas_portal.sh $(1)/usr/lib/accessgate/fas_portal.sh
	$(INSTALL_BIN) ./files/usr/lib/accessgate/binauth.sh $(1)/usr/lib/accessgate/binauth.sh
	$(INSTALL_BIN) ./files/usr/lib/accessgate/tc_apply.sh $(1)/usr/lib/accessgate/tc_apply.sh
endef

$(eval $(call BuildPackage,accessgate))
