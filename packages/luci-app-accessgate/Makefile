include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-accessgate
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=Apache-2.0
PKG_ARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-accessgate
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI Support for AccessGate Network Access Control
  DEPENDS:=+luci-base +accessgate
endef

define Package/luci-app-accessgate/description
  LuCI web interface for OpenWrt AccessGate (tokens, sessions, clients,
  traffic control, UTC time synchronization, and audit logs).
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/luci-app-accessgate/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/accessgate
	$(CP) ./htdocs/luci-static/resources/view/accessgate/*.js \
		$(1)/www/luci-static/resources/view/accessgate/

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-accessgate.json \
		$(1)/usr/share/luci/menu.d/

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-accessgate.json \
		$(1)/usr/share/rpcd/acl.d/
endef

$(eval $(call BuildPackage,luci-app-accessgate))
