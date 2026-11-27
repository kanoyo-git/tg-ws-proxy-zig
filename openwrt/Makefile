include $(TOPDIR)/rules.mk

PKG_NAME:=tg-ws-proxy
PKG_VERSION:=1.0.1
PKG_RELEASE:=1

PKG_MAINTAINER:=tg-ws-proxy-zig
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

ZIG_BIN?=zig

ifeq ($(ARCH),aarch64)
  ZIG_TARGET:=aarch64-linux-musl
  ZIG_CPU:=cortex_a53
else ifeq ($(ARCH),arm)
  ZIG_TARGET:=arm-linux-musleabi
  ZIG_CPU:=baseline
else ifeq ($(ARCH),mipsel)
  ZIG_TARGET:=mipsel-linux-musl
  ZIG_CPU:=mips32r2
else ifeq ($(ARCH),mips)
  ZIG_TARGET:=mips-linux-musl
  ZIG_CPU:=mips32r2
else ifeq ($(ARCH),x86_64)
  ZIG_TARGET:=x86_64-linux-musl
  ZIG_CPU:=x86_64
else
  ZIG_TARGET:=$(ARCH)-linux-musl
  ZIG_CPU:=baseline
endif

define Package/tg-ws-proxy
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Telegram MTProto WebSocket Bridge Proxy
  URL:=https://github.com/kanoyo-git/tg-ws-proxy-zig
  DEPENDS:=+ca-bundle
endef

define Package/tg-ws-proxy/description
  Lightweight static Zig MTProto-over-WebSocket proxy for Telegram,
  optimized for OpenWrt routers (including Cudy WR3000H v1).
endef

define Package/tg-ws-proxy/conffiles
/etc/config/tg-ws-proxy
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(CURDIR)/../build.zig $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../build.zig.zon $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../src $(PKG_BUILD_DIR)/
endef

define Build/Compile
	cd $(PKG_BUILD_DIR) && \
	$(ZIG_BIN) build \
		-Dtarget=$(ZIG_TARGET) \
		-Dcpu=$(ZIG_CPU) \
		-Doptimize=ReleaseFast \
		--prefix $(PKG_INSTALL_DIR)/usr
endef

define Package/tg-ws-proxy/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/tg-ws-proxy $(1)/usr/bin/tg-ws-proxy
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) $(CURDIR)/etc/config/tg-ws-proxy $(1)/etc/config/tg-ws-proxy
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) $(CURDIR)/etc/init.d/tg-ws-proxy $(1)/etc/init.d/tg-ws-proxy
endef

define Package/tg-ws-proxy/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/tg-ws-proxy enable >/dev/null 2>&1 || true
}
exit 0
endef

define Package/tg-ws-proxy/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/tg-ws-proxy stop >/dev/null 2>&1 || true
	/etc/init.d/tg-ws-proxy disable >/dev/null 2>&1 || true
}
exit 0
endef

$(eval $(call BuildPackage,tg-ws-proxy))
