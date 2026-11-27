#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

ZIG_BIN="${ZIG_BIN:-$(command -v zig 2>/dev/null || echo "$HOME/.local/bin/zig")}"
# Note: In Zig 0.14.1, cortex_a53 enables +aes+sha2 by default.
# Pass TARGET_CPU=cortex_a53-aes-sha2 if your router lacks 'aes' in /proc/cpuinfo.
TARGET_CPU="${TARGET_CPU:-cortex_a53}"
VERSION="${VERSION:-1.0.1}"
ARCH="aarch64_cortex-a53"

DIST_DIR="$REPO_ROOT/dist"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

mkdir -p "$DIST_DIR"

echo "Building tg-ws-proxy for aarch64-linux-musl (cpu=$TARGET_CPU)..."
cd "$REPO_ROOT"
"$ZIG_BIN" build \
	-Dtarget=aarch64-linux-musl \
	-Dcpu="$TARGET_CPU" \
	-Doptimize=ReleaseFast \
	--prefix "$WORK_DIR/zig-out"

BIN_PATH="$WORK_DIR/zig-out/bin/tg-ws-proxy"
if [ ! -f "$BIN_PATH" ]; then
	echo "Error: expected binary not found at $BIN_PATH" >&2
	exit 1
fi

build_ipk() {
	local pkg_name="$1"
	local pkg_arch="$2"
	local data_dir="$3"
	local ctrl_dir="$4"
	local out_file="$5"

	local stage_dir="$WORK_DIR/stage_${pkg_name}"
	mkdir -p "$stage_dir"

	printf '2.0\n' > "$stage_dir/debian-binary"
	chmod 0644 "$stage_dir/debian-binary"

	tar -C "$ctrl_dir" --numeric-owner --owner=0 --group=0 -czf "$stage_dir/control.tar.gz" .
	tar -C "$data_dir" --numeric-owner --owner=0 --group=0 -czf "$stage_dir/data.tar.gz" .
	tar -C "$stage_dir" --numeric-owner --owner=0 --group=0 -czf "$out_file" \
		debian-binary control.tar.gz data.tar.gz

	echo "Created $out_file"
}

# --- Package 1: tg-ws-proxy ---
PKG1_DATA="$WORK_DIR/pkg1_data"
PKG1_CTRL="$WORK_DIR/pkg1_ctrl"
mkdir -p "$PKG1_DATA/usr/bin" "$PKG1_DATA/etc/config" "$PKG1_DATA/etc/init.d" "$PKG1_CTRL"

install -m 0755 "$BIN_PATH" "$PKG1_DATA/usr/bin/tg-ws-proxy"
install -m 0600 "$REPO_ROOT/openwrt/etc/config/tg-ws-proxy" "$PKG1_DATA/etc/config/tg-ws-proxy"
install -m 0755 "$REPO_ROOT/openwrt/etc/init.d/tg-ws-proxy" "$PKG1_DATA/etc/init.d/tg-ws-proxy"

PKG1_SIZE="$(du -sk "$PKG1_DATA" | awk '{print $1}')"

cat > "$PKG1_CTRL/control" <<EOF
Package: tg-ws-proxy
Version: ${VERSION}-1
Depends: libc, ca-bundle
Section: net
Architecture: ${ARCH}
Installed-Size: ${PKG1_SIZE}
Maintainer: tg-ws-proxy-zig
Description: Lightweight static Zig MTProto-over-WebSocket proxy for Telegram,
 optimized for OpenWrt routers (Cudy WR3000H v1).
EOF
chmod 0644 "$PKG1_CTRL/control"

cat > "$PKG1_CTRL/conffiles" <<EOF
/etc/config/tg-ws-proxy
EOF
chmod 0644 "$PKG1_CTRL/conffiles"

cat > "$PKG1_CTRL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
	/etc/init.d/tg-ws-proxy enable >/dev/null 2>&1 || true
}
exit 0
EOF
chmod 0755 "$PKG1_CTRL/postinst"

cat > "$PKG1_CTRL/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
	/etc/init.d/tg-ws-proxy stop >/dev/null 2>&1 || true
	/etc/init.d/tg-ws-proxy disable >/dev/null 2>&1 || true
}
exit 0
EOF
chmod 0755 "$PKG1_CTRL/prerm"

build_ipk "tg-ws-proxy" "$ARCH" "$PKG1_DATA" "$PKG1_CTRL" \
	"$DIST_DIR/tg-ws-proxy_${VERSION}_${ARCH}.ipk"

# --- Package 2: luci-app-tg-ws-proxy ---
PKG2_DATA="$WORK_DIR/pkg2_data"
PKG2_CTRL="$WORK_DIR/pkg2_ctrl"
mkdir -p \
	"$PKG2_DATA/usr/share/luci/menu.d" \
	"$PKG2_DATA/usr/share/rpcd/acl.d" \
	"$PKG2_DATA/www/luci-static/resources/view/tg-ws-proxy" \
	"$PKG2_CTRL"

install -m 0644 \
	"$REPO_ROOT/openwrt/luci/root/usr/share/luci/menu.d/luci-app-tg-ws-proxy.json" \
	"$PKG2_DATA/usr/share/luci/menu.d/luci-app-tg-ws-proxy.json"
install -m 0644 \
	"$REPO_ROOT/openwrt/luci/root/usr/share/rpcd/acl.d/luci-app-tg-ws-proxy.json" \
	"$PKG2_DATA/usr/share/rpcd/acl.d/luci-app-tg-ws-proxy.json"
install -m 0644 \
	"$REPO_ROOT/openwrt/luci/htdocs/luci-static/resources/view/tg-ws-proxy/config.js" \
	"$PKG2_DATA/www/luci-static/resources/view/tg-ws-proxy/config.js"

PKG2_SIZE="$(du -sk "$PKG2_DATA" | awk '{print $1}')"

cat > "$PKG2_CTRL/control" <<EOF
Package: luci-app-tg-ws-proxy
Version: ${VERSION}-1
Depends: tg-ws-proxy, luci-base
Section: luci
Architecture: all
Installed-Size: ${PKG2_SIZE}
Maintainer: tg-ws-proxy-zig
Description: LuCI web interface for TG WS Proxy.
EOF
chmod 0644 "$PKG2_CTRL/control"

cat > "$PKG2_CTRL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
	rm -rf /tmp/luci-modulecache/*
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
EOF
chmod 0755 "$PKG2_CTRL/postinst"

cat > "$PKG2_CTRL/postrm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
	rm -rf /tmp/luci-modulecache/*
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
}
exit 0
EOF
chmod 0755 "$PKG2_CTRL/postrm"

build_ipk "luci-app-tg-ws-proxy" "all" "$PKG2_DATA" "$PKG2_CTRL" \
	"$DIST_DIR/luci-app-tg-ws-proxy_${VERSION}_all.ipk"
