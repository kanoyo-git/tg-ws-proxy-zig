#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

ZIG_BIN="${ZIG_BIN:-$(command -v zig 2>/dev/null || echo "$HOME/.local/bin/zig")}"
APK_BIN="${APK_BIN:-$(command -v apk 2>/dev/null || echo "$HOME/.local/opt/apk-tools/usr/bin/apk")}"
if [ -z "${APK_LIB_DIR:-}" ]; then
	_apk_candidate_lib="$(dirname -- "$APK_BIN")/../lib"
	[ -d "$_apk_candidate_lib" ] && APK_LIB_DIR="$_apk_candidate_lib" || APK_LIB_DIR=""
fi
FAKEROOT_BIN="${FAKEROOT_BIN:-fakeroot}"
# Note: In Zig 0.14.1, cortex_a53 enables +aes+sha2 by default.
# Pass TARGET_CPU=cortex_a53-aes-sha2 if your router lacks 'aes' in /proc/cpuinfo.
TARGET_CPU="${TARGET_CPU:-cortex_a53}"
VERSION="${VERSION:-1.0.1}"
RELEASE="${RELEASE:-1}"
ARCH="aarch64_cortex-a53"

if [ ! -x "$APK_BIN" ]; then
	echo "Error: apk mkpkg binary not found at $APK_BIN" >&2
	exit 1
fi
if ! command -v "$FAKEROOT_BIN" >/dev/null 2>&1; then
	echo "Error: fakeroot binary not found ($FAKEROOT_BIN)" >&2
	exit 1
fi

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

run_apk_mkpkg() {
	data_dir="$1"
	shift
	"$FAKEROOT_BIN" -- sh -eu -c '
		data_dir="$1"
		apk_bin="$2"
		apk_lib="$3"
		shift 3
		chown -R 0:0 "$data_dir"
		if [ -n "$apk_lib" ]; then
			LD_LIBRARY_PATH="$apk_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" exec "$apk_bin" mkpkg --files "$data_dir" "$@"
		else
			exec "$apk_bin" mkpkg --files "$data_dir" "$@"
		fi
	' -- "$data_dir" "$APK_BIN" "$APK_LIB_DIR" "$@"
}

# --- Package 1: tg-ws-proxy ---
PKG1_DATA="$WORK_DIR/pkg1_data"
PKG1_SCRIPTS="$WORK_DIR/pkg1_scripts"
mkdir -p "$PKG1_DATA/usr/bin" "$PKG1_DATA/etc/config" "$PKG1_DATA/etc/init.d" "$PKG1_SCRIPTS"

install -m 0755 "$BIN_PATH" "$PKG1_DATA/usr/bin/tg-ws-proxy"
install -m 0600 "$REPO_ROOT/openwrt/etc/config/tg-ws-proxy" "$PKG1_DATA/etc/config/tg-ws-proxy"
install -m 0755 "$REPO_ROOT/openwrt/etc/init.d/tg-ws-proxy" "$PKG1_DATA/etc/init.d/tg-ws-proxy"

cat > "$PKG1_SCRIPTS/post-install" <<'EOF'
#!/bin/sh
/etc/init.d/tg-ws-proxy enable >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$PKG1_SCRIPTS/post-install"

cat > "$PKG1_SCRIPTS/pre-deinstall" <<'EOF'
#!/bin/sh
/etc/init.d/tg-ws-proxy stop >/dev/null 2>&1 || true
/etc/init.d/tg-ws-proxy disable >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$PKG1_SCRIPTS/pre-deinstall"

PKG1_OUT="$DIST_DIR/tg-ws-proxy-${VERSION}-r${RELEASE}.apk"
run_apk_mkpkg "$PKG1_DATA" \
	--info "name:tg-ws-proxy" \
	--info "version:${VERSION}-r${RELEASE}" \
	--info "arch:${ARCH}" \
	--info "description:Lightweight static Zig MTProto-over-WebSocket proxy for Telegram" \
	--info "license:MIT" \
	--info "origin:tg-ws-proxy-zig" \
	--info "depends:ca-bundle" \
	--script "post-install:$PKG1_SCRIPTS/post-install" \
	--script "pre-deinstall:$PKG1_SCRIPTS/pre-deinstall" \
	--output "$PKG1_OUT"
echo "Created $PKG1_OUT"

# --- Package 2: luci-app-tg-ws-proxy ---
PKG2_DATA="$WORK_DIR/pkg2_data"
PKG2_SCRIPTS="$WORK_DIR/pkg2_scripts"
mkdir -p \
	"$PKG2_DATA/usr/share/luci/menu.d" \
	"$PKG2_DATA/usr/share/rpcd/acl.d" \
	"$PKG2_DATA/www/luci-static/resources/view/tg-ws-proxy" \
	"$PKG2_SCRIPTS"

install -m 0644 \
	"$REPO_ROOT/openwrt/luci/root/usr/share/luci/menu.d/luci-app-tg-ws-proxy.json" \
	"$PKG2_DATA/usr/share/luci/menu.d/luci-app-tg-ws-proxy.json"
install -m 0644 \
	"$REPO_ROOT/openwrt/luci/root/usr/share/rpcd/acl.d/luci-app-tg-ws-proxy.json" \
	"$PKG2_DATA/usr/share/rpcd/acl.d/luci-app-tg-ws-proxy.json"
install -m 0644 \
	"$REPO_ROOT/openwrt/luci/htdocs/luci-static/resources/view/tg-ws-proxy/config.js" \
	"$PKG2_DATA/www/luci-static/resources/view/tg-ws-proxy/config.js"

cat > "$PKG2_SCRIPTS/post-install" <<'EOF'
#!/bin/sh
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
rm -rf /tmp/luci-modulecache/*
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$PKG2_SCRIPTS/post-install"

cat > "$PKG2_SCRIPTS/post-deinstall" <<'EOF'
#!/bin/sh
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
rm -rf /tmp/luci-modulecache/*
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$PKG2_SCRIPTS/post-deinstall"

PKG2_OUT="$DIST_DIR/luci-app-tg-ws-proxy-${VERSION}-r${RELEASE}.apk"
run_apk_mkpkg "$PKG2_DATA" \
	--info "name:luci-app-tg-ws-proxy" \
	--info "version:${VERSION}-r${RELEASE}" \
	--info "arch:noarch" \
	--info "description:LuCI web interface for TG WS Proxy" \
	--info "license:MIT" \
	--info "origin:tg-ws-proxy-zig" \
	--info "depends:tg-ws-proxy luci-base" \
	--script "post-install:$PKG2_SCRIPTS/post-install" \
	--script "post-deinstall:$PKG2_SCRIPTS/post-deinstall" \
	--output "$PKG2_OUT"
echo "Created $PKG2_OUT"
