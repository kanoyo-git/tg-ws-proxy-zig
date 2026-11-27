#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
	echo "Usage: $0 <user@router-ip>"
	echo "Example: $0 root@192.168.1.1"
	exit 1
fi

TARGET="$1"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DIST_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)/dist"

PKG_MGR="$(ssh "$TARGET" 'if command -v apk >/dev/null 2>&1; then echo apk; elif command -v opkg >/dev/null 2>&1; then echo opkg; else echo none; fi')"

CORE_PKG=""
LUCI_PKG=""

if [ "$PKG_MGR" = "apk" ]; then
	for f in "$DIST_DIR"/tg-ws-proxy-*.apk; do
		[ -f "$f" ] && CORE_PKG="$f"
	done
	for f in "$DIST_DIR"/luci-app-tg-ws-proxy-*.apk; do
		[ -f "$f" ] && LUCI_PKG="$f"
	done
	if [ -z "$CORE_PKG" ] || [ -z "$LUCI_PKG" ]; then
		echo "Error: .apk packages not found in $DIST_DIR. Run ./scripts/build-apk.sh first." >&2
		exit 1
	fi
elif [ "$PKG_MGR" = "opkg" ]; then
	for f in "$DIST_DIR"/tg-ws-proxy_*_aarch64_cortex-a53.ipk; do
		[ -f "$f" ] && CORE_PKG="$f"
	done
	for f in "$DIST_DIR"/luci-app-tg-ws-proxy_*_all.ipk; do
		[ -f "$f" ] && LUCI_PKG="$f"
	done
	if [ -z "$CORE_PKG" ] || [ -z "$LUCI_PKG" ]; then
		echo "Error: .ipk packages not found in $DIST_DIR. Run ./scripts/build-ipk.sh first." >&2
		exit 1
	fi
else
	echo "Error: neither apk nor opkg found on $TARGET" >&2
	exit 1
fi

CORE_BASE="$(basename -- "$CORE_PKG")"
LUCI_BASE="$(basename -- "$LUCI_PKG")"

echo "Copying $PKG_MGR packages to $TARGET:/tmp/..."
if ! scp -O "$CORE_PKG" "$LUCI_PKG" "$TARGET:/tmp/" 2>/dev/null; then
	tar -C "$DIST_DIR" -cf - "$CORE_BASE" "$LUCI_BASE" | ssh "$TARGET" 'tar -C /tmp -xf -'
fi

echo "Installing packages on $TARGET via $PKG_MGR..."
ssh "$TARGET" "sh -c '
	set -eu
	if [ \"$PKG_MGR\" = \"apk\" ]; then
		apk add --allow-untrusted --force-overwrite \"/tmp/$CORE_BASE\" \"/tmp/$LUCI_BASE\"
	else
		opkg install --force-reinstall \"/tmp/$CORE_BASE\" \"/tmp/$LUCI_BASE\"
	fi
	rm -f \"/tmp/$CORE_BASE\" \"/tmp/$LUCI_BASE\"
'"

echo "Installation complete. Configure via LuCI (Services -> TG WS Proxy) or /etc/config/tg-ws-proxy."
