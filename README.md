# tg-ws-proxy-zig

> **Note:** This project is **vibecoded** (AI-generated Zig rewrite of [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)). Review and audit before running in production.

Lightweight, statically linked MTProto-over-WebSocket proxy for Telegram written in **Zig 0.14.1** with a **LuCI** web UI for **OpenWrt** routers (`~1.1 MB` static binary, `~1.6–3 MB` RSS RAM on Cudy WR3000H v1 / `aarch64_cortex-a53`).

## Features

- MTProto `dd` (obfs2) and FakeTLS `ee` (`--fake-tls-domain`) client support
- Pooled + on-demand direct/domain-fronted WebSocket connections (`wss://kws*.web.telegram.org/apiws`)
- Fallback chain: Cloudflare Workers → Cloudflare Proxy WS → direct TCP
- Pure-userspace DPI bypass (compatible with MediaTek HNAT/WED, no `nftables`/raw sockets):
  - 3-record TLS `ClientHello` SNI-midpoint fragmentation + TCP segment split (`tlsrec+split`)
  - HTTP `:80` `Host` split + optional header case randomization
  - 16 KB stall/freeze detection with automatic SNI/route cooldown & rotation
  - `--buf-kb 0` preserves Linux kernel TCP auto-tuning
- OpenWrt UCI/`procd` service and LuCI UI (`Services -> TG WS Proxy`)

## Install (OpenWrt)

**OpenWrt 25.12+ (`apk`):**

```sh
apk add --allow-untrusted tg-ws-proxy-*.apk luci-app-tg-ws-proxy-*.apk
```

**OpenWrt 24.10 (`opkg`):**

```sh
opkg install tg-ws-proxy_*_aarch64_cortex-a53.ipk luci-app-tg-ws-proxy_*_all.ipk
```

Or deploy directly over SSH after building packages:

```sh
./scripts/install-router.sh root@192.168.1.1
```

## Build

Requires **Zig 0.14.1** (`fakeroot` and host `apk` tools for `.apk` packaging).

```sh
# Run tests
zig build test

# Cross-compile for OpenWrt (aarch64_cortex-a53 with hardware AES/SHA2 + generic fallback)
zig build openwrt

# Build OpenWrt .apk / .ipk packages into dist/
./scripts/build-apk.sh
./scripts/build-ipk.sh

# Without hardware AES/SHA2 instructions:
# TARGET_CPU=cortex_a53-aes-sha2 ./scripts/build-apk.sh
```

## Credits & License

Rewritten from [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy). Released under the [MIT License](LICENSE).
