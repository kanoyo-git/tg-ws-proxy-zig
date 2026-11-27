const std = @import("std");
const builtin = @import("builtin");

pub const config = @import("config.zig");
pub const stats = @import("stats.zig");
pub const dpi = @import("dpi.zig");
pub const tls_client = @import("tls_client.zig");
pub const crypto = @import("crypto.zig");
pub const fake_tls = @import("fake_tls.zig");
pub const transport = @import("transport.zig");
pub const websocket = @import("websocket.zig");
pub const cf_balancer = @import("cf_balancer.zig");
pub const pool = @import("pool.zig");
pub const bridge = @import("bridge.zig");

const CLIENT_STACK_SIZE: usize = 512 * 1024;
const BAD_HANDSHAKE_DRAIN_TIMEOUT_MS: i32 = 10_000;
const BAD_HANDSHAKE_DRAIN_LIMIT: usize = 64 * 1024;

var g_shutdown_fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1);

fn handleShutdownSignal(_: i32) callconv(.c) void {
    const fd = g_shutdown_fd.load(.acquire);
    if (fd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(fd, std.mem.asBytes(&one), @sizeOf(u64));
    }
}

fn ignoreSigPipe(_: i32) callconv(.c) void {}

fn installSignals(shutdown_fd: i32) void {
    g_shutdown_fd.store(shutdown_fd, .release);

    const ign_sa: std.posix.Sigaction = .{
        .handler = .{ .handler = ignoreSigPipe },
        .mask = std.posix.empty_sigset,
        .flags = std.posix.SA.RESTART,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &ign_sa, null);

    const term_sa: std.posix.Sigaction = .{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.empty_sigset,
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &term_sa, null);
    std.posix.sigaction(std.posix.SIG.TERM, &term_sa, null);
}

fn isShuttingDown(shutdown_fd: i32) bool {
    if (shutdown_fd < 0) return false;
    var pfd = [_]std.posix.pollfd{.{
        .fd = shutdown_fd,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const n = std.posix.poll(&pfd, 0) catch return false;
    return n > 0 and (pfd[0].revents & std.posix.POLL.IN) != 0;
}

fn waitReadable(fd: std.posix.socket_t, shutdown_fd: i32, timeout_ms: i32) !bool {
    var pfds: [2]std.posix.pollfd = undefined;
    pfds[0] = .{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 };
    var nfds: usize = 1;
    if (shutdown_fd >= 0) {
        pfds[1] = .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 };
        nfds = 2;
    }
    const ready = try std.posix.poll(pfds[0..nfds], timeout_ms);
    if (ready == 0) return error.HandshakeTimeout;
    if (nfds == 2 and (pfds[1].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
        return false;
    }
    if (pfds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR) != 0) {
        return true;
    }
    return false;
}

fn readExactTimeout(
    fd: std.posix.socket_t,
    shutdown_fd: i32,
    out: []u8,
    timeout_ms: i64,
) !bool {
    const deadline = std.time.milliTimestamp() + timeout_ms;
    var pos: usize = 0;
    while (pos < out.len) {
        const rem = deadline - std.time.milliTimestamp();
        if (rem <= 0) return error.HandshakeTimeout;
        const ok = try waitReadable(fd, shutdown_fd, @intCast(@min(rem, std.math.maxInt(i32))));
        if (!ok) return false;
        const n = std.posix.read(fd, out[pos..]) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
        if (n == 0) return false;
        pos += n;
    }
    return true;
}

fn readByteTimeout(fd: std.posix.socket_t, shutdown_fd: i32, timeout_ms: i64) !?u8 {
    var b: [1]u8 = undefined;
    if (!try readExactTimeout(fd, shutdown_fd, &b, timeout_ms)) return null;
    return b[0];
}

fn readLineTimeout(
    fd: std.posix.socket_t,
    shutdown_fd: i32,
    buf: []u8,
    timeout_ms: i64,
) !?[]const u8 {
    const deadline = std.time.milliTimestamp() + timeout_ms;
    var len: usize = 0;
    while (len < buf.len) {
        const rem = deadline - std.time.milliTimestamp();
        if (rem <= 0) return error.HandshakeTimeout;
        const ok = try waitReadable(fd, shutdown_fd, @intCast(@min(rem, std.math.maxInt(i32))));
        if (!ok) return null;
        var ch: [1]u8 = undefined;
        const n = std.posix.read(fd, &ch) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
        if (n == 0) return null;
        buf[len] = ch[0];
        len += 1;
        if (ch[0] == '\n') break;
    }
    return buf[0..len];
}

fn drainBadHandshake(fd: std.posix.socket_t, shutdown_fd: i32) void {
    const deadline = std.time.milliTimestamp() + BAD_HANDSHAKE_DRAIN_TIMEOUT_MS;
    var remaining: usize = BAD_HANDSHAKE_DRAIN_LIMIT;
    var tmp: [4096]u8 = undefined;
    while (remaining > 0) {
        const rem = deadline - std.time.milliTimestamp();
        if (rem <= 0) break;
        const ok = waitReadable(fd, shutdown_fd, @intCast(@min(rem, std.math.maxInt(i32)))) catch break;
        if (!ok) break;
        const want = @min(tmp.len, remaining);
        const n = std.posix.read(fd, tmp[0..want]) catch break;
        if (n == 0) break;
        remaining -= n;
    }
}

fn formatPeerLabel(addr: std.net.Address, buf: *[64]u8) []const u8 {
    switch (addr.any.family) {
        std.posix.AF.INET => {
            const ip: [4]u8 = @bitCast(addr.in.sa.addr);
            const port = std.mem.bigToNative(u16, addr.in.sa.port);
            return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{ ip[0], ip[1], ip[2], ip[3], port }) catch "?";
        },
        std.posix.AF.INET6 => {
            const port = std.mem.bigToNative(u16, addr.in6.sa.port);
            return std.fmt.bufPrint(buf, "[ipv6]:{d}", .{port}) catch "?";
        },
        else => return "?",
    }
}

const ServerCtx = struct {
    allocator: std.mem.Allocator,
    cfg: *const config.ProxyConfig,
    ca_store: *const transport.CaStore,
    stats_ptr: *stats.Stats,
    balancer: *cf_balancer.Balancer,
    cf_state: *cf_balancer.CfWsState,
    replay_cache: *fake_tls.ReplayCache,
    ws_pool: *pool.WsPool,
    cf_worker_pool: *pool.CfWorkerPool,
    tcp_backoff: *bridge.TcpBackoff,
    profiled_appdata_len: ?u16,
    shutdown_fd: i32,
    active_workers: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
};

const ClientArgs = struct {
    ctx: *ServerCtx,
    client_fd: std.posix.socket_t,
    peer_addr: std.net.Address,
};

fn clientWorkerMain(cargs: ClientArgs) void {
    const srv = cargs.ctx;
    const alloc = srv.allocator;
    const client_fd = cargs.client_fd;
    defer {
        std.posix.close(client_fd);
        stats.Stats.dec(&srv.stats_ptr.connections_active);
        _ = srv.active_workers.fetchSub(1, .release);
    }

    var label_buf: [64]u8 = undefined;
    var label = formatPeerLabel(cargs.peer_addr, &label_buf);

    transport.setSockOpts(client_fd, srv.cfg.buffer_size, null);

    // 1. Optional PROXY protocol v1 line
    var pp_buf: [256]u8 = undefined;
    if (srv.cfg.proxy_protocol) {
        const pp_line = (readLineTimeout(client_fd, srv.shutdown_fd, &pp_buf, 10_000) catch |err| {
            config.logDebug("[{s}] PROXY header error: {s}", .{ label, @errorName(err) });
            return;
        }) orelse {
            config.logDebug("[{s}] disconnected during PROXY header", .{label});
            return;
        };
        const trimmed = std.mem.trim(u8, pp_line, " \t\r\n");
        if (std.mem.startsWith(u8, trimmed, "PROXY ")) {
            var it = std.mem.tokenizeScalar(u8, trimmed, ' ');
            _ = it.next(); // PROXY
            _ = it.next(); // TCP4/TCP6
            const src_ip = it.next();
            _ = it.next(); // dst_ip
            const src_port = it.next();
            if (src_ip != null and src_port != null) {
                label = std.fmt.bufPrint(&label_buf, "{s}:{s}", .{ src_ip.?, src_port.? }) catch label;
            }
            config.logDebug("[{s}] PROXY protocol: {s}", .{ label, trimmed });
        } else {
            config.logDebug("[{s}] expected PROXY header, got: {s}", .{ label, trimmed[0..@min(trimmed.len, 60)] });
        }
    }

    // 2. First byte / FakeTLS or plain obfs2 handshake
    const first_byte = (readByteTimeout(client_fd, srv.shutdown_fd, 10_000) catch |err| {
        if (err == error.HandshakeTimeout) {
            config.logWarn("[{s}] timeout during handshake", .{label});
        } else {
            config.logDebug("[{s}] handshake read error: {s}", .{ label, @errorName(err) });
        }
        return;
    }) orelse {
        config.logDebug("[{s}] client disconnected before handshake", .{label});
        return;
    };

    var use_fake_tls = false;
    var tls_decoder: fake_tls.FakeTlsDecoder = .{};
    defer tls_decoder.deinit(alloc);
    var pending_clt: std.ArrayListUnmanaged(u8) = .empty;
    defer pending_clt.deinit(alloc);
    var handshake: [crypto.HANDSHAKE_LEN]u8 = undefined;

    const masking = srv.cfg.fake_tls_domain;
    if (first_byte == fake_tls.TLS_RECORD_HANDSHAKE and masking.len > 0) {
        var hdr_rest: [4]u8 = undefined;
        const hdr_ok = readExactTimeout(client_fd, srv.shutdown_fd, &hdr_rest, 10_000) catch |err| {
            config.logDebug("[{s}] TLS record header error: {s}", .{ label, @errorName(err) });
            return;
        };
        if (!hdr_ok) {
            config.logDebug("[{s}] incomplete TLS record header", .{label});
            return;
        }

        const record_len: usize = std.mem.readInt(u16, hdr_rest[2..4], .big);
        if (record_len > 32 * 1024) {
            config.logWarn("[{s}] oversized ClientHello record: {d}", .{ label, record_len });
            return;
        }

        const client_hello = alloc.alloc(u8, 5 + record_len) catch return;
        defer alloc.free(client_hello);
        client_hello[0] = first_byte;
        @memcpy(client_hello[1..5], &hdr_rest);

        const body_ok = readExactTimeout(client_fd, srv.shutdown_fd, client_hello[5..], 10_000) catch |err| {
            config.logDebug("[{s}] TLS record body error: {s}", .{ label, @errorName(err) });
            return;
        };
        if (!body_ok) {
            config.logDebug("[{s}] incomplete TLS record body", .{label});
            return;
        }

        const tls_res = fake_tls.verifyClientHello(client_hello, &srv.cfg.secret, std.time.timestamp());
        const replayed = if (tls_res) |vr|
            !(srv.replay_cache.firstSeen(alloc, vr.client_random) catch true)
        else
            false;

        if (tls_res == null or replayed) {
            config.logDebug(
                "[{s}] Fake TLS {s} (size={d} rec={d}) -> masking",
                .{ label, if (replayed) "hello replayed" else "verify failed", client_hello.len, record_len },
            );
            fake_tls.proxyToMaskingDomain(
                alloc,
                client_fd,
                client_hello,
                masking,
                srv.shutdown_fd,
                srv.stats_ptr,
                label,
            );
            return;
        }

        const vr = tls_res.?;
        config.logDebug("[{s}] Fake TLS handshake ok (ts={d})", .{ label, vr.timestamp });

        const hello_info = fake_tls.parseClientHello(client_hello);
        const server_hello = fake_tls.buildServerHello(
            alloc,
            &srv.cfg.secret,
            vr.client_random,
            vr.session_id,
            hello_info,
            srv.profiled_appdata_len,
        ) catch return;
        defer alloc.free(server_hello);

        const delay_ms = std.crypto.random.intRangeAtMost(
            u64,
            fake_tls.SERVER_HELLO_DELAY_MIN_MS,
            fake_tls.SERVER_HELLO_DELAY_MAX_MS,
        );
        std.Thread.sleep(delay_ms * std.time.ns_per_ms);

        bridge.writeAllSocket(client_fd, server_hello, 10_000) catch return;
        use_fake_tls = true;

        // Read wrapped TLS AppData records until we have >= 64 bytes of obfs2 init
        const deadline = std.time.milliTimestamp() + 10_000;
        var tmp_buf: [4096]u8 = undefined;
        while (pending_clt.items.len < crypto.HANDSHAKE_LEN) {
            if (tls_decoder.isEof()) {
                config.logDebug("[{s}] incomplete obfs2 init inside TLS", .{label});
                return;
            }
            const rem = deadline - std.time.milliTimestamp();
            if (rem <= 0) {
                config.logWarn("[{s}] timeout waiting obfs2 init inside TLS", .{label});
                return;
            }
            const ok = waitReadable(client_fd, srv.shutdown_fd, @intCast(@min(rem, std.math.maxInt(i32)))) catch return;
            if (!ok) return;
            const n = std.posix.read(client_fd, &tmp_buf) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => return,
            };
            if (n == 0) {
                config.logDebug("[{s}] incomplete obfs2 init inside TLS", .{label});
                return;
            }
            tls_decoder.feed(alloc, tmp_buf[0..n], &pending_clt) catch return;
        }

        @memcpy(&handshake, pending_clt.items[0..crypto.HANDSHAKE_LEN]);
        const tail_len = pending_clt.items.len - crypto.HANDSHAKE_LEN;
        if (tail_len > 0) {
            std.mem.copyForwards(u8, pending_clt.items[0..tail_len], pending_clt.items[crypto.HANDSHAKE_LEN..]);
        }
        pending_clt.shrinkRetainingCapacity(tail_len);
    } else if (masking.len > 0) {
        config.logDebug("[{s}] non-TLS byte 0x{x:0>2} -> HTTP redirect", .{ label, first_byte });
        var redir_buf: [512]u8 = undefined;
        const redir = std.fmt.bufPrint(
            &redir_buf,
            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{s}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            .{masking},
        ) catch return;
        bridge.writeAllSocket(client_fd, redir, 5000) catch {};
        return;
    } else {
        handshake[0] = first_byte;
        const ok = readExactTimeout(client_fd, srv.shutdown_fd, handshake[1..], 10_000) catch |err| {
            if (err == error.HandshakeTimeout) {
                config.logWarn("[{s}] timeout during handshake", .{label});
            }
            return;
        };
        if (!ok) {
            config.logDebug("[{s}] client disconnected before handshake", .{label});
            return;
        }
    }

    // 3. Validate obfs2 handshake
    const hs_res = crypto.tryHandshake(&handshake, &srv.cfg.secret) orelse {
        stats.Stats.inc(&srv.stats_ptr.connections_bad);
        config.logWarn("[{s}] bad handshake (wrong secret or proto)", .{label});
        drainBadHandshake(client_fd, srv.shutdown_fd);
        return;
    };

    var dc: i32 = @intCast(hs_res.dc_id);
    const is_test_dc = srv.cfg.force_test_dc or dc >= 10000;
    if (dc >= 10000) {
        config.logInfo("[{s}] test DC{d} -> DC{d}", .{ label, dc, dc - 10000 });
        dc -= 10000;
    }
    if (dc <= 0 or dc > 32767) {
        stats.Stats.inc(&srv.stats_ptr.connections_bad);
        return;
    }
    const dc_idx: i16 = if (hs_res.is_media) -@as(i16, @intCast(dc)) else @as(i16, @intCast(dc));
    const media_tag = if (hs_res.is_media) " media" else "";

    config.logDebug(
        "[{s}] handshake ok: DC{d}{s} proto=0x{x:0>8}",
        .{ label, dc, media_tag, hs_res.proto_int },
    );

    const relay_init = crypto.generateRelayInit(hs_res.proto_tag, dc_idx);
    var crypto_ctx = crypto.CryptoCtx.init(hs_res.dec_prekey_and_iv, srv.cfg.secret, relay_init);
    var splitter = crypto.MsgSplitter.init(hs_res.proto_int);
    defer splitter.deinit(alloc);

    // 4. Try pooled WS first; on pool miss (or stale socket), open an on-demand
    //    direct/fronted WS to target DC IP before falling back to Cloudflare.
    var active_ws: ?pool.WsPoolResult = null;
    if (srv.ws_pool.get(dc, hs_res.is_media, is_test_dc)) |pooled| {
        if (pooled.ws.sendInit(&relay_init)) |_| {
            config.logInfo("[{s}] DC{d}{s} -> WS pool hit", .{ label, dc, media_tag });
            active_ws = pooled;
        } else |err| {
            config.logDebug("[{s}] pooled WS sendInit failed: {s}", .{ label, @errorName(err) });
            pooled.ws.closeAndDestroy();
        }
    }

    if (active_ws == null) {
        if (srv.cfg.getDcRedirect(dc)) |target_ip| {
            const ws_path = if (is_test_dc) config.WS_PATH_TEST else config.WS_PATH;
            if (srv.ws_pool.connectOne(target_ip, dc, hs_res.is_media, ws_path)) |direct_res| {
                if (direct_res.ws.sendInit(&relay_init)) |_| {
                    config.logInfo("[{s}] DC{d}{s} -> WS direct connect", .{ label, dc, media_tag });
                    active_ws = direct_res;
                } else |err| {
                    config.logDebug("[{s}] direct WS sendInit failed: {s}", .{ label, @errorName(err) });
                    direct_res.ws.closeAndDestroy();
                }
            }
        }
    }

    if (active_ws) |ws_res| {
        stats.Stats.inc(&srv.stats_ptr.connections_ws);
        bridge.bridgeWsReencrypt(
            alloc,
            client_fd,
            use_fake_tls,
            &tls_decoder,
            pending_clt.items,
            ws_res.ws,
            &crypto_ctx,
            &splitter,
            srv.shutdown_fd,
            srv.stats_ptr,
            srv.cfg.stall_timeout_s,
            .{ .ws_pool = .{
                .pool_ptr = srv.ws_pool,
                .dc = dc,
                .is_media = hs_res.is_media,
                .is_test_dc = is_test_dc,
                .route = ws_res.route,
            } },
            label,
            dc,
            hs_res.is_media,
        );
        return;
    }

    config.logInfo("[{s}] DC{d}{s} WS pool unavailable -> fallback", .{ label, dc, media_tag });
    const ok = bridge.doFallback(
        alloc,
        srv.cfg,
        srv.ca_store,
        srv.stats_ptr,
        srv.balancer,
        srv.cf_state,
        srv.cf_worker_pool,
        srv.tcp_backoff,
        client_fd,
        use_fake_tls,
        &tls_decoder,
        pending_clt.items,
        &relay_init,
        label,
        dc,
        is_test_dc,
        hs_res.is_media,
        &crypto_ctx,
        &splitter,
        srv.shutdown_fd,
    );
    if (ok) {
        config.logInfo("[{s}] DC{d}{s} fallback closed", .{ label, dc, media_tag });
    } else {
        config.logWarn("[{s}] DC{d}{s} no fallback available", .{ label, dc, media_tag });
    }
}

fn statsLoggerMain(srv: *ServerCtx) void {
    var summary_buf: [512]u8 = undefined;
    while (!isShuttingDown(srv.shutdown_fd)) {
        var pfd = [_]std.posix.pollfd{.{
            .fd = srv.shutdown_fd,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const n = std.posix.poll(&pfd, 60_000) catch break;
        if (n > 0) break;
        const summary = srv.stats_ptr.formatSummary(&summary_buf);
        config.logInfo("stats: {s}", .{summary});
    }
}

fn createListenSocket(host: []const u8, port: u16) !std.posix.socket_t {
    const addr = try std.net.Address.parseIp(host, port);
    const sock_type = std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
    const fd = try std.posix.socket(addr.any.family, sock_type, std.posix.IPPROTO.TCP);
    errdefer std.posix.close(fd);

    const one: i32 = 1;
    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&one));
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};

    try std.posix.bind(fd, &addr.any, addr.getOsSockLen());
    try std.posix.listen(fd, 128);
    return fd;
}

pub fn main() !void {
    var gpa = if (builtin.mode == .Debug) std.heap.GeneralPurposeAllocator(.{}){} else {};
    defer if (builtin.mode == .Debug) {
        _ = gpa.deinit();
    };
    const allocator = if (builtin.mode == .Debug) gpa.allocator() else std.heap.smp_allocator;

    const argv = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, argv);

    var parsed = config.parseCliArgs(allocator, argv) catch |err| {
        var err_buf: [128]u8 = undefined;
        const msg = std.fmt.bufPrint(&err_buf, "Argument error: {s}\n", .{@errorName(err)}) catch "Argument error\n";
        _ = std.io.getStdErr().writeAll(msg) catch {};
        config.printUsage();
        std.process.exit(1);
    };
    defer parsed.cfg.deinit();

    if (parsed.result == .help) {
        config.printUsage();
        return;
    }

    const cfg = &parsed.cfg;
    config.initLogger(allocator, cfg.verbose, cfg.log_file, cfg.log_max_bytes, cfg.log_backups);
    defer config.deinitLogger();

    if (cfg.secret_generated) {
        config.logInfo("Generated secret: {s}", .{&cfg.secret_hex});
    }

    const shutdown_fd = try std.posix.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    defer std.posix.close(shutdown_fd);
    installSignals(shutdown_fd);

    var ca_store = transport.CaStore.init(allocator, cfg.ca_file);
    defer ca_store.deinit(allocator);

    var st: stats.Stats = .{};

    var balancer = if (cfg.cfproxy_user_domains.items.len > 0)
        try cf_balancer.Balancer.init(allocator, cfg.cfproxy_user_domains.items)
    else
        try cf_balancer.Balancer.init(allocator, &cf_balancer.CFPROXY_DEFAULT_DOMAINS);
    defer balancer.deinit();

    var cf_state = cf_balancer.CfWsState.init(allocator);
    defer cf_state.deinit();

    var replay_cache = fake_tls.ReplayCache.init();
    defer replay_cache.deinit(allocator);

    var tcp_backoff = bridge.TcpBackoff.init(allocator);
    defer tcp_backoff.deinit();

    var ws_pool = pool.WsPool.init(allocator, cfg, &ca_store, &st);
    defer ws_pool.deinit();

    var cf_worker_pool = pool.CfWorkerPool.init(allocator, cfg, &ca_store, &st);
    defer cf_worker_pool.deinit();

    // Probe FakeTLS domain before binding listener so a self-referencing domain fails fast
    var profiled_appdata_len: ?u16 = null;
    if (cfg.fake_tls_domain.len > 0) {
        profiled_appdata_len = fake_tls.probeAppdataLen(allocator, cfg.fake_tls_domain, 5000);
        if (profiled_appdata_len) |plen| {
            config.logInfo("Fake TLS profile: first encrypted record {d} bytes", .{plen});
        } else {
            config.logWarn("Fake TLS profile unavailable, ServerHello uses random record sizes", .{});
        }
    }

    const listen_fd = try createListenSocket(cfg.host, cfg.port);
    defer std.posix.close(listen_fd);

    // Startup banner
    var link_host_buf: [64]u8 = undefined;
    const link_host = config.getLinkHost(cfg.host, &link_host_buf);
    config.logInfo("============================================================", .{});
    config.logInfo("  Telegram MTProto WS Bridge Proxy (Zig)", .{});
    config.logInfo("  Listening on   {s}:{d}", .{ cfg.host, cfg.port });
    config.logInfo("  Secret:        {s}", .{&cfg.secret_hex});
    if (cfg.fake_tls_domain.len > 0) {
        config.logInfo("  Fake TLS:      {s}", .{cfg.fake_tls_domain});
    }
    config.logInfo("  Target DC IPs:", .{});
    inline for ([_]i32{ 1, 2, 3, 4, 5, 203 }) |dc_num| {
        if (cfg.getDcRedirect(dc_num)) |ip| {
            config.logInfo("    DC{d}: {s}", .{ dc_num, ip });
        }
    }
    if (cfg.fallback_cfproxy) {
        if (cfg.cfproxy_user_domains.items.len > 0) {
            config.logInfo("  CF proxy:      enabled ({d} custom domain(s))", .{cfg.cfproxy_user_domains.items.len});
        } else {
            config.logInfo("  CF proxy:      enabled (auto)", .{});
        }
    }
    if (cfg.cfproxy_worker_domains.items.len > 0) {
        config.logInfo("  CF worker:     enabled ({d} domain(s))", .{cfg.cfproxy_worker_domains.items.len});
    }
    if (cfg.disable_secure) {
        config.logInfo("  No secure:     enabled (port 80 for CF proxy/worker)", .{});
    }
    config.logInfo(
        "  DPI bypass:    mode={s} delay={d}ms mss={d} http_split={} stall={d}s buf_kb={d}",
        .{
            cfg.dpi_cfg.mode.toString(),
            cfg.dpi_cfg.split_delay_ms,
            cfg.dpi_cfg.mss,
            cfg.dpi_cfg.http_split,
            cfg.stall_timeout_s,
            cfg.buffer_size / 1024,
        },
    );
    config.logInfo("============================================================", .{});
    config.logInfo("  Connect:", .{});
    if (cfg.fake_tls_domain.len > 0) {
        var dom_hex_buf: [512]u8 = undefined;
        const dom_hex = std.fmt.bufPrint(&dom_hex_buf, "{}", .{std.fmt.fmtSliceHexLower(cfg.fake_tls_domain)}) catch "";
        config.logInfo("    tg://proxy?server={s}&port={d}&secret=ee{s}{s}", .{ link_host, cfg.port, &cfg.secret_hex, dom_hex });
    } else {
        config.logInfo("    tg://proxy?server={s}&port={d}&secret=dd{s}", .{ link_host, cfg.port, &cfg.secret_hex });
    }
    config.logInfo("============================================================", .{});

    var srv_ctx: ServerCtx = .{
        .allocator = allocator,
        .cfg = cfg,
        .ca_store = &ca_store,
        .stats_ptr = &st,
        .balancer = &balancer,
        .cf_state = &cf_state,
        .replay_cache = &replay_cache,
        .ws_pool = &ws_pool,
        .cf_worker_pool = &cf_worker_pool,
        .tcp_backoff = &tcp_backoff,
        .profiled_appdata_len = profiled_appdata_len,
        .shutdown_fd = shutdown_fd,
    };

    ws_pool.warmup();
    cf_worker_pool.warmup();

    const stats_thread = std.Thread.spawn(.{ .stack_size = 128 * 1024 }, statsLoggerMain, .{&srv_ctx}) catch null;

    // Accept loop
    while (!isShuttingDown(shutdown_fd)) {
        var pfds = [_]std.posix.pollfd{
            .{ .fd = listen_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 },
        };
        const ready = std.posix.poll(&pfds, 1000) catch |err| {
            config.logErr("Accept poll error: {s}", .{@errorName(err)});
            break;
        };
        if (ready == 0) continue;
        if (pfds[1].revents & std.posix.POLL.IN != 0) break;

        if (pfds[0].revents & std.posix.POLL.IN != 0) {
            while (!isShuttingDown(shutdown_fd)) {
                var peer_addr: std.net.Address = .{ .any = undefined };
                var addr_len: std.posix.socklen_t = @sizeOf(std.net.Address);
                const client_fd = std.posix.accept(
                    listen_fd,
                    &peer_addr.any,
                    &addr_len,
                    std.posix.SOCK.CLOEXEC,
                ) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => {
                        config.logWarn("accept error: {s}", .{@errorName(err)});
                        break;
                    },
                };

                stats.Stats.inc(&st.connections_total);
                stats.Stats.inc(&st.connections_active);
                _ = srv_ctx.active_workers.fetchAdd(1, .release);

                const th = std.Thread.spawn(.{ .stack_size = CLIENT_STACK_SIZE }, clientWorkerMain, .{ClientArgs{
                    .ctx = &srv_ctx,
                    .client_fd = client_fd,
                    .peer_addr = peer_addr,
                }}) catch |err| {
                    std.posix.close(client_fd);
                    stats.Stats.dec(&st.connections_active);
                    _ = srv_ctx.active_workers.fetchSub(1, .release);
                    config.logWarn("spawn client worker failed: {s}", .{@errorName(err)});
                    continue;
                };
                th.detach();
            }
        }
    }

    // Shutdown cleanly
    ws_pool.close();
    cf_worker_pool.close();
    if (stats_thread) |t| t.join();

    // Wait up to 2s for active client threads to finish closing cleanly
    const wait_deadline = std.time.milliTimestamp() + 2000;
    while (srv_ctx.active_workers.load(.acquire) > 0 and std.time.milliTimestamp() < wait_deadline) {
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }

    var final_buf: [512]u8 = undefined;
    config.logInfo("Shutting down. Final stats: {s}", .{st.formatSummary(&final_buf)});
}

test {
    _ = config;
    _ = stats;
    _ = dpi;
    _ = tls_client;
    _ = crypto;
    _ = fake_tls;
    _ = transport;
    _ = websocket;
    _ = cf_balancer;
    _ = pool;
    _ = bridge;
}
