const std = @import("std");
const config = @import("config.zig");
const stats = @import("stats.zig");
const crypto = @import("crypto.zig");
const fake_tls = @import("fake_tls.zig");
const dpi = @import("dpi.zig");
const transport = @import("transport.zig");
const websocket = @import("websocket.zig");
const cf_balancer = @import("cf_balancer.zig");
const pool = @import("pool.zig");

pub const TcpBackoff = struct {
    pub const INITIAL_S: i64 = 30;
    pub const MAX_S: i64 = 3600;

    allocator: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    failures: std.StringHashMapUnmanaged(u32) = .empty,
    retry_after_ms: std.StringHashMapUnmanaged(i64) = .empty,
    connecting: std.StringHashMapUnmanaged(void) = .empty,

    pub fn init(allocator: std.mem.Allocator) TcpBackoff {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *TcpBackoff) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.clearAllLocked();
    }

    pub fn reset(self: *TcpBackoff) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.clearAllLocked();
    }

    fn clearMapKeys(allocator: std.mem.Allocator, map: anytype) void {
        var kit = map.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        map.deinit(allocator);
    }

    fn clearAllLocked(self: *TcpBackoff) void {
        clearMapKeys(self.allocator, &self.failures);
        self.failures = .empty;
        clearMapKeys(self.allocator, &self.retry_after_ms);
        self.retry_after_ms = .empty;
        clearMapKeys(self.allocator, &self.connecting);
        self.connecting = .empty;
    }

    fn makeKeyStack(buf: *[96]u8, dst: []const u8, port: u16) ?[]const u8 {
        return std.fmt.bufPrint(buf, "{s}:{d}", .{ dst, port }) catch null;
    }

    pub fn tryBegin(self: *TcpBackoff, dst: []const u8, port: u16) bool {
        var kbuf: [96]u8 = undefined;
        const stack_key = makeKeyStack(&kbuf, dst, port) orelse return false;

        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.connecting.contains(stack_key)) return false;
        if (self.retry_after_ms.get(stack_key)) |until_ms| {
            if (std.time.milliTimestamp() < until_ms) return false;
        }

        const owned = self.allocator.dupe(u8, stack_key) catch return false;
        const gop = self.connecting.getOrPut(self.allocator, owned) catch {
            self.allocator.free(owned);
            return false;
        };
        if (gop.found_existing) self.allocator.free(owned);
        return true;
    }

    pub fn finishAttemptSuccess(self: *TcpBackoff, dst: []const u8, port: u16) void {
        var kbuf: [96]u8 = undefined;
        const stack_key = makeKeyStack(&kbuf, dst, port) orelse return;

        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.connecting.fetchRemove(stack_key)) |kv| self.allocator.free(kv.key);
        if (self.failures.fetchRemove(stack_key)) |kv| self.allocator.free(kv.key);
        if (self.retry_after_ms.fetchRemove(stack_key)) |kv| self.allocator.free(kv.key);
    }

    pub fn finishAttemptFailure(self: *TcpBackoff, dst: []const u8, port: u16) i64 {
        var kbuf: [96]u8 = undefined;
        const stack_key = makeKeyStack(&kbuf, dst, port) orelse return INITIAL_S;

        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.connecting.fetchRemove(stack_key)) |kv| self.allocator.free(kv.key);

        const prev_f = self.failures.get(stack_key) orelse 0;
        const next_f = prev_f +| 1;

        if (self.failures.getEntry(stack_key)) |entry| {
            entry.value_ptr.* = next_f;
        } else {
            const kdup = self.allocator.dupe(u8, stack_key) catch return INITIAL_S;
            self.failures.put(self.allocator, kdup, next_f) catch {
                self.allocator.free(kdup);
            };
        }

        const shift: u6 = @intCast(@min(next_f - 1, 7));
        const delay_s: i64 = @min(INITIAL_S * (@as(i64, 1) << shift), MAX_S);
        const until_ms = std.time.milliTimestamp() + delay_s * 1000;

        if (self.retry_after_ms.getEntry(stack_key)) |entry| {
            entry.value_ptr.* = until_ms;
        } else {
            const kdup = self.allocator.dupe(u8, stack_key) catch return delay_s;
            self.retry_after_ms.put(self.allocator, kdup, until_ms) catch {
                self.allocator.free(kdup);
            };
        }
        return delay_s;
    }
};

pub const WsThrottleTarget = union(enum) {
    none,
    ws_pool: struct {
        pool_ptr: *pool.WsPool,
        dc: i32,
        is_media: bool,
        is_test_dc: bool,
        route: pool.RouteInfo,
    },
    cf_state: struct {
        state: *cf_balancer.CfWsState,
        domain: []const u8,
        use_tls: bool,
    },
};

fn triggerThrottle(target: WsThrottleTarget, label: []const u8) void {
    switch (target) {
        .none => {},
        .ws_pool => |wp| wp.pool_ptr.reportThrottle(wp.dc, wp.is_media, wp.is_test_dc, wp.route),
        .cf_state => |cf| cf.state.reportThrottle(cf.domain, cf.use_tls, label),
    }
}

pub fn writeAllSocket(fd: std.posix.socket_t, data: []const u8, timeout_ms: i32) !void {
    var written: usize = 0;
    while (written < data.len) {
        const n = std.posix.write(fd, data[written..]) catch |err| switch (err) {
            error.WouldBlock => {
                var pfd = [_]std.posix.pollfd{.{
                    .fd = fd,
                    .events = std.posix.POLL.OUT,
                    .revents = 0,
                }};
                const ready = try std.posix.poll(&pfd, timeout_ms);
                if (ready == 0) return error.WriteTimeout;
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.BrokenPipe;
        written += n;
    }
}

fn sendClientPayload(client_fd: std.posix.socket_t, use_fake_tls: bool, data: []const u8) !void {
    if (data.len == 0) return;
    if (use_fake_tls) {
        try fake_tls.writeTlsRecords(client_fd, data);
    } else {
        try writeAllSocket(client_fd, data, 15_000);
    }
}

fn sendUpstreamChunk(
    allocator: std.mem.Allocator,
    ws: *websocket.RawWebSocket,
    ctx: *crypto.CryptoCtx,
    splitter_opt: ?*crypto.MsgSplitter,
    chunk: []const u8,
    stats_ptr: *stats.Stats,
    up_bytes: *u64,
    up_packets: *u64,
    first_up_ms: *?i64,
) !void {
    if (chunk.len == 0) return;
    if (first_up_ms.* == null) first_up_ms.* = std.time.milliTimestamp();
    stats.Stats.add(&stats_ptr.bytes_up, chunk.len);
    up_bytes.* += chunk.len;
    up_packets.* += 1;

    const cipher_buf = try allocator.alloc(u8, chunk.len);
    defer allocator.free(cipher_buf);
    ctx.clt_dec.xorCopy(cipher_buf, chunk);

    if (splitter_opt) |splitter| {
        const plain_buf = try allocator.dupe(u8, cipher_buf);
        defer allocator.free(plain_buf);
        ctx.tg_enc.xorInPlace(cipher_buf);

        var parts: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (parts.items) |p| allocator.free(p);
            parts.deinit(allocator);
        }
        try splitter.split(allocator, cipher_buf, plain_buf, &parts);
        if (parts.items.len == 1) {
            try ws.sendBinary(parts.items[0]);
        } else if (parts.items.len > 1) {
            try ws.sendBatch(parts.items);
        }
    } else {
        ctx.tg_enc.xorInPlace(cipher_buf);
        try ws.sendBinary(cipher_buf);
    }
}

fn flushSplitter(
    allocator: std.mem.Allocator,
    ws: *websocket.RawWebSocket,
    splitter_opt: ?*crypto.MsgSplitter,
) void {
    const splitter = splitter_opt orelse return;
    const tail = splitter.flush(allocator) catch return;
    if (tail) |t| {
        defer allocator.free(t);
        ws.sendBinary(t) catch {};
    }
}

fn freeWsEvents(allocator: std.mem.Allocator, events: *std.ArrayListUnmanaged(websocket.WsEvent)) void {
    for (events.items) |ev| {
        websocket.RawWebSocket.freeEvent(allocator, ev);
    }
    events.clearRetainingCapacity();
}

pub fn bridgeWsReencrypt(
    allocator: std.mem.Allocator,
    client_fd: std.posix.socket_t,
    use_fake_tls: bool,
    tls_decoder: *fake_tls.FakeTlsDecoder,
    initial_client_bytes: []const u8,
    ws: *websocket.RawWebSocket,
    ctx: *crypto.CryptoCtx,
    splitter_opt: ?*crypto.MsgSplitter,
    shutdown_fd: std.posix.fd_t,
    stats_ptr: *stats.Stats,
    stall_timeout_s: u32,
    throttle_target: WsThrottleTarget,
    label: []const u8,
    dc: i32,
    is_media: bool,
) void {
    defer ws.closeAndDestroy();

    var dc_tag_buf: [24]u8 = undefined;
    const dc_tag = if (dc != 0)
        std.fmt.bufPrint(&dc_tag_buf, "DC{d}{s}", .{ dc, if (is_media) "m" else "" }) catch "DC?"
    else
        "DC?";

    var up_bytes: u64 = 0;
    var down_bytes: u64 = 0;
    var up_packets: u64 = 0;
    var down_packets: u64 = 0;
    const start_ms = std.time.milliTimestamp();
    var first_up_ms: ?i64 = null;
    var last_down_ms: i64 = start_ms;
    var close_reason: []const u8 = "normal";

    var events: std.ArrayListUnmanaged(websocket.WsEvent) = .empty;
    defer {
        freeWsEvents(allocator, &events);
        events.deinit(allocator);
    }
    var decoded_clt: std.ArrayListUnmanaged(u8) = .empty;
    defer decoded_clt.deinit(allocator);

    if (initial_client_bytes.len > 0) {
        sendUpstreamChunk(
            allocator,
            ws,
            ctx,
            splitter_opt,
            initial_client_bytes,
            stats_ptr,
            &up_bytes,
            &up_packets,
            &first_up_ms,
        ) catch |err| {
            close_reason = @errorName(err);
            return;
        };
    }

    var raw_buf: [16384]u8 = undefined;
    var running = true;

    while (running) {
        // 1. Drain any already-buffered TLS/WS bytes before calling poll().
        while (ws.hasBufferedData()) {
            const keep = ws.readStep(&events) catch |err| {
                close_reason = @errorName(err);
                running = false;
                break;
            };
            var saw_close = false;
            for (events.items) |ev| {
                switch (ev) {
                    .message => |msg| {
                        stats.Stats.add(&stats_ptr.bytes_down, msg.len);
                        down_bytes += msg.len;
                        down_packets += 1;
                        last_down_ms = std.time.milliTimestamp();
                        ctx.tg_dec.xorInPlace(msg);
                        ctx.clt_enc.xorInPlace(msg);
                        sendClientPayload(client_fd, use_fake_tls, msg) catch |err| {
                            close_reason = @errorName(err);
                            running = false;
                            break;
                        };
                    },
                    .ping => |p| {
                        ws.sendPong(p) catch {};
                    },
                    .pong => {},
                    .close => {
                        ws.sendClose(&.{}) catch {};
                        close_reason = "upstream: ws_close";
                        saw_close = true;
                    },
                }
            }
            freeWsEvents(allocator, &events);
            if (!running or saw_close or !keep) {
                if (!keep and std.mem.eql(u8, close_reason, "normal")) {
                    close_reason = "upstream: ws_close";
                }
                running = false;
                break;
            }
        }
        if (!running) break;

        // 2. Active 16KB-freeze / initial-blackhole throttle detector.
        // Only trigger on either:
        //   (a) zero downstream response at all after client sent data (initial blackhole), OR
        //   (b) TSPU 16KB freeze window (8KB..32KB received then stalled).
        // Never trigger on small (<8KB) healthy idle MTProto signaling/keepalive sessions.
        if (stall_timeout_s > 0) {
            if (first_up_ms) |fup| {
                const now_ms = std.time.milliTimestamp();
                const ref_ms = @max(fup, last_down_ms);
                const is_initial_blackhole = (up_bytes > 0 and down_bytes == 0);
                const is_16k_freeze = (down_bytes >= 8192 and down_bytes <= 32768);
                if ((is_initial_blackhole or is_16k_freeze) and now_ms - ref_ms >= @as(i64, stall_timeout_s) * 1000) {
                    close_reason = "upstream: stalled_throttle";
                    triggerThrottle(throttle_target, label);
                    break;
                }
            }
        }

        // 3. Poll client, upstream WS, and shutdown eventfd.
        var pfds: [3]std.posix.pollfd = undefined;
        pfds[0] = .{ .fd = client_fd, .events = std.posix.POLL.IN, .revents = 0 };
        pfds[1] = .{ .fd = ws.fd(), .events = std.posix.POLL.IN, .revents = 0 };
        var nfds: usize = 2;
        if (shutdown_fd >= 0) {
            pfds[2] = .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 };
            nfds = 3;
        }

        const ready = std.posix.poll(pfds[0..nfds], 1000) catch |err| {
            close_reason = @errorName(err);
            break;
        };
        if (ready == 0) continue;

        if (nfds == 3 and (pfds[2].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            close_reason = "shutdown";
            break;
        }

        const clt_rev = pfds[0].revents;
        if (clt_rev & std.posix.POLL.IN != 0) {
            const n = std.posix.read(client_fd, &raw_buf) catch |err| switch (err) {
                error.WouldBlock => null,
                else => blk: {
                    close_reason = @errorName(err);
                    break :blk @as(?usize, 0);
                },
            };
            if (n) |bytes| {
                if (bytes == 0) {
                    flushSplitter(allocator, ws, splitter_opt);
                    if (std.mem.eql(u8, close_reason, "normal")) close_reason = "client: eof";
                    break;
                }
                if (use_fake_tls) {
                    decoded_clt.clearRetainingCapacity();
                    tls_decoder.feed(allocator, raw_buf[0..bytes], &decoded_clt) catch |err| {
                        close_reason = @errorName(err);
                        break;
                    };
                    if (decoded_clt.items.len > 0) {
                        sendUpstreamChunk(
                            allocator,
                            ws,
                            ctx,
                            splitter_opt,
                            decoded_clt.items,
                            stats_ptr,
                            &up_bytes,
                            &up_packets,
                            &first_up_ms,
                        ) catch |err| {
                            close_reason = @errorName(err);
                            break;
                        };
                    }
                    if (tls_decoder.isEof()) {
                        flushSplitter(allocator, ws, splitter_opt);
                        close_reason = "client: tls_eof";
                        break;
                    }
                } else {
                    sendUpstreamChunk(
                        allocator,
                        ws,
                        ctx,
                        splitter_opt,
                        raw_buf[0..bytes],
                        stats_ptr,
                        &up_bytes,
                        &up_packets,
                        &first_up_ms,
                    ) catch |err| {
                        close_reason = @errorName(err);
                        break;
                    };
                }
            }
        } else if (clt_rev & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
            flushSplitter(allocator, ws, splitter_opt);
            close_reason = "client: hup";
            break;
        }

        const ws_rev = pfds[1].revents;
        if (ws_rev & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
            const keep = ws.readStep(&events) catch |err| {
                close_reason = @errorName(err);
                break;
            };
            var saw_close = false;
            for (events.items) |ev| {
                switch (ev) {
                    .message => |msg| {
                        stats.Stats.add(&stats_ptr.bytes_down, msg.len);
                        down_bytes += msg.len;
                        down_packets += 1;
                        last_down_ms = std.time.milliTimestamp();
                        ctx.tg_dec.xorInPlace(msg);
                        ctx.clt_enc.xorInPlace(msg);
                        sendClientPayload(client_fd, use_fake_tls, msg) catch |err| {
                            close_reason = @errorName(err);
                            running = false;
                            break;
                        };
                    },
                    .ping => |p| {
                        ws.sendPong(p) catch {};
                    },
                    .pong => {},
                    .close => {
                        ws.sendClose(&.{}) catch {};
                        close_reason = "upstream: ws_close";
                        saw_close = true;
                    },
                }
            }
            freeWsEvents(allocator, &events);
            if (!running or saw_close or !keep) {
                if (!keep and std.mem.eql(u8, close_reason, "normal")) {
                    close_reason = "upstream: ws_close";
                }
                break;
            }
        }
    }

    const elapsed_s: f64 = @as(f64, @floatFromInt(@max(@as(i64, 0), std.time.milliTimestamp() - start_ms))) / 1000.0;
    var up_s_buf: [32]u8 = undefined;
    var down_s_buf: [32]u8 = undefined;
    const up_s = config.humanBytes(up_bytes, &up_s_buf);
    const down_s = config.humanBytes(down_bytes, &down_s_buf);
    config.logInfo(
        "[{s}] {s} WS session closed ({s}): ^{s} ({d} pkts) v{s} ({d} pkts) in {d:.1}s",
        .{ label, dc_tag, close_reason, up_s, up_packets, down_s, down_packets, elapsed_s },
    );
}

pub fn bridgeTcpReencrypt(
    allocator: std.mem.Allocator,
    client_fd: std.posix.socket_t,
    use_fake_tls: bool,
    tls_decoder: *fake_tls.FakeTlsDecoder,
    initial_client_bytes: []const u8,
    remote_fd: std.posix.socket_t,
    ctx: *crypto.CryptoCtx,
    shutdown_fd: std.posix.fd_t,
    stats_ptr: *stats.Stats,
    label: []const u8,
) void {
    var decoded_clt: std.ArrayListUnmanaged(u8) = .empty;
    defer decoded_clt.deinit(allocator);

    if (initial_client_bytes.len > 0) {
        const buf = allocator.alloc(u8, initial_client_bytes.len) catch return;
        defer allocator.free(buf);
        stats.Stats.add(&stats_ptr.bytes_up, buf.len);
        ctx.clt_dec.xorCopy(buf, initial_client_bytes);
        ctx.tg_enc.xorInPlace(buf);
        writeAllSocket(remote_fd, buf, 15_000) catch return;
    }

    var raw_buf: [16384]u8 = undefined;
    while (true) {
        var pfds: [3]std.posix.pollfd = undefined;
        pfds[0] = .{ .fd = client_fd, .events = std.posix.POLL.IN, .revents = 0 };
        pfds[1] = .{ .fd = remote_fd, .events = std.posix.POLL.IN, .revents = 0 };
        var nfds: usize = 2;
        if (shutdown_fd >= 0) {
            pfds[2] = .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 };
            nfds = 3;
        }

        const ready = std.posix.poll(pfds[0..nfds], 1000) catch break;
        if (ready == 0) continue;

        if (nfds == 3 and (pfds[2].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            break;
        }

        if (pfds[0].revents & std.posix.POLL.IN != 0) {
            const n = std.posix.read(client_fd, &raw_buf) catch break;
            if (n == 0) break;
            if (use_fake_tls) {
                decoded_clt.clearRetainingCapacity();
                tls_decoder.feed(allocator, raw_buf[0..n], &decoded_clt) catch break;
                if (decoded_clt.items.len > 0) {
                    stats.Stats.add(&stats_ptr.bytes_up, decoded_clt.items.len);
                    ctx.clt_dec.xorInPlace(decoded_clt.items);
                    ctx.tg_enc.xorInPlace(decoded_clt.items);
                    writeAllSocket(remote_fd, decoded_clt.items, 15_000) catch break;
                }
                if (tls_decoder.isEof()) break;
            } else {
                const slice = raw_buf[0..n];
                stats.Stats.add(&stats_ptr.bytes_up, slice.len);
                ctx.clt_dec.xorInPlace(slice);
                ctx.tg_enc.xorInPlace(slice);
                writeAllSocket(remote_fd, slice, 15_000) catch break;
            }
        } else if (pfds[0].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
            break;
        }

        if (pfds[1].revents & std.posix.POLL.IN != 0) {
            const n = std.posix.read(remote_fd, &raw_buf) catch break;
            if (n == 0) break;
            const slice = raw_buf[0..n];
            stats.Stats.add(&stats_ptr.bytes_down, slice.len);
            ctx.tg_dec.xorInPlace(slice);
            ctx.clt_enc.xorInPlace(slice);
            sendClientPayload(client_fd, use_fake_tls, slice) catch break;
        } else if (pfds[1].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
            break;
        }
    }
    config.logDebug("[{s}] TCP fallback session closed", .{label});
}

pub fn doFallback(
    allocator: std.mem.Allocator,
    cfg: *const config.ProxyConfig,
    ca_store: *const transport.CaStore,
    stats_ptr: *stats.Stats,
    balancer: *cf_balancer.Balancer,
    cf_state: *cf_balancer.CfWsState,
    cf_worker_pool: *pool.CfWorkerPool,
    tcp_backoff: *TcpBackoff,
    client_fd: std.posix.socket_t,
    use_fake_tls: bool,
    tls_decoder: *fake_tls.FakeTlsDecoder,
    initial_client_bytes: []const u8,
    relay_init: *const [64]u8,
    label: []const u8,
    dc: i32,
    is_test_dc: bool,
    is_media: bool,
    ctx: *crypto.CryptoCtx,
    splitter_opt: ?*crypto.MsgSplitter,
    shutdown_fd: std.posix.fd_t,
) bool {
    const media_tag = if (is_media) " media" else "";
    const fallback_dst = config.lookupDefaultIp(dc, is_test_dc);
    const use_cf = cfg.fallback_cfproxy and !is_test_dc;
    const worker_domains = cfg.cfproxy_worker_domains.items;

    // 1. CF Worker fallback
    if (worker_domains.len > 0 and fallback_dst != null) {
        const dst = fallback_dst.?;
        const pooled = if (is_test_dc) null else cf_worker_pool.get(dc, dst, worker_domains);
        const conn_res = pooled orelse cf_worker_pool.connectOne(worker_domains, dst, dc, 10_000);
        if (conn_res) |res| {
            if (pooled != null) {
                config.logInfo("[{s}] DC{d}{s} -> CF worker pool hit via {s} for {s}", .{ label, dc, media_tag, res.worker_domain, dst });
            } else {
                config.logInfo("[{s}] DC{d}{s} -> CF worker {s} for {s}", .{ label, dc, media_tag, res.worker_domain, dst });
            }
            stats.Stats.inc(&stats_ptr.connections_cfproxy);
            if (res.ws.sendInit(relay_init)) |_| {
                bridgeWsReencrypt(
                    allocator,
                    client_fd,
                    use_fake_tls,
                    tls_decoder,
                    initial_client_bytes,
                    res.ws,
                    ctx,
                    null,
                    shutdown_fd,
                    stats_ptr,
                    cfg.stall_timeout_s,
                    .none,
                    label,
                    dc,
                    is_media,
                );
                return true;
            } else |_| {
                res.ws.closeAndDestroy();
            }
        }
    }

    // 2. CF Proxy WS fallback
    if (use_cf) {
        config.logInfo("[{s}] DC{d}{s} -> trying CF proxy", .{ label, dc, media_tag });
        const start_ms = std.time.milliTimestamp();
        const secure = !cfg.disable_secure;

        if (balancer.getDomainsForDcAlloc(allocator, dc)) |base_domains| {
            defer cf_balancer.Balancer.freeDomainsList(allocator, base_domains);

            var cands = allocator.alloc(cf_balancer.CfCandidate, base_domains.len) catch null;
            var host_bufs = allocator.alloc([]u8, base_domains.len) catch null;
            if (cands != null and host_bufs != null) {
                var built: usize = 0;
                defer {
                    for (host_bufs.?[0..built]) |h| allocator.free(h);
                    allocator.free(host_bufs.?);
                    allocator.free(cands.?);
                }
                for (base_domains, 0..) |base, idx| {
                    const h = std.fmt.allocPrint(allocator, "kws{d}.{s}", .{ dc, base }) catch break;
                    host_bufs.?[idx] = h;
                    cands.?[idx] = .{ .name = base, .host = h };
                    built += 1;
                }
                if (cf_state.connectCfDomains(
                    allocator,
                    cands.?[0..built],
                    label,
                    secure,
                    config.WS_PATH,
                    10_000,
                    cfg.buffer_size,
                    ca_store,
                    cfg.insecure,
                    cfg.dpi_cfg,
                )) |cf_res| {
                    const setup_ms = std.time.milliTimestamp() - start_ms;
                    config.logDebug("[{s}] WS CONNECT DC{d}{s} route=cf setup_ms={d}", .{ label, dc, media_tag, setup_ms });
                    if (balancer.updateDomainForDc(dc, cf_res.name) catch false) {
                        config.logInfo("[{s}] Switched active CF domain", .{label});
                    }
                    stats.Stats.inc(&stats_ptr.connections_cfproxy);
                    if (cf_res.ws.sendInit(relay_init)) |_| {
                        bridgeWsReencrypt(
                            allocator,
                            client_fd,
                            use_fake_tls,
                            tls_decoder,
                            initial_client_bytes,
                            cf_res.ws,
                            ctx,
                            splitter_opt,
                            shutdown_fd,
                            stats_ptr,
                            cfg.stall_timeout_s,
                            .{ .cf_state = .{ .state = cf_state, .domain = cf_res.name, .use_tls = cf_res.use_tls } },
                            label,
                            dc,
                            is_media,
                        );
                        return true;
                    } else |_| {
                        cf_res.ws.closeAndDestroy();
                    }
                }
            } else {
                if (cands) |c| allocator.free(c);
                if (host_bufs) |hb| allocator.free(hb);
            }
        } else |_| {}
    }

    // 3. Direct TCP fallback
    if (fallback_dst) |dst| {
        const port: u16 = 443;
        if (!tcp_backoff.tryBegin(dst, port)) {
            config.logDebug("[{s}] TCP fallback to {s}:{d} skipped (backoff or connecting)", .{ label, dst, port });
            return false;
        }
        config.logInfo("[{s}] TCP fallback to {s}:{d}", .{ label, dst, port });
        const remote_fd = transport.tcpConnectTimeout(allocator, dst, port, 10_000, cfg.dpi_cfg) catch |err| {
            const delay_s = tcp_backoff.finishAttemptFailure(dst, port);
            config.logWarn("[{s}] TCP fallback to {s}:{d} failed: {s}; retry in {d}s", .{ label, dst, port, @errorName(err), delay_s });
            return false;
        };
        defer std.posix.close(remote_fd);
        transport.setSockOpts(remote_fd, cfg.buffer_size, 10_000);
        writeAllSocket(remote_fd, relay_init, 10_000) catch |err| {
            const delay_s = tcp_backoff.finishAttemptFailure(dst, port);
            config.logWarn("[{s}] TCP fallback init to {s}:{d} failed: {s}; retry in {d}s", .{ label, dst, port, @errorName(err), delay_s });
            return false;
        };
        transport.setTimeoutsFd(remote_fd, null);
        tcp_backoff.finishAttemptSuccess(dst, port);
        stats.Stats.inc(&stats_ptr.connections_tcp_fallback);
        bridgeTcpReencrypt(
            allocator,
            client_fd,
            use_fake_tls,
            tls_decoder,
            initial_client_bytes,
            remote_fd,
            ctx,
            shutdown_fd,
            stats_ptr,
            label,
        );
        return true;
    }

    return false;
}

test "TcpBackoff lifecycle and exponential delay" {
    const alloc = std.testing.allocator;
    var bo = TcpBackoff.init(alloc);
    defer bo.deinit();

    try std.testing.expect(bo.tryBegin("1.2.3.4", 443));
    try std.testing.expect(!bo.tryBegin("1.2.3.4", 443));
    const delay = bo.finishAttemptFailure("1.2.3.4", 443);
    try std.testing.expectEqual(@as(i64, 30), delay);
    try std.testing.expect(!bo.tryBegin("1.2.3.4", 443));

    bo.reset();
    try std.testing.expect(bo.tryBegin("1.2.3.4", 443));
    bo.finishAttemptSuccess("1.2.3.4", 443);
    try std.testing.expect(bo.tryBegin("1.2.3.4", 443));
    bo.finishAttemptSuccess("1.2.3.4", 443);
}

test "E2E bridgeWsReencrypt FakeTLS + MsgSplitter + HTTP Host-split loopback" {
    const alloc = std.testing.allocator;
    const secret = [_]u8{0x11} ** 16;

    const bind_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    var ws_srv = try bind_addr.listen(.{ .reuse_address = true });
    defer ws_srv.deinit();
    const ws_port = ws_srv.listen_address.getPort();

    // Mock upstream WS server: reads HTTP upgrade (verifying Host split works),
    // reads 64-byte relay_init frame, reads 1 abridged MTProto packet frame, echoes modified packet back!
    const MockWs = struct {
        srv: *std.net.Server,
        saw_split: bool = false,
        fn run(ctx: *@This()) void {
            const conn = ctx.srv.accept() catch return;
            defer conn.stream.close();

            var hdr_buf: [2048]u8 = undefined;
            var hdr_len: usize = 0;
            var reads: usize = 0;
            while (hdr_len < hdr_buf.len) {
                const n = conn.stream.read(hdr_buf[hdr_len..]) catch return;
                if (n == 0) return;
                reads += 1;
                hdr_len += n;
                if (std.mem.indexOf(u8, hdr_buf[0..hdr_len], "\r\n\r\n") != null) break;
            }
            ctx.saw_split = reads >= 2;
            _ = conn.stream.writeAll("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n") catch return;

            // Use RawWebSocket helper framing on plain socket to read relay_init and 1 data frame
            const stream = std.heap.page_allocator.create(transport.Stream) catch return;
            stream.* = .{
                .sock_fd = std.posix.dup(conn.stream.handle) catch return,
                .net_stream = .{ .handle = 0 },
                .tls_ptr = null,
                .allocator = std.heap.page_allocator,
                .closed = false,
            };
            stream.net_stream.handle = stream.sock_fd;
            const srv_ws = std.heap.page_allocator.create(websocket.RawWebSocket) catch {
                stream.closeAndDestroy();
                return;
            };
            srv_ws.* = .{ .allocator = std.heap.page_allocator, .stream = stream };
            defer srv_ws.closeAndDestroy();

            var events: std.ArrayListUnmanaged(websocket.WsEvent) = .empty;
            defer {
                for (events.items) |ev| websocket.RawWebSocket.freeEvent(std.heap.page_allocator, ev);
                events.deinit(std.heap.page_allocator);
            }

            var got_init = false;
            var tg_dec: crypto.Aes256Ctr = undefined;
            var tg_enc: crypto.Aes256Ctr = undefined;

            while (srv_ws.readStep(&events) catch false) {
                for (events.items) |ev| {
                    switch (ev) {
                        .message => |msg| {
                            if (!got_init) {
                                if (msg.len != 64) return;
                                // Server decrypts proxy->tg using raw key/iv [8..56], fast-forwarded past 64 bytes
                                tg_dec = crypto.Aes256Ctr.init(msg[8..40].*, msg[40..56].*);
                                tg_dec.fastForward64();
                                var rrev: [48]u8 = undefined;
                                for (0..48) |i| rrev[i] = msg[55 - i];
                                tg_enc = crypto.Aes256Ctr.init(rrev[0..32].*, rrev[32..48].*);
                                got_init = true;
                            } else {
                                // Decrypt MTProto abridged packet, xor payload, encrypt back, send WS frame
                                tg_dec.xorInPlace(msg);
                                var reply: [5]u8 = .{ 0x01, 'P', 'O', 'N', 'G' };
                                if (msg.len == 5 and std.mem.eql(u8, msg, "\x01PING")) {
                                    tg_enc.xorInPlace(&reply);
                                    srv_ws.sendBinary(&reply) catch return;
                                }
                                return;
                            }
                        },
                        else => {},
                    }
                }
                for (events.items) |ev| websocket.RawWebSocket.freeEvent(std.heap.page_allocator, ev);
                events.clearRetainingCapacity();
            }
        }
    };

    var mctx = MockWs{ .srv = &ws_srv };
    const srv_th = try std.Thread.spawn(.{}, MockWs.run, .{&mctx});
    defer srv_th.join();

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);
    const out = try websocket.RawWebSocket.connectWithPort(
        alloc,
        "127.0.0.1",
        ws_port,
        "example.com",
        "/apiws",
        null,
        false,
        &ca_store,
        false,
        2000,
        0,
        .{ .http_split = true, .split_delay_ms = 2 },
    );
    const ws = switch (out) {
        .ok => |w| w,
        .http_error => return error.TestUnexpectedResult,
    };

    // Build client->proxy obfs2 handshake and crypto streams
    var clt_init: [64]u8 = [_]u8{0x42} ** 64;
    const prekey = clt_init[8..40];
    const iv = clt_init[40..56];
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(prekey);
    h.update(&secret);
    var clt_enc_key: [32]u8 = undefined;
    h.final(&clt_enc_key);

    var clt_stream_enc = crypto.Aes256Ctr.init(clt_enc_key, iv.*);
    var rev: [48]u8 = undefined;
    for (0..48) |i| rev[i] = clt_init[8 + 47 - i];
    var h2 = std.crypto.hash.sha2.Sha256.init(.{});
    h2.update(rev[0..32]);
    h2.update(&secret);
    var clt_dec_key: [32]u8 = undefined;
    h2.final(&clt_dec_key);
    var clt_stream_dec = crypto.Aes256Ctr.init(clt_dec_key, rev[32..48].*);

    // Encrypt tail tag + DC2 into clt_init
    var enc_init: [64]u8 = clt_init;
    clt_stream_enc.xorInPlace(&enc_init);
    var tail: [8]u8 = undefined;
    @memcpy(tail[0..4], &crypto.PROTO_TAG_ABRIDGED);
    std.mem.writeInt(i16, tail[4..6], 2, .little);
    tail[6] = 0;
    tail[7] = 0;
    for (0..8) |i| {
        const ks = enc_init[56 + i] ^ clt_init[56 + i];
        clt_init[56 + i] = tail[i] ^ ks;
    }

    const hs_res = crypto.tryHandshake(&clt_init, &secret).?;
    const relay_init = crypto.generateRelayInit(hs_res.proto_tag, 2);
    try ws.sendInit(&relay_init);
    var ctx = crypto.CryptoCtx.init(hs_res.dec_prekey_and_iv, secret, relay_init);
    var splitter = crypto.MsgSplitter.init(hs_res.proto_int);
    defer splitter.deinit(alloc);

    var clt_fds: [2]std.posix.socket_t = undefined;
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &clt_fds));
    defer std.posix.close(clt_fds[0]);
    defer std.posix.close(clt_fds[1]);

    // Encrypt "\x01PING" on client side, wrap in FakeTLS AppData record, send on clt_fds[1]
    var pkt: [5]u8 = .{ 0x01, 'P', 'I', 'N', 'G' };
    clt_stream_enc.xorInPlace(&pkt);
    try fake_tls.writeTlsRecords(clt_fds[1], &pkt);

    var st: stats.Stats = .{};
    var tls_dec: fake_tls.FakeTlsDecoder = .{};
    defer tls_dec.deinit(alloc);

    const BridgeRunner = struct {
        alloc: std.mem.Allocator,
        cfd: std.posix.socket_t,
        tls_dec: *fake_tls.FakeTlsDecoder,
        ws: *websocket.RawWebSocket,
        ctx: *crypto.CryptoCtx,
        splitter: *crypto.MsgSplitter,
        st: *stats.Stats,
        fn run(r: *@This()) void {
            bridgeWsReencrypt(
                r.alloc,
                r.cfd,
                true,
                r.tls_dec,
                &.{},
                r.ws,
                r.ctx,
                r.splitter,
                -1,
                r.st,
                5,
                .none,
                "e2e",
                2,
                false,
            );
        }
    };
    var br = BridgeRunner{
        .alloc = alloc,
        .cfd = clt_fds[0],
        .tls_dec = &tls_dec,
        .ws = ws,
        .ctx = &ctx,
        .splitter = &splitter,
        .st = &st,
    };
    const br_th = try std.Thread.spawn(.{}, BridgeRunner.run, .{&br});

    // Read FakeTLS AppData reply on clt_fds[1], unwrap TLS record, decrypt, verify "\x01PONG"
    var reply_raw: [64]u8 = undefined;
    var rlen: usize = 0;
    while (rlen < 10) {
        const n = try std.posix.read(clt_fds[1], reply_raw[rlen..]);
        if (n == 0) break;
        rlen += n;
    }
    try std.testing.expectEqual(@as(u8, 0x17), reply_raw[0]);
    try std.testing.expectEqual(@as(u16, 5), std.mem.readInt(u16, reply_raw[3..5], .big));
    var plain_reply: [5]u8 = reply_raw[5..10].*;
    clt_stream_dec.xorInPlace(&plain_reply);
    try std.testing.expectEqualStrings("\x01PONG", &plain_reply);

    std.posix.shutdown(clt_fds[1], .send) catch {};
    br_th.join();
    try std.testing.expectEqual(@as(u64, 5), stats.Stats.load(&st.bytes_up));
    try std.testing.expectEqual(@as(u64, 5), stats.Stats.load(&st.bytes_down));
}
