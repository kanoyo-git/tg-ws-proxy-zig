const std = @import("std");
const config = @import("config.zig");
const stats = @import("stats.zig");
const transport = @import("transport.zig");
const websocket = @import("websocket.zig");

pub fn isWsStale(ws: *websocket.RawWebSocket, created_ms: i64, now_ms: i64, max_age_ms: i64) bool {
    if (now_ms - created_ms >= max_age_ms) return true;
    if (ws.isClosed()) return true;

    const sock_fd = ws.fd();
    var pfds = [1]std.posix.pollfd{.{
        .fd = sock_fd,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const n = std.posix.poll(&pfds, 0) catch return true;
    if (n > 0) {
        if ((pfds[0].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) {
            return true;
        }
        if ((pfds[0].revents & std.posix.POLL.IN) != 0) {
            var peek_buf: [1]u8 = undefined;
            const pn = std.posix.recv(
                sock_fd,
                &peek_buf,
                std.posix.MSG.PEEK | std.posix.MSG.DONTWAIT,
            ) catch |err| switch (err) {
                error.WouldBlock => return false,
                else => return true,
            };
            if (pn == 0) return true;
        }
    }
    return false;
}

pub fn computeBackoffS(failures: u32, initial_s: i64, max_s: i64) i64 {
    if (failures == 0) return 0;
    const shift: u6 = @intCast(@min(failures - 1, 12));
    return @min(initial_s * (@as(i64, 1) << shift), max_s);
}

pub const RouteInfo = union(enum) {
    direct,
    fronting: usize,

    pub fn eql(a: RouteInfo, b: RouteInfo) bool {
        return switch (a) {
            .direct => b == .direct,
            .fronting => |ia| switch (b) {
                .fronting => |ib| ia == ib,
                .direct => false,
            },
        };
    }
};

pub const WsPoolResult = struct {
    ws: *websocket.RawWebSocket,
    route: RouteInfo,
};

pub const WsPool = struct {
    pub const WS_POOL_MAX_AGE_S: i64 = 120;
    pub const WS_POOL_CHECK_INTERVAL_S: u64 = 5;
    pub const REFILL_BACKOFF_INITIAL_S: i64 = 1;
    pub const REFILL_BACKOFF_MAX_S: i64 = 3600;
    const WS_POOL_MAX_AGE_MS: i64 = WS_POOL_MAX_AGE_S * 1000;
    const THROTTLE_COOLDOWN_MS: i64 = 60_000;
    const MAX_FRONTING_SNIS: usize = 32;

    pub const BucketKey = struct {
        dc: i32,
        is_media: bool,
        is_test_dc: bool,
    };

    const PoolEntry = struct {
        ws: *websocket.RawWebSocket,
        created_ms: i64,
        route: RouteInfo,
    };

    const BucketState = struct {
        idle: std.ArrayListUnmanaged(PoolEntry) = .empty,
        refill_failures: u32 = 0,
        refill_after_ms: i64 = 0,
    };

    allocator: std.mem.Allocator,
    cfg: *const config.ProxyConfig,
    ca_store: *const transport.CaStore,
    stats_ptr: *stats.Stats,

    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    buckets: std.AutoHashMapUnmanaged(BucketKey, BucketState) = .empty,
    fronting_sni_cooldown_ms: [MAX_FRONTING_SNIS]i64 = [_]i64{0} ** MAX_FRONTING_SNIS,
    direct_cooldown_ms: std.AutoHashMapUnmanaged(i32, i64) = .empty,
    thread: ?std.Thread = null,
    stopping: bool = false,
    closed: bool = false,
    stopping_atomic: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    try_fronting_first: std.atomic.Value(bool),
    next_sni_idx: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn init(
        allocator: std.mem.Allocator,
        cfg_ptr: *const config.ProxyConfig,
        ca_store_ptr: *const transport.CaStore,
        stats_ptr: *stats.Stats,
    ) WsPool {
        return .{
            .allocator = allocator,
            .cfg = cfg_ptr,
            .ca_store = ca_store_ptr,
            .stats_ptr = stats_ptr,
            .try_fronting_first = std.atomic.Value(bool).init(cfg_ptr.prefer_fronting),
        };
    }

    fn ensureThreadLocked(self: *WsPool) void {
        if (self.thread != null or self.stopping or self.closed or self.cfg.pool_size == 0) return;
        self.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{self}) catch |err| {
            config.logWarn("WS pool failed to spawn worker thread: {s}", .{@errorName(err)});
            return;
        };
    }

    pub fn warmup(self: *WsPool) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.cfg.pool_size == 0 or self.closed) return;

        var count: usize = 0;
        var it = self.cfg.dc_redirects.keyIterator();
        while (it.next()) |dc_ptr| {
            const dc = dc_ptr.*;
            inline for ([_]bool{ false, true }) |is_media| {
                const key: BucketKey = .{
                    .dc = dc,
                    .is_media = is_media,
                    .is_test_dc = self.cfg.force_test_dc,
                };
                _ = self.buckets.getOrPutValue(self.allocator, key, .{}) catch {};
            }
            count += 1;
        }

        if (count > 0) {
            self.ensureThreadLocked();
            self.cond.signal();
            config.logInfo("WS pool warmup started for {d} DC(s)", .{count});
        }
    }

    pub fn get(self: *WsPool, dc: i32, is_media: bool, is_test_dc: bool) ?WsPoolResult {
        if (self.cfg.pool_size == 0) return null;
        if (self.cfg.getDcRedirect(dc) == null) return null;

        const key: BucketKey = .{
            .dc = dc,
            .is_media = is_media,
            .is_test_dc = is_test_dc,
        };

        var stale_list: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer {
            for (stale_list.items) |ws| ws.closeAndDestroy();
            stale_list.deinit(self.allocator);
        }

        const now_ms = std.time.milliTimestamp();
        var result: ?WsPoolResult = null;

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            if (self.closed) return null;
            self.ensureThreadLocked();

            const gop = self.buckets.getOrPutValue(self.allocator, key, .{}) catch {
                stats.Stats.inc(&self.stats_ptr.pool_misses);
                return null;
            };
            const bucket = gop.value_ptr;

            while (bucket.idle.items.len > 0) {
                const entry = bucket.idle.orderedRemove(0);
                if (isWsStale(entry.ws, entry.created_ms, now_ms, WS_POOL_MAX_AGE_MS)) {
                    stale_list.append(self.allocator, entry.ws) catch {
                        entry.ws.closeAndDestroy();
                    };
                    continue;
                }
                const age_s: f64 = @as(f64, @floatFromInt(now_ms - entry.created_ms)) / 1000.0;
                stats.Stats.inc(&self.stats_ptr.pool_hits);
                config.logDebug(
                    "WS pool hit DC{d}{s}{s} (age={d:.1}s, left={d})",
                    .{
                        dc,
                        if (is_test_dc) "t" else "",
                        if (is_media) "m" else "",
                        age_s,
                        bucket.idle.items.len,
                    },
                );
                result = .{ .ws = entry.ws, .route = entry.route };
                break;
            }

            if (result == null) {
                stats.Stats.inc(&self.stats_ptr.pool_misses);
            }
            self.cond.signal();
        }

        return result;
    }

    pub fn reportThrottle(self: *WsPool, dc: i32, is_media: bool, is_test_dc: bool, route: RouteInfo) void {
        const now_ms = std.time.milliTimestamp();
        const until_ms = now_ms + THROTTLE_COOLDOWN_MS;
        var purged: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer {
            for (purged.items) |ws| ws.closeAndDestroy();
            purged.deinit(self.allocator);
        }

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            switch (route) {
                .direct => {
                    self.direct_cooldown_ms.put(self.allocator, dc, until_ms) catch {};
                    if (self.cfg.fronting_snis.items.len > 0) {
                        self.try_fronting_first.store(true, .release);
                    }
                    config.logWarn("WS pool DC{d} direct route throttled -> switching to fronting (cooldown 60s)", .{dc});
                },
                .fronting => |idx| {
                    if (idx < MAX_FRONTING_SNIS) {
                        self.fronting_sni_cooldown_ms[idx] = until_ms;
                    }
                    const sni_count = self.cfg.fronting_snis.items.len;
                    if (sni_count > 0) {
                        self.next_sni_idx.store((idx + 1) % sni_count, .release);
                    }
                    var any_fronting_avail = false;
                    for (0..@min(sni_count, MAX_FRONTING_SNIS)) |si| {
                        if (self.fronting_sni_cooldown_ms[si] <= now_ms) {
                            any_fronting_avail = true;
                            break;
                        }
                    }
                    const direct_cd = self.direct_cooldown_ms.get(dc) orelse 0;
                    if (!any_fronting_avail and direct_cd <= now_ms) {
                        self.try_fronting_first.store(false, .release);
                    }
                    const sni_name = if (idx < sni_count) self.cfg.fronting_snis.items[idx] else "?";
                    config.logWarn("WS pool DC{d} fronting SNI {s} throttled -> rotating (cooldown 60s)", .{ dc, sni_name });
                },
            }

            const key: BucketKey = .{ .dc = dc, .is_media = is_media, .is_test_dc = is_test_dc };
            if (self.buckets.getPtr(key)) |bucket| {
                var write_idx: usize = 0;
                for (bucket.idle.items) |entry| {
                    if (entry.route.eql(route)) {
                        purged.append(self.allocator, entry.ws) catch {
                            entry.ws.closeAndDestroy();
                        };
                    } else {
                        bucket.idle.items[write_idx] = entry;
                        write_idx += 1;
                    }
                }
                bucket.idle.items.len = write_idx;
                bucket.refill_after_ms = 0;
            }
            self.cond.signal();
        }
    }

    pub fn connectOne(
        self: *WsPool,
        target_ip: []const u8,
        dc: i32,
        is_media: bool,
        path: []const u8,
    ) ?WsPoolResult {
        var b0: [64]u8 = undefined;
        var b1: [64]u8 = undefined;
        const domains = config.wsDomains(dc, is_media, &b0, &b1);

        const now_ms = std.time.milliTimestamp();
        var sni_cd: [MAX_FRONTING_SNIS]i64 = undefined;
        var direct_cd: i64 = 0;
        {
            self.mutex.lock();
            sni_cd = self.fronting_sni_cooldown_ms;
            direct_cd = self.direct_cooldown_ms.get(dc) orelse 0;
            self.mutex.unlock();
        }

        const snis = self.cfg.fronting_snis.items;
        var first_fronted = self.try_fronting_first.load(.acquire);
        if (direct_cd > now_ms and snis.len > 0) {
            first_fronted = true;
        }
        const modes = if (first_fronted) [2]bool{ true, false } else [2]bool{ false, true };

        for (domains.slice()) |domain| {
            for (modes) |fronted| {
                if (self.stopping_atomic.load(.acquire)) return null;
                if (!fronted) {
                    const outcome = websocket.RawWebSocket.connect(
                        self.allocator,
                        target_ip,
                        domain,
                        path,
                        null,
                        true,
                        self.ca_store,
                        self.cfg.insecure,
                        8000,
                        self.cfg.buffer_size,
                        self.cfg.dpi_cfg,
                    ) catch |err| {
                        stats.Stats.inc(&self.stats_ptr.ws_errors);
                        config.logDebug(
                            "WS pool connect {s}{s} via {s} (fronting=false): {s}",
                            .{ domain, path, target_ip, @errorName(err) },
                        );
                        continue;
                    };
                    switch (outcome) {
                        .ok => |ws| {
                            self.try_fronting_first.store(false, .release);
                            config.logDebug(
                                "WS pool connected {s}{s} via {s} (fronting=false)",
                                .{ domain, path, target_ip },
                            );
                            return .{ .ws = ws, .route = .direct };
                        },
                        .http_error => |code| {
                            stats.Stats.inc(&self.stats_ptr.ws_errors);
                            config.logDebug(
                                "WS pool connect {s}{s} via {s} (fronting=false): HTTP {d}",
                                .{ domain, path, target_ip, code },
                            );
                            continue;
                        },
                    }
                } else {
                    if (snis.len == 0) continue;
                    const start_idx = self.next_sni_idx.load(.acquire) % snis.len;
                    // Pass 0: SNIs not in cooldown; Pass 1: SNIs in cooldown as last resort
                    for ([2]bool{ false, true }) |allow_cooled| {
                        for (0..snis.len) |offset| {
                            if (self.stopping_atomic.load(.acquire)) return null;
                            const sni_idx = (start_idx + offset) % snis.len;
                            const in_cd = sni_idx < MAX_FRONTING_SNIS and sni_cd[sni_idx] > now_ms;
                            if (in_cd != allow_cooled) continue;
                            const sni = snis[sni_idx];

                            const outcome = websocket.RawWebSocket.connect(
                                self.allocator,
                                target_ip,
                                domain,
                                path,
                                sni,
                                true,
                                self.ca_store,
                                self.cfg.insecure,
                                7000,
                                self.cfg.buffer_size,
                                self.cfg.dpi_cfg,
                            ) catch |err| {
                                stats.Stats.inc(&self.stats_ptr.ws_errors);
                                config.logDebug(
                                    "WS pool connect {s}{s} via {s} (fronting=true sni={s}): {s}",
                                    .{ domain, path, target_ip, sni, @errorName(err) },
                                );
                                continue;
                            };

                            switch (outcome) {
                                .ok => |ws| {
                                    self.try_fronting_first.store(true, .release);
                                    self.next_sni_idx.store(sni_idx, .release);
                                    stats.Stats.inc(&self.stats_ptr.connections_fronting);
                                    config.logDebug(
                                        "WS pool connected {s}{s} via {s} (fronting=true sni={s})",
                                        .{ domain, path, target_ip, sni },
                                    );
                                    return .{ .ws = ws, .route = .{ .fronting = sni_idx } };
                                },
                                .http_error => |code| {
                                    stats.Stats.inc(&self.stats_ptr.ws_errors);
                                    config.logDebug(
                                        "WS pool connect {s}{s} via {s} (fronting=true sni={s}): HTTP {d}",
                                        .{ domain, path, target_ip, sni, code },
                                    );
                                    continue;
                                },
                            }
                        }
                    }
                }
            }
        }
        return null;
    }

    fn workerMain(self: *WsPool) void {
        var expired: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer expired.deinit(self.allocator);

        while (true) {
            // 1. Rotate expired/stale entries under lock, close outside lock.
            {
                self.mutex.lock();
                if (self.stopping) {
                    self.mutex.unlock();
                    break;
                }
                const now_ms = std.time.milliTimestamp();
                var bit = self.buckets.iterator();
                while (bit.next()) |kv| {
                    const key = kv.key_ptr.*;
                    const bucket = kv.value_ptr;
                    var write_idx: usize = 0;
                    var rotated_count: usize = 0;
                    for (bucket.idle.items) |entry| {
                        if (isWsStale(entry.ws, entry.created_ms, now_ms, WS_POOL_MAX_AGE_MS)) {
                            expired.append(self.allocator, entry.ws) catch {
                                entry.ws.closeAndDestroy();
                            };
                            rotated_count += 1;
                        } else {
                            bucket.idle.items[write_idx] = entry;
                            write_idx += 1;
                        }
                    }
                    bucket.idle.items.len = write_idx;
                    if (rotated_count > 0) {
                        config.logDebug(
                            "WS pool rotated DC{d}{s}{s}: {d} stale, {d} ready",
                            .{
                                key.dc,
                                if (key.is_test_dc) "t" else "",
                                if (key.is_media) "m" else "",
                                rotated_count,
                                bucket.idle.items.len,
                            },
                        );
                    }
                }
                self.mutex.unlock();
            }

            if (expired.items.len > 0) {
                for (expired.items) |ws| ws.closeAndDestroy();
                expired.clearRetainingCapacity();
            }

            // 2. Find one bucket that needs refilling.
            var refill_key: ?BucketKey = null;
            var needed: usize = 0;
            var target_ip_buf: [128]u8 = undefined;
            var target_ip_len: usize = 0;

            {
                self.mutex.lock();
                if (self.stopping) {
                    self.mutex.unlock();
                    break;
                }
                const now_ms = std.time.milliTimestamp();
                var bit = self.buckets.iterator();
                while (bit.next()) |kv| {
                    const key = kv.key_ptr.*;
                    const bucket = kv.value_ptr;
                    if (bucket.idle.items.len < self.cfg.pool_size and now_ms >= bucket.refill_after_ms) {
                        if (self.cfg.getDcRedirect(key.dc)) |tip| {
                            if (tip.len <= target_ip_buf.len) {
                                @memcpy(target_ip_buf[0..tip.len], tip);
                                target_ip_len = tip.len;
                                refill_key = key;
                                needed = self.cfg.pool_size - bucket.idle.items.len;
                                break;
                            }
                        }
                    }
                }
                self.mutex.unlock();
            }

            // 3. Perform refill outside lock.
            if (refill_key) |key| {
                const target_ip = target_ip_buf[0..target_ip_len];
                const path = if (key.is_test_dc) config.WS_PATH_TEST else config.WS_PATH;
                var connected: usize = 0;
                var i: usize = 0;
                while (i < needed) : (i += 1) {
                    if (self.stopping_atomic.load(.acquire)) break;
                    const res = self.connectOne(target_ip, key.dc, key.is_media, path) orelse break;

                    var discard = false;
                    {
                        self.mutex.lock();
                        if (self.stopping) {
                            discard = true;
                        } else if (self.buckets.getPtr(key)) |bucket| {
                            if (bucket.idle.items.len < self.cfg.pool_size) {
                                bucket.idle.append(self.allocator, .{
                                    .ws = res.ws,
                                    .created_ms = std.time.milliTimestamp(),
                                    .route = res.route,
                                }) catch {
                                    discard = true;
                                };
                                if (!discard) {
                                    bucket.refill_failures = 0;
                                    bucket.refill_after_ms = 0;
                                    connected += 1;
                                }
                            } else {
                                discard = true;
                            }
                        } else {
                            discard = true;
                        }
                        self.mutex.unlock();
                    }
                    if (discard) {
                        res.ws.closeAndDestroy();
                        break;
                    }
                }

                {
                    self.mutex.lock();
                    if (!self.stopping) {
                        if (self.buckets.getPtr(key)) |bucket| {
                            if (connected == 0) {
                                bucket.refill_failures +|= 1;
                                const delay_s = computeBackoffS(
                                    bucket.refill_failures,
                                    REFILL_BACKOFF_INITIAL_S,
                                    REFILL_BACKOFF_MAX_S,
                                );
                                bucket.refill_after_ms = std.time.milliTimestamp() + delay_s * 1000;
                                config.logInfo(
                                    "WS pool refill failed for DC{d}{s}{s}, retry in {d}s",
                                    .{
                                        key.dc,
                                        if (key.is_test_dc) "t" else "",
                                        if (key.is_media) "m" else "",
                                        delay_s,
                                    },
                                );
                            } else {
                                config.logDebug(
                                    "WS pool refilled DC{d}{s}{s}: {d} ready",
                                    .{
                                        key.dc,
                                        if (key.is_test_dc) "t" else "",
                                        if (key.is_media) "m" else "",
                                        bucket.idle.items.len,
                                    },
                                );
                            }
                        }
                    }
                    self.mutex.unlock();
                }
                continue;
            }

            // 4. Wait until next check interval, earliest expiry, or earliest backoff end.
            self.mutex.lock();
            if (self.stopping) {
                self.mutex.unlock();
                break;
            }
            const now_ms = std.time.milliTimestamp();
            var wake_ms: i64 = now_ms + @as(i64, WS_POOL_CHECK_INTERVAL_S) * 1000;
            var has_immediate_work = false;
            var bit = self.buckets.iterator();
            while (bit.next()) |kv| {
                const key = kv.key_ptr.*;
                const bucket = kv.value_ptr;
                for (bucket.idle.items) |entry| {
                    wake_ms = @min(wake_ms, entry.created_ms + WS_POOL_MAX_AGE_MS);
                }
                if (bucket.idle.items.len < self.cfg.pool_size and self.cfg.getDcRedirect(key.dc) != null) {
                    if (bucket.refill_after_ms <= now_ms) {
                        has_immediate_work = true;
                        break;
                    }
                    wake_ms = @min(wake_ms, bucket.refill_after_ms);
                }
            }
            if (!has_immediate_work) {
                const wait_ms = @max(@as(i64, 1), wake_ms - now_ms);
                const wait_ns: u64 = @intCast(@as(u64, @intCast(wait_ms)) * std.time.ns_per_ms);
                self.cond.timedWait(&self.mutex, wait_ns) catch {};
            }
            self.mutex.unlock();
        }
    }

    pub fn close(self: *WsPool) void {
        var t_opt: ?std.Thread = null;
        {
            self.mutex.lock();
            if (self.closed) {
                self.mutex.unlock();
                return;
            }
            self.stopping = true;
            self.closed = true;
            self.stopping_atomic.store(true, .release);
            self.cond.broadcast();
            t_opt = self.thread;
            self.thread = null;
            self.mutex.unlock();
        }

        if (t_opt) |t| t.join();

        var to_close: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer {
            for (to_close.items) |ws| ws.closeAndDestroy();
            to_close.deinit(self.allocator);
        }

        self.mutex.lock();
        var bit = self.buckets.valueIterator();
        while (bit.next()) |bucket| {
            for (bucket.idle.items) |entry| {
                to_close.append(self.allocator, entry.ws) catch {
                    entry.ws.closeAndDestroy();
                };
            }
            bucket.idle.clearRetainingCapacity();
        }
        self.mutex.unlock();
    }

    pub fn deinit(self: *WsPool) void {
        self.close();
        var bit = self.buckets.valueIterator();
        while (bit.next()) |bucket| {
            bucket.idle.deinit(self.allocator);
        }
        self.buckets.deinit(self.allocator);
        self.direct_cooldown_ms.deinit(self.allocator);
    }
};

fn appendUrlEncoded(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    const hex = "0123456789ABCDEF";
    for (s) |c| {
        const unreserved = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
        if (unreserved) {
            try out.append(allocator, c);
        } else {
            try out.appendSlice(allocator, &.{ '%', hex[c >> 4], hex[c & 0x0F] });
        }
    }
}

pub const CfWorkerResult = struct {
    ws: *websocket.RawWebSocket,
    worker_domain: []const u8,
};

pub const CfWorkerPool = struct {
    pub const WS_POOL_MAX_AGE_S: i64 = 100;
    pub const WS_POOL_CHECK_INTERVAL_S: u64 = 5;
    pub const PER_DC_LIMIT: usize = 1;
    pub const REFILL_BACKOFF_INITIAL_S: i64 = 1;
    pub const REFILL_BACKOFF_MAX_S: i64 = 3600;
    pub const FAILURE_COOLDOWN_S: i64 = 60;
    const WS_POOL_MAX_AGE_MS: i64 = WS_POOL_MAX_AGE_S * 1000;

    const PoolEntry = struct {
        ws: *websocket.RawWebSocket,
        created_ms: i64,
        worker_domain: []const u8, // interned in pool.interned_domains
    };

    const DcBucket = struct {
        idle: std.ArrayListUnmanaged(PoolEntry) = .empty,
        fallback_dst: []u8,
        worker_domains: std.ArrayListUnmanaged([]const u8) = .empty, // interned slices
        refill_failures: u32 = 0,
        refill_after_ms: i64 = 0,
    };

    allocator: std.mem.Allocator,
    cfg: *const config.ProxyConfig,
    ca_store: *const transport.CaStore,
    stats_ptr: *stats.Stats,

    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    buckets: std.AutoHashMapUnmanaged(i32, DcBucket) = .empty,
    exhausted_until_ms: std.StringHashMapUnmanaged(i64) = .empty, // keys are interned slices
    interned_domains: std.StringHashMapUnmanaged(void) = .empty,
    thread: ?std.Thread = null,
    stopping: bool = false,
    closed: bool = false,
    stopping_atomic: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    try_secure_first: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),

    pub fn init(
        allocator: std.mem.Allocator,
        cfg_ptr: *const config.ProxyConfig,
        ca_store_ptr: *const transport.CaStore,
        stats_ptr: *stats.Stats,
    ) CfWorkerPool {
        return .{
            .allocator = allocator,
            .cfg = cfg_ptr,
            .ca_store = ca_store_ptr,
            .stats_ptr = stats_ptr,
        };
    }

    fn internDomainLocked(self: *CfWorkerPool, domain: []const u8) ![]const u8 {
        if (self.interned_domains.getKey(domain)) |existing| {
            return existing;
        }
        const duped = try self.allocator.dupe(u8, domain);
        errdefer self.allocator.free(duped);
        try self.interned_domains.put(self.allocator, duped, {});
        return duped;
    }

    fn ensureThreadLocked(self: *CfWorkerPool) void {
        if (self.thread != null or self.stopping or self.closed or self.cfg.pool_size == 0) return;
        self.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{self}) catch |err| {
            config.logWarn("CF worker pool failed to spawn worker thread: {s}", .{@errorName(err)});
            return;
        };
    }

    fn registerBucketLocked(
        self: *CfWorkerPool,
        dc: i32,
        fallback_dst: []const u8,
        worker_domains: []const []const u8,
    ) !*DcBucket {
        const gop = try self.buckets.getOrPut(self.allocator, dc);
        if (!gop.found_existing) {
            const dst_copy = try self.allocator.dupe(u8, fallback_dst);
            errdefer self.allocator.free(dst_copy);
            gop.value_ptr.* = .{
                .fallback_dst = dst_copy,
            };
        } else if (!std.mem.eql(u8, gop.value_ptr.fallback_dst, fallback_dst)) {
            const dst_copy = try self.allocator.dupe(u8, fallback_dst);
            self.allocator.free(gop.value_ptr.fallback_dst);
            gop.value_ptr.fallback_dst = dst_copy;
        }

        gop.value_ptr.worker_domains.clearRetainingCapacity();
        for (worker_domains) |wd| {
            const interned = try self.internDomainLocked(wd);
            try gop.value_ptr.worker_domains.append(self.allocator, interned);
        }
        return gop.value_ptr;
    }

    pub fn warmup(self: *CfWorkerPool) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.cfg.pool_size == 0 or self.closed or self.cfg.cfproxy_worker_domains.items.len == 0) return;

        var count: usize = 0;
        for (config.DC_DEFAULT_IPS) |entry| {
            if (self.cfg.getDcRedirect(entry.dc) != null) continue;
            _ = self.registerBucketLocked(entry.dc, entry.ip, self.cfg.cfproxy_worker_domains.items) catch continue;
            count += 1;
        }

        if (count > 0) {
            self.ensureThreadLocked();
            self.cond.signal();
            config.logInfo("CF worker pool warmup started for {d} DC(s)", .{count});
        }
    }

    pub fn get(
        self: *CfWorkerPool,
        dc: i32,
        fallback_dst: []const u8,
        worker_domains: []const []const u8,
    ) ?CfWorkerResult {
        if (self.cfg.pool_size == 0 or worker_domains.len == 0) return null;

        var stale_list: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer {
            for (stale_list.items) |ws| ws.closeAndDestroy();
            stale_list.deinit(self.allocator);
        }

        const now_ms = std.time.milliTimestamp();
        var result: ?CfWorkerResult = null;

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            if (self.closed) return null;
            self.ensureThreadLocked();

            const bucket = self.registerBucketLocked(dc, fallback_dst, worker_domains) catch {
                stats.Stats.inc(&self.stats_ptr.cf_pool_misses);
                return null;
            };

            while (bucket.idle.items.len > 0) {
                const entry = bucket.idle.orderedRemove(0);
                if (isWsStale(entry.ws, entry.created_ms, now_ms, WS_POOL_MAX_AGE_MS)) {
                    stale_list.append(self.allocator, entry.ws) catch {
                        entry.ws.closeAndDestroy();
                    };
                    continue;
                }
                const age_s: f64 = @as(f64, @floatFromInt(now_ms - entry.created_ms)) / 1000.0;
                stats.Stats.inc(&self.stats_ptr.cf_pool_hits);
                config.logDebug(
                    "CF worker pool hit DC{d} via {s} (age={d:.1}s, left={d})",
                    .{ dc, entry.worker_domain, age_s, bucket.idle.items.len },
                );
                result = .{
                    .ws = entry.ws,
                    .worker_domain = entry.worker_domain,
                };
                break;
            }

            if (result == null) {
                stats.Stats.inc(&self.stats_ptr.cf_pool_misses);
            }
            self.cond.signal();
        }

        return result;
    }

    pub fn availableDomainsAlloc(
        self: *CfWorkerPool,
        allocator: std.mem.Allocator,
        worker_domains: []const []const u8,
    ) ![]const []const u8 {
        var list: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer list.deinit(allocator);

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            const now_ms = std.time.milliTimestamp();
            for (worker_domains) |domain| {
                var dup = false;
                for (list.items) |existing| {
                    if (std.mem.eql(u8, existing, domain)) {
                        dup = true;
                        break;
                    }
                }
                if (dup) continue;

                if (self.exhausted_until_ms.get(domain)) |until_ms| {
                    if (until_ms > now_ms) continue;
                    _ = self.exhausted_until_ms.remove(domain);
                }
                const interned = try self.internDomainLocked(domain);
                try list.append(allocator, interned);
            }
        }

        if (list.items.len > 1) {
            std.crypto.random.shuffle([]const u8, list.items);
        }
        return try list.toOwnedSlice(allocator);
    }

    pub fn reportHttpError(self: *CfWorkerPool, worker_domain: []const u8, status_code: u16) void {
        const now_ms = std.time.milliTimestamp();
        const exhausted_until_ms: i64 = if (status_code == 429) blk: {
            const now_wall_s = std.time.timestamp();
            const mod_day = @mod(now_wall_s, 86400);
            const rem_s: i64 = 86400 - mod_day;
            break :blk now_ms + rem_s * 1000;
        } else if (status_code >= 500)
            now_ms + FAILURE_COOLDOWN_S * 1000
        else
            return;

        self.setExhausted(worker_domain, exhausted_until_ms, now_ms, if (status_code == 429) "daily request limit" else "HTTP 5xx");
    }

    pub fn reportNetworkError(self: *CfWorkerPool, worker_domain: []const u8, reason: []const u8) void {
        const now_ms = std.time.milliTimestamp();
        self.setExhausted(worker_domain, now_ms + FAILURE_COOLDOWN_S * 1000, now_ms, reason);
    }

    fn setExhausted(
        self: *CfWorkerPool,
        worker_domain: []const u8,
        exhausted_until_ms: i64,
        now_ms: i64,
        reason: []const u8,
    ) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.exhausted_until_ms.get(worker_domain)) |existing| {
            if (existing > now_ms) return;
        }
        const key = self.internDomainLocked(worker_domain) catch return;
        self.exhausted_until_ms.put(self.allocator, key, exhausted_until_ms) catch return;

        const dur_s = @max(@as(i64, 1), @divFloor(exhausted_until_ms - now_ms, 1000));
        config.logWarn("CF worker {s} disabled for {d} seconds: {s}", .{ worker_domain, dur_s, reason });
    }

    fn deferIfAllWorkersPausedLocked(
        self: *CfWorkerPool,
        bucket: *DcBucket,
        now_ms: i64,
    ) bool {
        if (bucket.worker_domains.items.len == 0) return true;
        var first_available: i64 = std.math.maxInt(i64);
        for (bucket.worker_domains.items) |wd| {
            const until_ms = self.exhausted_until_ms.get(wd) orelse now_ms;
            first_available = @min(first_available, until_ms);
        }
        if (first_available <= now_ms) return false;
        bucket.refill_after_ms = first_available;
        return true;
    }

    pub fn connectOne(
        self: *CfWorkerPool,
        worker_domains: []const []const u8,
        fallback_dst: []const u8,
        dc: i32,
        timeout_ms: u32,
    ) ?CfWorkerResult {
        var path_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer path_buf.deinit(self.allocator);
        path_buf.appendSlice(self.allocator, "/apiws?dst=") catch return null;
        appendUrlEncoded(&path_buf, self.allocator, fallback_dst) catch return null;
        var dc_buf: [32]u8 = undefined;
        const dc_suffix = std.fmt.bufPrint(&dc_buf, "&dc={d}", .{dc}) catch return null;
        path_buf.appendSlice(self.allocator, dc_suffix) catch return null;
        const path = path_buf.items;

        const avail = self.availableDomainsAlloc(self.allocator, worker_domains) catch return null;
        defer self.allocator.free(avail);

        const first_secure = self.try_secure_first.load(.acquire);
        const secure_modes_2 = [2]bool{ first_secure, !first_secure };
        const secure_modes_1 = [1]bool{false};
        const modes: []const bool = if (self.cfg.disable_secure) &secure_modes_1 else &secure_modes_2;

        for (avail) |worker_domain| {
            for (modes, 0..) |secure, attempt_idx| {
                if (self.stopping_atomic.load(.acquire)) return null;

                const outcome = websocket.RawWebSocket.connect(
                    self.allocator,
                    worker_domain,
                    worker_domain,
                    path,
                    null,
                    secure,
                    self.ca_store,
                    self.cfg.insecure,
                    timeout_ms,
                    self.cfg.buffer_size,
                    self.cfg.dpi_cfg,
                ) catch |err| {
                    config.logDebug(
                        "CF worker connect DC{d} via {s} for {s} failed (tls={}): {s}",
                        .{ dc, worker_domain, fallback_dst, secure, @errorName(err) },
                    );
                    const is_timeout = (err == error.ConnectTimeout or err == error.ConnectionTimedOut or err == error.WouldBlock);
                    if (attempt_idx + 1 < modes.len and is_timeout) {
                        continue;
                    }
                    self.reportNetworkError(worker_domain, @errorName(err));
                    break;
                };

                switch (outcome) {
                    .ok => |ws| {
                        self.try_secure_first.store(secure, .release);
                        return .{
                            .ws = ws,
                            .worker_domain = worker_domain,
                        };
                    },
                    .http_error => |code| {
                        config.logDebug(
                            "CF worker connect DC{d} via {s} for {s} failed (tls={}): HTTP {d}",
                            .{ dc, worker_domain, fallback_dst, secure, code },
                        );
                        self.reportHttpError(worker_domain, code);
                        break;
                    },
                }
            }
        }
        return null;
    }

    fn workerMain(self: *CfWorkerPool) void {
        var expired: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer expired.deinit(self.allocator);

        var work_domains: std.ArrayListUnmanaged([]const u8) = .empty;
        defer work_domains.deinit(self.allocator);

        var work_dst: std.ArrayListUnmanaged(u8) = .empty;
        defer work_dst.deinit(self.allocator);

        while (true) {
            // 1. Rotate stale/expired entries under lock, close outside lock.
            {
                self.mutex.lock();
                if (self.stopping) {
                    self.mutex.unlock();
                    break;
                }
                const now_ms = std.time.milliTimestamp();
                var bit = self.buckets.iterator();
                while (bit.next()) |kv| {
                    const dc = kv.key_ptr.*;
                    const bucket = kv.value_ptr;
                    var write_idx: usize = 0;
                    var rotated_count: usize = 0;
                    for (bucket.idle.items) |entry| {
                        if (isWsStale(entry.ws, entry.created_ms, now_ms, WS_POOL_MAX_AGE_MS)) {
                            expired.append(self.allocator, entry.ws) catch {
                                entry.ws.closeAndDestroy();
                            };
                            rotated_count += 1;
                        } else {
                            bucket.idle.items[write_idx] = entry;
                            write_idx += 1;
                        }
                    }
                    bucket.idle.items.len = write_idx;
                    if (rotated_count > 0) {
                        config.logDebug(
                            "CF worker pool rotated DC{d}: {d} stale, {d} ready",
                            .{ dc, rotated_count, bucket.idle.items.len },
                        );
                    }
                }
                self.mutex.unlock();
            }

            if (expired.items.len > 0) {
                for (expired.items) |ws| ws.closeAndDestroy();
                expired.clearRetainingCapacity();
            }

            // 2. Pick one DC bucket to refill.
            var target_dc: ?i32 = null;
            var needed: usize = 0;
            work_domains.clearRetainingCapacity();
            work_dst.clearRetainingCapacity();

            {
                self.mutex.lock();
                if (self.stopping) {
                    self.mutex.unlock();
                    break;
                }
                const now_ms = std.time.milliTimestamp();
                const target_size = @min(self.cfg.pool_size, PER_DC_LIMIT);
                var bit = self.buckets.iterator();
                while (bit.next()) |kv| {
                    const dc = kv.key_ptr.*;
                    const bucket = kv.value_ptr;
                    if (bucket.idle.items.len < target_size and
                        !self.deferIfAllWorkersPausedLocked(bucket, now_ms) and
                        now_ms >= bucket.refill_after_ms)
                    {
                        work_dst.appendSlice(self.allocator, bucket.fallback_dst) catch break;
                        work_domains.appendSlice(self.allocator, bucket.worker_domains.items) catch break;
                        target_dc = dc;
                        needed = target_size - bucket.idle.items.len;
                        break;
                    }
                }
                self.mutex.unlock();
            }

            // 3. Connect outside lock.
            if (target_dc) |dc| {
                var connected: usize = 0;
                var i: usize = 0;
                while (i < needed) : (i += 1) {
                    if (self.stopping_atomic.load(.acquire)) break;
                    const res = self.connectOne(work_domains.items, work_dst.items, dc, 8000) orelse break;

                    var discard = false;
                    {
                        self.mutex.lock();
                        const target_size = @min(self.cfg.pool_size, PER_DC_LIMIT);
                        if (self.stopping) {
                            discard = true;
                        } else if (self.buckets.getPtr(dc)) |bucket| {
                            if (bucket.idle.items.len < target_size) {
                                bucket.idle.append(self.allocator, .{
                                    .ws = res.ws,
                                    .created_ms = std.time.milliTimestamp(),
                                    .worker_domain = res.worker_domain,
                                }) catch {
                                    discard = true;
                                };
                                if (!discard) {
                                    bucket.refill_failures = 0;
                                    bucket.refill_after_ms = 0;
                                    connected += 1;
                                }
                            } else {
                                discard = true;
                            }
                        } else {
                            discard = true;
                        }
                        self.mutex.unlock();
                    }
                    if (discard) {
                        res.ws.closeAndDestroy();
                        break;
                    }
                }

                {
                    self.mutex.lock();
                    if (!self.stopping) {
                        if (self.buckets.getPtr(dc)) |bucket| {
                            if (connected == 0) {
                                const now_ms = std.time.milliTimestamp();
                                if (!self.deferIfAllWorkersPausedLocked(bucket, now_ms)) {
                                    bucket.refill_failures +|= 1;
                                    const delay_s = computeBackoffS(
                                        bucket.refill_failures,
                                        REFILL_BACKOFF_INITIAL_S,
                                        REFILL_BACKOFF_MAX_S,
                                    );
                                    bucket.refill_after_ms = now_ms + delay_s * 1000;
                                    config.logInfo("CF worker pool refill failed for DC{d}, retry in {d}s", .{ dc, delay_s });
                                }
                            } else {
                                config.logDebug("CF worker pool refilled DC{d}: {d} ready", .{ dc, bucket.idle.items.len });
                            }
                        }
                    }
                    self.mutex.unlock();
                }
                continue;
            }

            // 4. Wait until next check interval, earliest expiry, or earliest backoff end.
            self.mutex.lock();
            if (self.stopping) {
                self.mutex.unlock();
                break;
            }
            const now_ms = std.time.milliTimestamp();
            const target_size = @min(self.cfg.pool_size, PER_DC_LIMIT);
            var wake_ms: i64 = now_ms + @as(i64, WS_POOL_CHECK_INTERVAL_S) * 1000;
            var has_immediate_work = false;
            var bit = self.buckets.iterator();
            while (bit.next()) |kv| {
                const bucket = kv.value_ptr;
                for (bucket.idle.items) |entry| {
                    wake_ms = @min(wake_ms, entry.created_ms + WS_POOL_MAX_AGE_MS);
                }
                if (bucket.idle.items.len < target_size and bucket.worker_domains.items.len > 0) {
                    if (!self.deferIfAllWorkersPausedLocked(bucket, now_ms)) {
                        if (bucket.refill_after_ms <= now_ms) {
                            has_immediate_work = true;
                            break;
                        }
                        wake_ms = @min(wake_ms, bucket.refill_after_ms);
                    } else {
                        wake_ms = @min(wake_ms, bucket.refill_after_ms);
                    }
                }
            }
            if (!has_immediate_work) {
                const wait_ms = @max(@as(i64, 1), wake_ms - now_ms);
                const wait_ns: u64 = @intCast(@as(u64, @intCast(wait_ms)) * std.time.ns_per_ms);
                self.cond.timedWait(&self.mutex, wait_ns) catch {};
            }
            self.mutex.unlock();
        }
    }

    pub fn close(self: *CfWorkerPool) void {
        var t_opt: ?std.Thread = null;
        {
            self.mutex.lock();
            if (self.closed) {
                self.mutex.unlock();
                return;
            }
            self.stopping = true;
            self.closed = true;
            self.stopping_atomic.store(true, .release);
            self.cond.broadcast();
            t_opt = self.thread;
            self.thread = null;
            self.mutex.unlock();
        }

        if (t_opt) |t| t.join();

        var to_close: std.ArrayListUnmanaged(*websocket.RawWebSocket) = .empty;
        defer {
            for (to_close.items) |ws| ws.closeAndDestroy();
            to_close.deinit(self.allocator);
        }

        self.mutex.lock();
        var bit = self.buckets.valueIterator();
        while (bit.next()) |bucket| {
            for (bucket.idle.items) |entry| {
                to_close.append(self.allocator, entry.ws) catch {
                    entry.ws.closeAndDestroy();
                };
            }
            bucket.idle.clearRetainingCapacity();
        }
        self.mutex.unlock();
    }

    pub fn deinit(self: *CfWorkerPool) void {
        self.close();
        var bit = self.buckets.valueIterator();
        while (bit.next()) |bucket| {
            bucket.idle.deinit(self.allocator);
            self.allocator.free(bucket.fallback_dst);
            bucket.worker_domains.deinit(self.allocator);
        }
        self.buckets.deinit(self.allocator);
        self.exhausted_until_ms.deinit(self.allocator);

        var kit = self.interned_domains.keyIterator();
        while (kit.next()) |k| self.allocator.free(k.*);
        self.interned_domains.deinit(self.allocator);
    }
};

test "WsPool lifecycle and exponential backoff" {
    const alloc = std.testing.allocator;
    var cfg = try config.ProxyConfig.initDefault(alloc);
    defer cfg.deinit();
    cfg.pool_size = 0; // disable network background connects in unit test

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);
    var st: stats.Stats = .{};

    var pool = WsPool.init(alloc, &cfg, &ca_store, &st);
    defer pool.deinit();

    pool.warmup();
    try std.testing.expect(pool.get(2, false, false) == null);
    try std.testing.expect(!pool.try_fronting_first.load(.acquire));

    try std.testing.expectEqual(@as(i64, 1), computeBackoffS(1, WsPool.REFILL_BACKOFF_INITIAL_S, WsPool.REFILL_BACKOFF_MAX_S));
    try std.testing.expectEqual(@as(i64, 2), computeBackoffS(2, WsPool.REFILL_BACKOFF_INITIAL_S, WsPool.REFILL_BACKOFF_MAX_S));
    try std.testing.expectEqual(@as(i64, 4), computeBackoffS(3, WsPool.REFILL_BACKOFF_INITIAL_S, WsPool.REFILL_BACKOFF_MAX_S));
    try std.testing.expectEqual(@as(i64, 3600), computeBackoffS(20, WsPool.REFILL_BACKOFF_INITIAL_S, WsPool.REFILL_BACKOFF_MAX_S));
}

test "WsPool staleness check via socketpair EOF" {
    const alloc = std.testing.allocator;
    var fds: [2]std.posix.socket_t = undefined;
    const rc = std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds);
    try std.testing.expectEqual(@as(usize, 0), rc);

    const stream = try alloc.create(transport.Stream);
    stream.* = .{
        .sock_fd = fds[0],
        .net_stream = .{ .handle = fds[0] },
        .tls_ptr = null,
        .allocator = alloc,
        .closed = false,
    };
    const ws = try alloc.create(websocket.RawWebSocket);
    ws.* = .{
        .allocator = alloc,
        .stream = stream,
    };
    defer ws.closeAndDestroy();

    const now_ms = std.time.milliTimestamp();
    try std.testing.expect(!isWsStale(ws, now_ms, now_ms, WsPool.WS_POOL_MAX_AGE_S * 1000));
    try std.testing.expect(isWsStale(ws, now_ms - 120_000, now_ms, WsPool.WS_POOL_MAX_AGE_S * 1000));

    // Closing peer triggers POLLIN + recv(MSG_PEEK) == 0 (unexpected EOF)
    std.posix.close(fds[1]);
    try std.testing.expect(isWsStale(ws, now_ms, now_ms, WsPool.WS_POOL_MAX_AGE_S * 1000));
}

test "CfWorkerPool lifecycle, HTTP 429/500/404 cooldowns, and availableDomainsAlloc" {
    const alloc = std.testing.allocator;
    var cfg = try config.ProxyConfig.initDefault(alloc);
    defer cfg.deinit();
    cfg.pool_size = 0;

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);
    var st: stats.Stats = .{};

    var pool = CfWorkerPool.init(alloc, &cfg, &ca_store, &st);
    defer pool.deinit();

    pool.warmup();
    const workers = [_][]const u8{ "w1.workers.dev", "w2.workers.dev", "w3.workers.dev", "w1.workers.dev" };
    try std.testing.expect(pool.get(1, "149.154.175.50", &workers) == null);

    // 404 should NOT disable domain
    pool.reportHttpError("w1.workers.dev", 404);
    // 502 should disable w2 for 60s
    pool.reportHttpError("w2.workers.dev", 502);
    // 429 should disable w3 until UTC midnight
    pool.reportHttpError("w3.workers.dev", 429);

    const avail = try pool.availableDomainsAlloc(alloc, &workers);
    defer alloc.free(avail);
    try std.testing.expectEqual(@as(usize, 1), avail.len);
    try std.testing.expectEqualStrings("w1.workers.dev", avail[0]);

    // Network error disables w1 for 60s
    pool.reportNetworkError("w1.workers.dev", "ConnectTimeout");
    const avail2 = try pool.availableDomainsAlloc(alloc, &workers);
    defer alloc.free(avail2);
    try std.testing.expectEqual(@as(usize, 0), avail2.len);
}

test "WsPool background worker thread warmup and clean shutdown" {
    const alloc = std.testing.allocator;
    var cfg = try config.ProxyConfig.initDefault(alloc);
    defer cfg.deinit();
    // Point DC2 to loopback with pool_size=1; wait: RawWebSocket.connect connects to port 443.
    // Use a custom test only verifying thread spawn + shutdown by setting pool_size=1 with empty dc_redirects first,
    // then verifying get() spawns thread and close() joins cleanly.
    var vit = cfg.dc_redirects.valueIterator();
    while (vit.next()) |v| alloc.free(v.*);
    cfg.dc_redirects.clearRetainingCapacity();
    cfg.pool_size = 1;

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);
    var st: stats.Stats = .{};

    var pool = WsPool.init(alloc, &cfg, &ca_store, &st);
    defer pool.deinit();

    // Ensure thread spawns cleanly via ensureThreadLocked and shuts down via close()
    {
        pool.mutex.lock();
        pool.ensureThreadLocked();
        pool.mutex.unlock();
    }
    pool.close();
}

test "WsPool reportThrottle flips route, sets cooldown, and purges idle entry" {
    const alloc = std.testing.allocator;
    var cfg = try config.ProxyConfig.initDefault(alloc);
    defer cfg.deinit();
    cfg.pool_size = 2;

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);
    var st: stats.Stats = .{};

    var pool = WsPool.init(alloc, &cfg, &ca_store, &st);
    defer pool.deinit();

    var fds: [2]std.posix.socket_t = undefined;
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds));
    defer std.posix.close(fds[1]);

    const stream = try alloc.create(transport.Stream);
    stream.* = .{
        .sock_fd = fds[0],
        .net_stream = .{ .handle = fds[0] },
        .tls_ptr = null,
        .allocator = alloc,
        .closed = false,
    };
    const ws = try alloc.create(websocket.RawWebSocket);
    ws.* = .{ .allocator = alloc, .stream = stream };

    {
        pool.mutex.lock();
        const gop = try pool.buckets.getOrPutValue(alloc, .{ .dc = 2, .is_media = false, .is_test_dc = false }, .{});
        try gop.value_ptr.idle.append(alloc, .{
            .ws = ws,
            .created_ms = std.time.milliTimestamp(),
            .route = .direct,
        });
        pool.mutex.unlock();
    }

    pool.reportThrottle(2, false, false, .direct);
    try std.testing.expect(pool.try_fronting_first.load(.acquire));

    {
        pool.mutex.lock();
        defer pool.mutex.unlock();
        const b = pool.buckets.get(.{ .dc = 2, .is_media = false, .is_test_dc = false }).?;
        try std.testing.expectEqual(@as(usize, 0), b.idle.items.len);
        try std.testing.expect(pool.direct_cooldown_ms.get(2).? > std.time.milliTimestamp());
    }

    pool.reportThrottle(2, false, false, .{ .fronting = 0 });
    try std.testing.expectEqual(@as(usize, 1), pool.next_sni_idx.load(.acquire));
}
