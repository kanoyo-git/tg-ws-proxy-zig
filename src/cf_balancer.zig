const std = @import("std");
const config = @import("config.zig");
const dpi = @import("dpi.zig");
const transport = @import("transport.zig");
const websocket = @import("websocket.zig");

pub const CFPROXY_ENC = [_][]const u8{
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
};

const CO_UK_SUFFIX = ".co.uk";

/// Exact port of `_dd()` from Flowseal/tg-ws-proxy/proxy/config.py.
pub fn decodeCfDomainBuf(enc: []const u8, out: []u8) ![]const u8 {
    if (enc.len < 4 or !std.mem.eql(u8, enc[enc.len - 4 ..], ".com")) {
        if (out.len < enc.len) return error.NoSpaceLeft;
        @memcpy(out[0..enc.len], enc);
        return out[0..enc.len];
    }
    const prefix = enc[0 .. enc.len - 4];
    const needed = prefix.len + CO_UK_SUFFIX.len;
    if (out.len < needed) return error.NoSpaceLeft;

    var alpha_count: usize = 0;
    for (prefix) |c| {
        if (std.ascii.isAlphabetic(c)) alpha_count += 1;
    }
    const shift: i32 = @intCast(alpha_count);

    for (prefix, 0..) |c, i| {
        if (std.ascii.isAlphabetic(c)) {
            const base: i32 = if (c > '`') 'a' else 'A';
            const idx: i32 = @as(i32, c) - base;
            const dec: i32 = @mod(idx - shift, 26) + base;
            out[i] = @intCast(dec);
        } else {
            out[i] = c;
        }
    }
    @memcpy(out[prefix.len..][0..CO_UK_SUFFIX.len], CO_UK_SUFFIX);
    return out[0..needed];
}

pub fn decodeCfDomainAlloc(allocator: std.mem.Allocator, enc: []const u8) ![]u8 {
    const max_len = enc.len + CO_UK_SUFFIX.len;
    const buf = try allocator.alloc(u8, max_len);
    errdefer allocator.free(buf);
    const slice = try decodeCfDomainBuf(enc, buf);
    if (slice.len == buf.len) return buf;
    return try allocator.realloc(buf, slice.len);
}

fn comptimeDecodeAll() [CFPROXY_ENC.len][]const u8 {
    @setEvalBranchQuota(10000);
    var res: [CFPROXY_ENC.len][]const u8 = undefined;
    for (CFPROXY_ENC, 0..) |enc, i| {
        var tmp: [64]u8 = undefined;
        const decoded = decodeCfDomainBuf(enc, &tmp) catch unreachable;
        const final: [decoded.len]u8 = tmp[0..decoded.len].*;
        const copy = final;
        res[i] = &copy;
    }
    return res;
}

pub const CFPROXY_DEFAULT_DOMAINS: [CFPROXY_ENC.len][]const u8 = comptimeDecodeAll();

pub const BALANCER_DCS = [_]i32{ 1, 2, 3, 4, 5, 203 };

pub const Balancer = struct {
    allocator: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    domains: std.ArrayListUnmanaged([]u8) = .empty,
    dc_to_domain: std.AutoHashMapUnmanaged(i32, []u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, initial_domains: []const []const u8) !Balancer {
        var b: Balancer = .{ .allocator = allocator };
        errdefer b.deinit();
        if (initial_domains.len > 0) {
            try b.updateDomainsList(initial_domains);
        }
        return b;
    }

    pub fn deinit(self: *Balancer) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        for (self.domains.items) |d| self.allocator.free(d);
        self.domains.deinit(self.allocator);

        var vit = self.dc_to_domain.valueIterator();
        while (vit.next()) |v| self.allocator.free(v.*);
        self.dc_to_domain.deinit(self.allocator);
    }

    fn sameDomainMultisetLocked(self: *const Balancer, new_list: []const []const u8) bool {
        if (self.domains.items.len != new_list.len) return false;
        // Compare multiset equality (matching Python Counter(self.domains) == Counter(domains_list))
        for (self.domains.items) |d| {
            var c_old: usize = 0;
            var c_new: usize = 0;
            for (self.domains.items) |x| {
                if (std.mem.eql(u8, d, x)) c_old += 1;
            }
            for (new_list) |x| {
                if (std.mem.eql(u8, d, x)) c_new += 1;
            }
            if (c_old != c_new) return false;
        }
        return true;
    }

    pub fn updateDomainsList(self: *Balancer, domains_list: []const []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.sameDomainMultisetLocked(domains_list)) return;

        var new_domains: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer {
            for (new_domains.items) |d| self.allocator.free(d);
            new_domains.deinit(self.allocator);
        }
        try new_domains.ensureTotalCapacity(self.allocator, domains_list.len);
        for (domains_list) |d| {
            new_domains.appendAssumeCapacity(try self.allocator.dupe(u8, d));
        }

        var new_map: std.AutoHashMapUnmanaged(i32, []u8) = .empty;
        errdefer {
            var vit = new_map.valueIterator();
            while (vit.next()) |v| self.allocator.free(v.*);
            new_map.deinit(self.allocator);
        }
        if (new_domains.items.len > 0) {
            for (BALANCER_DCS) |dc_id| {
                const idx = std.crypto.random.intRangeLessThan(usize, 0, new_domains.items.len);
                const chosen = try self.allocator.dupe(u8, new_domains.items[idx]);
                errdefer self.allocator.free(chosen);
                try new_map.put(self.allocator, dc_id, chosen);
            }
        }

        // Swap and free old state
        for (self.domains.items) |d| self.allocator.free(d);
        self.domains.deinit(self.allocator);
        self.domains = new_domains;

        var old_vit = self.dc_to_domain.valueIterator();
        while (old_vit.next()) |v| self.allocator.free(v.*);
        self.dc_to_domain.deinit(self.allocator);
        self.dc_to_domain = new_map;
    }

    pub fn updateDomainForDc(self: *Balancer, dc_id: i32, domain: []const u8) !bool {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.dc_to_domain.get(dc_id)) |existing| {
            if (std.mem.eql(u8, existing, domain)) return false;
        }
        const duped = try self.allocator.dupe(u8, domain);
        errdefer self.allocator.free(duped);

        const gop = try self.dc_to_domain.getOrPut(self.allocator, dc_id);
        if (gop.found_existing) {
            self.allocator.free(gop.value_ptr.*);
        }
        gop.value_ptr.* = duped;
        return true;
    }

    pub fn getDomainsForDcAlloc(self: *Balancer, allocator: std.mem.Allocator, dc_id: i32) ![][]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var out: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer {
            for (out.items) |d| allocator.free(d);
            out.deinit(allocator);
        }

        const current_domain = self.dc_to_domain.get(dc_id);
        if (current_domain) |cur| {
            try out.append(allocator, try allocator.dupe(u8, cur));
        }

        if (self.domains.items.len > 0) {
            const indices = try allocator.alloc(usize, self.domains.items.len);
            defer allocator.free(indices);
            for (indices, 0..) |*slot, i| slot.* = i;
            std.crypto.random.shuffle(usize, indices);

            for (indices) |idx| {
                const d = self.domains.items[idx];
                if (current_domain) |cur| {
                    if (std.mem.eql(u8, d, cur)) continue;
                }
                try out.append(allocator, try allocator.dupe(u8, d));
            }
        }

        return try out.toOwnedSlice(allocator);
    }

    pub fn freeDomainsList(allocator: std.mem.Allocator, list: [][]u8) void {
        for (list) |d| allocator.free(d);
        allocator.free(list);
    }
};

pub const CfCandidate = struct {
    name: []const u8,
    host: []const u8,
};

pub const CfConnectResult = struct {
    ws: *websocket.RawWebSocket,
    /// Aliases `candidates[i].name` passed to `connectCfDomains`.
    name: []const u8,
    use_tls: bool,
};

pub const CfWsState = struct {
    pub const CF_TIMEOUT_COOLDOWN_S: i64 = 30;
    pub const CF_CONNECT_TIMEOUTS_MS = [_]u32{ 3000, 3000, 5000, 5000, 10000 };
    const CF_TIMEOUT_COOLDOWN_MS: i64 = CF_TIMEOUT_COOLDOWN_S * 1000;
    const INF_MS: i64 = std.math.maxInt(i64);

    allocator: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    tls_ok: u64 = 0,
    no_tls_ok: u64 = 0,
    /// Keys are `"<domain>\x00T"` or `"<domain>\x00F"` owned by `self.allocator`.
    timeout_until_ms: std.StringHashMapUnmanaged(i64) = .empty,

    pub fn init(allocator: std.mem.Allocator) CfWsState {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *CfWsState) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.clearMapLocked();
    }

    pub fn reset(self: *CfWsState) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.clearMapLocked();
        self.tls_ok = 0;
        self.no_tls_ok = 0;
    }

    fn clearMapLocked(self: *CfWsState) void {
        var kit = self.timeout_until_ms.keyIterator();
        while (kit.next()) |k| self.allocator.free(k.*);
        self.timeout_until_ms.deinit(self.allocator);
        self.timeout_until_ms = .empty;
    }

    fn formatKey(allocator: std.mem.Allocator, name: []const u8, use_tls: bool) ![]u8 {
        const buf = try allocator.alloc(u8, name.len + 2);
        @memcpy(buf[0..name.len], name);
        buf[name.len] = 0;
        buf[name.len + 1] = if (use_tls) 'T' else 'F';
        return buf;
    }

    fn formatKeyStack(buf: []u8, name: []const u8, use_tls: bool) ?[]const u8 {
        if (name.len + 2 > buf.len) return null;
        @memcpy(buf[0..name.len], name);
        buf[name.len] = 0;
        buf[name.len + 1] = if (use_tls) 'T' else 'F';
        return buf[0 .. name.len + 2];
    }

    pub fn cfPrefersTls(self: *CfWsState) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.tls_ok >= self.no_tls_ok;
    }

    pub fn cfTlsInCooldown(self: *CfWsState, name: []const u8) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        var stack_buf: [512]u8 = undefined;
        const key = formatKeyStack(&stack_buf, name, true) orelse return false;
        const retry_at = self.timeout_until_ms.get(key) orelse return false;
        return std.time.milliTimestamp() < retry_at;
    }

    fn getCooldownLocked(self: *CfWsState, name: []const u8, use_tls: bool) ?i64 {
        var stack_buf: [512]u8 = undefined;
        if (formatKeyStack(&stack_buf, name, use_tls)) |key| {
            return self.timeout_until_ms.get(key);
        }
        const key = formatKey(self.allocator, name, use_tls) catch return null;
        defer self.allocator.free(key);
        return self.timeout_until_ms.get(key);
    }

    fn putCooldownLocked(self: *CfWsState, name: []const u8, use_tls: bool, val: i64) void {
        var stack_buf: [512]u8 = undefined;
        if (formatKeyStack(&stack_buf, name, use_tls)) |stack_key| {
            if (self.timeout_until_ms.getEntry(stack_key)) |entry| {
                entry.value_ptr.* = val;
                return;
            }
        }
        const key = formatKey(self.allocator, name, use_tls) catch return;
        const gop = self.timeout_until_ms.getOrPut(self.allocator, key) catch {
            self.allocator.free(key);
            return;
        };
        if (gop.found_existing) {
            self.allocator.free(key);
        }
        gop.value_ptr.* = val;
    }

    fn removeCooldownLocked(self: *CfWsState, name: []const u8, use_tls: bool) void {
        var stack_buf: [512]u8 = undefined;
        if (formatKeyStack(&stack_buf, name, use_tls)) |stack_key| {
            if (self.timeout_until_ms.fetchRemove(stack_key)) |kv| {
                self.allocator.free(kv.key);
            }
            return;
        }
        const key = formatKey(self.allocator, name, use_tls) catch return;
        defer self.allocator.free(key);
        if (self.timeout_until_ms.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    fn purgeExpiredLocked(self: *CfWsState, now_ms: i64) void {
        var to_remove: std.ArrayListUnmanaged([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.timeout_until_ms.iterator();
        while (it.next()) |entry| {
            const until = entry.value_ptr.*;
            if (until != INF_MS and until + CF_TIMEOUT_COOLDOWN_MS <= now_ms) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch {};
            }
        }
        for (to_remove.items) |k| {
            if (self.timeout_until_ms.fetchRemove(k)) |kv| {
                self.allocator.free(kv.key);
            }
        }
    }

    fn restoreIfInflightLocked(self: *CfWsState, name: []const u8, use_tls: bool, prev_retry_at: ?i64) void {
        if (prev_retry_at) |prev| {
            if (self.getCooldownLocked(name, use_tls)) |cur| {
                if (cur == INF_MS) {
                    self.putCooldownLocked(name, use_tls, prev);
                }
            }
        }
    }

    fn recordTimeoutLocked(self: *CfWsState, name: []const u8, use_tls: bool, prev_retry_at: ?i64, label: []const u8, host: []const u8) void {
        const now_ms = std.time.milliTimestamp();
        const cur = self.getCooldownLocked(name, use_tls);
        if (prev_retry_at != null or cur == null or cur.? == INF_MS) {
            self.purgeExpiredLocked(now_ms);
            self.putCooldownLocked(name, use_tls, now_ms + CF_TIMEOUT_COOLDOWN_MS);
            config.logWarn(
                "[{s}] CF WebSocket timed out (host={s} tls={}); retry in {d}s",
                .{ label, host, use_tls, CF_TIMEOUT_COOLDOWN_S },
            );
        }
    }

    fn isTimeoutError(err: anyerror) bool {
        return err == error.ConnectTimeout or err == error.ConnectionTimedOut or err == error.WouldBlock;
    }

    pub fn reportThrottle(self: *CfWsState, name: []const u8, use_tls: bool, label: []const u8) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const now_ms = std.time.milliTimestamp();
        self.purgeExpiredLocked(now_ms);
        self.putCooldownLocked(name, use_tls, now_ms + CF_TIMEOUT_COOLDOWN_MS);
        if (use_tls and self.tls_ok >= self.no_tls_ok) {
            self.no_tls_ok = self.tls_ok + 1;
        } else if (!use_tls and self.no_tls_ok > self.tls_ok) {
            self.tls_ok = self.no_tls_ok;
        }
        config.logWarn(
            "[{s}] CF WebSocket stalled/throttled (domain={s} tls={}); cooldown {d}s",
            .{ label, name, use_tls, CF_TIMEOUT_COOLDOWN_S },
        );
    }

    pub fn connectCfDomains(
        self: *CfWsState,
        allocator: std.mem.Allocator,
        candidates: []const CfCandidate,
        label: []const u8,
        secure: bool,
        path: []const u8,
        timeout_ms: u32,
        buffer_size: usize,
        ca_store: *const transport.CaStore,
        insecure: bool,
        dpi_cfg: dpi.DpiConfig,
    ) ?CfConnectResult {
        if (candidates.len == 0) return null;

        var domains_list: std.ArrayListUnmanaged(CfCandidate) = .empty;
        defer domains_list.deinit(allocator);
        domains_list.appendSlice(allocator, candidates) catch return null;

        const retry_single_domain = secure and candidates.len == 1;
        if (retry_single_domain) {
            domains_list.append(allocator, candidates[0]) catch return null;
        }

        var timeouts: usize = 0;
        const tls_first = self.cfPrefersTls();

        for (domains_list.items, 0..) |cand, index| {
            var use_tls = secure and (tls_first != ((timeouts % 2) != 0));
            if (retry_single_domain and index == 1 and timeouts == 0) {
                use_tls = !tls_first;
            }

            var retry_at: ?i64 = null;
            {
                self.mutex.lock();
                defer self.mutex.unlock();
                retry_at = self.getCooldownLocked(cand.name, use_tls);
                if (retry_at) |ra| {
                    if (std.time.milliTimestamp() < ra) {
                        continue;
                    }
                    self.putCooldownLocked(cand.name, use_tls, INF_MS);
                }
            }

            const attempt_timeout = @min(timeout_ms, CF_CONNECT_TIMEOUTS_MS[timeouts]);
            const outcome = websocket.RawWebSocket.connect(
                allocator,
                cand.host,
                cand.host,
                path,
                null,
                use_tls,
                ca_store,
                insecure,
                attempt_timeout,
                buffer_size,
                dpi_cfg,
            ) catch |err| {
                if (isTimeoutError(err)) {
                    {
                        self.mutex.lock();
                        defer self.mutex.unlock();
                        self.recordTimeoutLocked(cand.name, use_tls, retry_at, label, cand.host);
                    }
                    timeouts += 1;
                    if (timeouts >= CF_CONNECT_TIMEOUTS_MS.len) break;
                    continue;
                }

                {
                    self.mutex.lock();
                    defer self.mutex.unlock();
                    self.restoreIfInflightLocked(cand.name, use_tls, retry_at);
                }
                config.logWarn(
                    "[{s}] CF WebSocket failed (host={s} tls={}): {s}",
                    .{ label, cand.host, use_tls, @errorName(err) },
                );
                if (retry_single_domain) break;
                continue;
            };

            switch (outcome) {
                .ok => |ws| {
                    self.mutex.lock();
                    defer self.mutex.unlock();
                    self.removeCooldownLocked(cand.name, use_tls);
                    if (use_tls) {
                        self.tls_ok += 1;
                    } else {
                        self.no_tls_ok += 1;
                    }
                    return .{ .ws = ws, .name = cand.name, .use_tls = use_tls };
                },
                .http_error => |code| {
                    {
                        self.mutex.lock();
                        defer self.mutex.unlock();
                        self.restoreIfInflightLocked(cand.name, use_tls, retry_at);
                    }
                    config.logWarn(
                        "[{s}] CF WebSocket failed (host={s} tls={}): HTTP {d}",
                        .{ label, cand.host, use_tls, code },
                    );
                    if (retry_single_domain) break;
                    continue;
                },
            }
        }

        return null;
    }
};

test "decodeCfDomain decodes all 20 default CF proxy domains" {
    const alloc = std.testing.allocator;

    const first = try decodeCfDomainAlloc(alloc, "virkgj.com");
    defer alloc.free(first);
    try std.testing.expectEqualStrings("pclead.co.uk", first);

    const passthrough = try decodeCfDomainAlloc(alloc, "custom.example.org");
    defer alloc.free(passthrough);
    try std.testing.expectEqualStrings("custom.example.org", passthrough);

    for (CFPROXY_ENC, 0..) |enc, i| {
        const d = try decodeCfDomainAlloc(alloc, enc);
        defer alloc.free(d);
        try std.testing.expect(std.mem.endsWith(u8, d, ".co.uk"));
        try std.testing.expectEqualStrings(CFPROXY_DEFAULT_DOMAINS[i], d);
        for (d[0 .. d.len - 6]) |c| {
            try std.testing.expect(std.ascii.isLower(c));
        }
    }
}

test "Balancer domain list, per-DC pinning, and shuffling" {
    const alloc = std.testing.allocator;
    var bal = try Balancer.init(alloc, &CFPROXY_DEFAULT_DOMAINS);
    defer bal.deinit();

    try std.testing.expect(try bal.updateDomainForDc(2, "pclead.co.uk"));
    try std.testing.expect(!(try bal.updateDomainForDc(2, "pclead.co.uk")));

    // Same multiset in different order must NOT reset DC assignments
    var reversed: [CFPROXY_DEFAULT_DOMAINS.len][]const u8 = undefined;
    for (CFPROXY_DEFAULT_DOMAINS, 0..) |d, i| {
        reversed[CFPROXY_DEFAULT_DOMAINS.len - 1 - i] = d;
    }
    try bal.updateDomainsList(&reversed);

    const dc2_list = try bal.getDomainsForDcAlloc(alloc, 2);
    defer Balancer.freeDomainsList(alloc, dc2_list);
    try std.testing.expectEqual(CFPROXY_DEFAULT_DOMAINS.len, dc2_list.len);
    try std.testing.expectEqualStrings("pclead.co.uk", dc2_list[0]);

    // Unpinned DC still gets all domains
    const dc99_list = try bal.getDomainsForDcAlloc(alloc, 99);
    defer Balancer.freeDomainsList(alloc, dc99_list);
    try std.testing.expectEqual(CFPROXY_DEFAULT_DOMAINS.len, dc99_list.len);
}

test "CfWsState TLS preference and timeout cooldown tracking" {
    const alloc = std.testing.allocator;
    var state = CfWsState.init(alloc);
    defer state.deinit();

    try std.testing.expect(state.cfPrefersTls());
    try std.testing.expect(!state.cfTlsInCooldown("a.example"));

    {
        state.mutex.lock();
        defer state.mutex.unlock();
        state.no_tls_ok = 2;
        state.tls_ok = 1;
        state.recordTimeoutLocked("a.example", true, null, "DC2", "a.example");
    }
    try std.testing.expect(!state.cfPrefersTls());
    try std.testing.expect(state.cfTlsInCooldown("a.example"));

    state.reset();
    try std.testing.expect(state.cfPrefersTls());
    try std.testing.expect(!state.cfTlsInCooldown("a.example"));
}
