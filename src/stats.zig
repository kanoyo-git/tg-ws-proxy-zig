const std = @import("std");
const config = @import("config.zig");

pub const Stats = struct {
    connections_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_active: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_ws: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_tcp_fallback: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_cfproxy: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_fronting: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_bad: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    connections_masked: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    ws_errors: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    bytes_up: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    bytes_down: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pool_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pool_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    cf_pool_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    cf_pool_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn inc(counter: *std.atomic.Value(u64)) void {
        _ = counter.fetchAdd(1, .monotonic);
    }

    pub fn dec(counter: *std.atomic.Value(u64)) void {
        _ = counter.fetchSub(1, .monotonic);
    }

    pub fn add(counter: *std.atomic.Value(u64), val: u64) void {
        _ = counter.fetchAdd(val, .monotonic);
    }

    pub fn load(counter: *const std.atomic.Value(u64)) u64 {
        return counter.load(.monotonic);
    }

    pub fn formatSummary(self: *const Stats, buf: []u8) []const u8 {
        const pool_h = load(&self.pool_hits);
        const pool_m = load(&self.pool_misses);
        const pool_total = pool_h + pool_m;

        const cf_h = load(&self.cf_pool_hits);
        const cf_m = load(&self.cf_pool_misses);
        const cf_total = cf_h + cf_m;

        var pool_buf: [48]u8 = undefined;
        const pool_s = if (pool_total > 0)
            std.fmt.bufPrint(&pool_buf, "{d}/{d}", .{ pool_h, pool_total }) catch "?"
        else
            "n/a";

        var cf_buf: [48]u8 = undefined;
        const cf_s = if (cf_total > 0)
            std.fmt.bufPrint(&cf_buf, "{d}/{d}", .{ cf_h, cf_total }) catch "?"
        else
            "n/a";

        var up_buf: [32]u8 = undefined;
        var down_buf: [32]u8 = undefined;
        const up_s = config.humanBytes(load(&self.bytes_up), &up_buf);
        const down_s = config.humanBytes(load(&self.bytes_down), &down_buf);

        return std.fmt.bufPrint(
            buf,
            "total={d} active={d} ws={d} tcp_fb={d} cf={d} front={d} bad={d} masked={d} err={d} pool={s} cf_pool={s} up={s} down={s}",
            .{
                load(&self.connections_total),
                load(&self.connections_active),
                load(&self.connections_ws),
                load(&self.connections_tcp_fallback),
                load(&self.connections_cfproxy),
                load(&self.connections_fronting),
                load(&self.connections_bad),
                load(&self.connections_masked),
                load(&self.ws_errors),
                pool_s,
                cf_s,
                up_s,
                down_s,
            },
        ) catch "stats_overflow";
    }
};

test "stats formatSummary" {
    var s: Stats = .{};
    Stats.inc(&s.connections_total);
    Stats.inc(&s.connections_ws);
    Stats.inc(&s.pool_hits);
    Stats.add(&s.bytes_up, 2048);
    Stats.add(&s.bytes_down, 512);
    var buf: [256]u8 = undefined;
    const out = s.formatSummary(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "total=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pool=1/1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cf_pool=n/a") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "up=2.0KB") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "down=512.0B") != null);
}
