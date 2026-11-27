const std = @import("std");
const dpi = @import("dpi.zig");

pub const WS_PATH: []const u8 = "/apiws";
pub const WS_PATH_TEST: []const u8 = "/apiws_test";

pub const DcIpEntry = struct {
    dc: i32,
    ip: []const u8,
};

pub const DC_DEFAULT_IPS = [_]DcIpEntry{
    .{ .dc = 1, .ip = "149.154.175.50" },
    .{ .dc = 2, .ip = "149.154.167.51" },
    .{ .dc = 3, .ip = "149.154.175.100" },
    .{ .dc = 4, .ip = "149.154.167.91" },
    .{ .dc = 5, .ip = "149.154.171.5" },
    .{ .dc = 203, .ip = "91.105.192.100" },
};

pub const DC_TEST_IPS = [_]DcIpEntry{
    .{ .dc = 1, .ip = "149.154.175.10" },
    .{ .dc = 2, .ip = "149.154.167.40" },
    .{ .dc = 3, .ip = "149.154.175.117" },
};

pub fn lookupDefaultIp(dc: i32, is_test_dc: bool) ?[]const u8 {
    const table = if (is_test_dc) &DC_TEST_IPS else &DC_DEFAULT_IPS;
    for (table) |entry| {
        if (entry.dc == dc) return entry.ip;
    }
    return null;
}

pub const WsDomainsResult = struct {
    items: [2][]const u8,
    len: usize,

    pub fn slice(self: *const WsDomainsResult) []const []const u8 {
        return self.items[0..self.len];
    }
};

pub fn wsDomains(dc_in: i32, is_media: bool, buf0: *[64]u8, buf1: *[64]u8) WsDomainsResult {
    const dc: i32 = if (dc_in == 203) 2 else dc_in;
    if (!is_media) {
        const d0 = std.fmt.bufPrint(buf0, "kws{d}.web.telegram.org", .{dc}) catch "";
        return .{ .items = .{ d0, "" }, .len = 1 };
    }
    const d0 = std.fmt.bufPrint(buf0, "kws{d}-1.web.telegram.org", .{dc}) catch "";
    const d1 = std.fmt.bufPrint(buf1, "kws{d}.web.telegram.org", .{dc}) catch "";
    return .{ .items = .{ d0, d1 }, .len = 2 };
}

pub fn humanBytes(n_in: u64, buf: *[32]u8) []const u8 {
    var val: f64 = @floatFromInt(n_in);
    const units = [_][]const u8{ "B", "KB", "MB", "GB" };
    for (units) |unit| {
        if (val < 1024.0) {
            return std.fmt.bufPrint(buf, "{d:.1}{s}", .{ val, unit }) catch "?";
        }
        val /= 1024.0;
    }
    return std.fmt.bufPrint(buf, "{d:.1}TB", .{val}) catch "?";
}

pub fn getLinkHost(host: []const u8, buf: *[64]u8) []const u8 {
    if (!std.mem.eql(u8, host, "0.0.0.0")) return host;
    const dst = std.net.Address.parseIp4("8.8.8.8", 80) catch return "127.0.0.1";
    const sock = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0) catch return "127.0.0.1";
    defer std.posix.close(sock);
    std.posix.connect(sock, &dst.any, dst.getOsSockLen()) catch return "127.0.0.1";
    var local_addr: std.net.Address = .{ .in = undefined };
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    std.posix.getsockname(sock, &local_addr.any, &addr_len) catch return "127.0.0.1";
    const ip_bytes: [4]u8 = @bitCast(local_addr.in.sa.addr);
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3] }) catch "127.0.0.1";
}

pub const ProxyConfig = struct {
    allocator: std.mem.Allocator,
    host: []const u8 = "127.0.0.1",
    port: u16 = 1443,
    secret: [16]u8 = undefined,
    secret_hex: [32]u8 = undefined,
    secret_generated: bool = false,
    dc_redirects: std.AutoHashMapUnmanaged(i32, []const u8) = .empty,
    buffer_size: usize = 256 * 1024,
    pool_size: usize = 4,
    fallback_cfproxy: bool = true,
    cfproxy_user_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    cfproxy_worker_domains: std.ArrayListUnmanaged([]const u8) = .empty,
    disable_secure: bool = false,
    fake_tls_domain: []const u8 = "",
    proxy_protocol: bool = false,
    force_test_dc: bool = false,
    verbose: bool = false,
    insecure: bool = false,
    ca_file: ?[]const u8 = null,
    log_file: ?[]const u8 = null,
    log_max_bytes: u64 = 5 * 1024 * 1024,
    log_backups: usize = 1,
    dpi_cfg: dpi.DpiConfig = .{},
    fronting_snis: std.ArrayListUnmanaged([]const u8) = .empty,
    prefer_fronting: bool = false,
    stall_timeout_s: u32 = 12,

    pub fn initDefault(allocator: std.mem.Allocator) !ProxyConfig {
        var cfg: ProxyConfig = .{ .allocator = allocator };
        std.crypto.random.bytes(&cfg.secret);
        cfg.secret_hex = std.fmt.bytesToHex(cfg.secret, .lower);
        cfg.secret_generated = true;
        try cfg.dc_redirects.put(allocator, 2, try allocator.dupe(u8, "149.154.167.220"));
        try cfg.dc_redirects.put(allocator, 4, try allocator.dupe(u8, "149.154.167.220"));
        try cfg.fronting_snis.append(allocator, try allocator.dupe(u8, "sprinthost.ru"));
        try cfg.fronting_snis.append(allocator, try allocator.dupe(u8, "vk.com"));
        try cfg.fronting_snis.append(allocator, try allocator.dupe(u8, "yandex.ru"));
        return cfg;
    }

    pub fn deinit(self: *ProxyConfig) void {
        if (!std.mem.eql(u8, self.host, "127.0.0.1")) {
            self.allocator.free(self.host);
        }
        if (self.fake_tls_domain.len > 0) {
            self.allocator.free(self.fake_tls_domain);
        }
        if (self.ca_file) |p| self.allocator.free(p);
        if (self.log_file) |p| self.allocator.free(p);

        var it = self.dc_redirects.valueIterator();
        while (it.next()) |v| {
            self.allocator.free(v.*);
        }
        self.dc_redirects.deinit(self.allocator);

        for (self.cfproxy_user_domains.items) |d| self.allocator.free(d);
        self.cfproxy_user_domains.deinit(self.allocator);

        for (self.cfproxy_worker_domains.items) |d| self.allocator.free(d);
        self.cfproxy_worker_domains.deinit(self.allocator);

        for (self.fronting_snis.items) |d| self.allocator.free(d);
        self.fronting_snis.deinit(self.allocator);
    }

    pub fn getDcRedirect(self: *const ProxyConfig, dc: i32) ?[]const u8 {
        return self.dc_redirects.get(dc);
    }
};

pub fn appendCoercedDomains(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8), raw: []const u8) !void {
    var it = std.mem.tokenizeAny(u8, raw, " \t\r\n,;");
    while (it.next()) |token| {
        if (token.len == 0) continue;
        var dup = false;
        for (list.items) |existing| {
            if (std.ascii.eqlIgnoreCase(existing, token)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            try list.append(allocator, try allocator.dupe(u8, token));
        }
    }
}

pub fn parseDcIpEntry(entry: []const u8) !DcIpEntry {
    const colon = std.mem.indexOfScalar(u8, entry, ':') orelse return error.InvalidDcIpFormat;
    const dc_s = entry[0..colon];
    const ip_s = entry[colon + 1 ..];
    const dc_n = std.fmt.parseInt(i32, dc_s, 10) catch return error.InvalidDcIp;
    _ = std.net.Address.parseIp4(ip_s, 0) catch return error.InvalidDcIp;
    return .{ .dc = dc_n, .ip = ip_s };
}

pub const ParseArgsResult = enum { ok, help };

pub fn parseCliArgs(allocator: std.mem.Allocator, args: []const []const u8) !struct { cfg: ProxyConfig, result: ParseArgsResult } {
    var cfg = try ProxyConfig.initDefault(allocator);
    errdefer cfg.deinit();

    var custom_dc_ips = false;
    var clear_dc_ips = false;
    var custom_fronting_snis = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            return .{ .cfg = cfg, .result = .help };
        } else if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--host")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            if (!std.mem.eql(u8, cfg.host, "127.0.0.1")) allocator.free(cfg.host);
            cfg.host = try allocator.dupe(u8, args[i]);
        } else if (std.mem.eql(u8, arg, "--secret")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            const trimmed = std.mem.trim(u8, args[i], " \t\r\n");
            if (trimmed.len != 32) return error.InvalidSecret;
            _ = std.fmt.hexToBytes(&cfg.secret, trimmed) catch return error.InvalidSecret;
            cfg.secret_hex = std.fmt.bytesToHex(cfg.secret, .lower);
            cfg.secret_generated = false;
        } else if (std.mem.eql(u8, arg, "--dc-ip")) {
            if (i + 1 >= args.len or std.mem.startsWith(u8, args[i + 1], "-")) {
                clear_dc_ips = true;
                continue;
            }
            i += 1;
            const val = std.mem.trim(u8, args[i], " \t\r\n");
            if (val.len == 0) {
                clear_dc_ips = true;
                continue;
            }
            if (!custom_dc_ips) {
                var vit = cfg.dc_redirects.valueIterator();
                while (vit.next()) |v| allocator.free(v.*);
                cfg.dc_redirects.clearRetainingCapacity();
                custom_dc_ips = true;
            }
            const parsed = try parseDcIpEntry(val);
            if (cfg.dc_redirects.fetchRemove(parsed.dc)) |old| {
                allocator.free(old.value);
            }
            try cfg.dc_redirects.put(allocator, parsed.dc, try allocator.dupe(u8, parsed.ip));
        } else if (std.mem.eql(u8, arg, "--no-dc-ip")) {
            clear_dc_ips = true;
        } else if (std.mem.eql(u8, arg, "-v") or std.mem.eql(u8, arg, "--verbose")) {
            cfg.verbose = true;
        } else if (std.mem.eql(u8, arg, "--log-file")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            if (cfg.log_file) |p| allocator.free(p);
            cfg.log_file = try allocator.dupe(u8, args[i]);
        } else if (std.mem.eql(u8, arg, "--log-max-mb")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            const mb = try std.fmt.parseFloat(f64, args[i]);
            if (mb > 0) cfg.log_max_bytes = @intFromFloat(@max(65536.0, mb * 1024.0 * 1024.0));
        } else if (std.mem.eql(u8, arg, "--log-backups")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.log_backups = @max(@as(usize, 1), try std.fmt.parseInt(usize, args[i], 10));
        } else if (std.mem.eql(u8, arg, "--buf-kb")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            const kb = try std.fmt.parseInt(usize, args[i], 10);
            cfg.buffer_size = if (kb == 0) 0 else @max(@as(usize, 4), kb) * 1024;
        } else if (std.mem.eql(u8, arg, "--pool-size")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.pool_size = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--cfproxy-domain")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            try appendCoercedDomains(allocator, &cfg.cfproxy_user_domains, args[i]);
        } else if (std.mem.eql(u8, arg, "--cfproxy-worker-domain")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            try appendCoercedDomains(allocator, &cfg.cfproxy_worker_domains, args[i]);
        } else if (std.mem.eql(u8, arg, "--no-h2") or std.mem.eql(u8, arg, "--cfproxy-h2-media")) {
            // Accepted for Flowseal CLI compatibility (H2 is intentionally excluded)
        } else if (std.mem.eql(u8, arg, "--no-cfproxy")) {
            cfg.fallback_cfproxy = false;
        } else if (std.mem.eql(u8, arg, "--no-secure")) {
            cfg.disable_secure = true;
        } else if (std.mem.eql(u8, arg, "--fake-tls-domain")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            if (cfg.fake_tls_domain.len > 0) allocator.free(cfg.fake_tls_domain);
            const trimmed = std.mem.trim(u8, args[i], " \t\r\n");
            cfg.fake_tls_domain = if (trimmed.len > 0) try allocator.dupe(u8, trimmed) else "";
        } else if (std.mem.eql(u8, arg, "--force-test-dc")) {
            cfg.force_test_dc = true;
        } else if (std.mem.eql(u8, arg, "--proxy-protocol")) {
            cfg.proxy_protocol = true;
        } else if (std.mem.eql(u8, arg, "--insecure")) {
            cfg.insecure = true;
        } else if (std.mem.eql(u8, arg, "--ca-file")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            if (cfg.ca_file) |p| allocator.free(p);
            cfg.ca_file = try allocator.dupe(u8, args[i]);
        } else if (std.mem.eql(u8, arg, "--dpi-mode")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.dpi_cfg.mode = dpi.DpiMode.parse(args[i]) orelse return error.InvalidDpiMode;
        } else if (std.mem.eql(u8, arg, "--dpi-split-delay-ms")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.dpi_cfg.split_delay_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--dpi-mss")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.dpi_cfg.mss = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--no-dpi-http-split")) {
            cfg.dpi_cfg.http_split = false;
        } else if (std.mem.eql(u8, arg, "--dpi-http-mix-case")) {
            cfg.dpi_cfg.http_mix_case = true;
        } else if (std.mem.eql(u8, arg, "--fronting-sni")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            if (!custom_fronting_snis) {
                for (cfg.fronting_snis.items) |d| allocator.free(d);
                cfg.fronting_snis.clearRetainingCapacity();
                custom_fronting_snis = true;
            }
            try appendCoercedDomains(allocator, &cfg.fronting_snis, args[i]);
        } else if (std.mem.eql(u8, arg, "--prefer-fronting")) {
            cfg.prefer_fronting = true;
        } else if (std.mem.eql(u8, arg, "--stall-timeout")) {
            i += 1;
            if (i >= args.len) return error.MissingArgValue;
            cfg.stall_timeout_s = try std.fmt.parseInt(u32, args[i], 10);
        } else {
            return error.UnknownArg;
        }
    }

    if (clear_dc_ips and !custom_dc_ips) {
        var vit = cfg.dc_redirects.valueIterator();
        while (vit.next()) |v| allocator.free(v.*);
        cfg.dc_redirects.clearRetainingCapacity();
    }

    return .{ .cfg = cfg, .result = .ok };
}

pub fn printUsage() void {
    const msg =
        \\Telegram MTProto WebSocket Bridge Proxy (Zig / OpenWrt edition)
        \\Usage: tg-ws-proxy [OPTIONS]
        \\  --port PORT                      Listen port (default 1443)
        \\  --host HOST                      Listen host (default 127.0.0.1)
        \\  --secret HEX32                   MTProto secret (32 hex chars; auto-generated if omitted)
        \\  --dc-ip DC:IP                    Target IP for a DC (repeatable; empty clears defaults)
        \\  --no-dc-ip                       Clear default DC->IP redirects
        \\  --buf-kb KB                      Socket send/recv buffer size in KB (default 256; 0 = kernel auto-tuning)
        \\  --pool-size N                    WS connection pool size per DC (default 4, 0 disables)
        \\  --cfproxy-domain DOMAIN          User Cloudflare-proxied domain for WS fallback (repeatable)
        \\  --cfproxy-worker-domain DOMAIN   Cloudflare Worker domain for WS fallback (repeatable)
        \\  --no-cfproxy                     Disable Cloudflare proxy fallback
        \\  --no-secure                      Use port 80 for CF proxy and CF worker connections
        \\  --fake-tls-domain DOMAIN         Enable Fake TLS (ee-secret) masking with SNI domain
        \\  --force-test-dc                  Force all traffic to Telegram TEST datacenters
        \\  --proxy-protocol                 Accept PROXY protocol v1 header
        \\  --dpi-mode MODE                  DPI ClientHello evasion: tlsrec+split (default), tlsrec, split, off
        \\  --dpi-split-delay-ms MS          Delay in ms between split segments (default 2)
        \\  --dpi-mss BYTES                  Set TCP_MAXSEG before connect (0 = disabled; try 88/128/536)
        \\  --no-dpi-http-split              Disable Host header split on plain HTTP :80 WS upgrades
        \\  --dpi-http-mix-case              Randomize Host header case (hOsT:) on HTTP :80 WS upgrades
        \\  --fronting-sni DOMAIN            SNI for domain fronting (repeatable; defaults: sprinthost.ru, vk.com, yandex.ru)
        \\  --prefer-fronting                Try domain fronting before direct SNI on WS pool connects
        \\  --stall-timeout SEC              Abort 16KB-stalled upstream and rotate route (default 12; 0 disables)
        \\  --insecure                       Skip TLS certificate verification on upstream connections
        \\  --ca-file PATH                   Custom CA PEM bundle path
        \\  --log-file PATH                  Write logs to file with rotation
        \\  --log-max-mb MB                  Max log file size in MB before rotation (default 5)
        \\  --log-backups N                  Number of rotated log files to keep (default 1)
        \\  -v, --verbose                    Debug logging
        \\  -h, --help                       Show this help
        \\
    ;
    _ = std.io.getStdErr().writeAll(msg) catch {};
}

// Lightweight thread-safe logger with domain censoring (mirrors DomainCensorFilter)
pub const LogLevel = enum(u8) {
    debug = 0,
    info = 1,
    warn = 2,
    err = 3,
};

var g_log_mu: std.Thread.Mutex = .{};
var g_min_level: std.atomic.Value(u8) = std.atomic.Value(u8).init(@intFromEnum(LogLevel.info));
var g_log_file: ?std.fs.File = null;
var g_log_path: ?[]const u8 = null;
var g_log_max_bytes: u64 = 5 * 1024 * 1024;
var g_log_backups: usize = 1;
var g_log_alloc: ?std.mem.Allocator = null;

pub fn initLogger(allocator: std.mem.Allocator, verbose: bool, log_file_path: ?[]const u8, max_bytes: u64, backups: usize) void {
    g_log_mu.lock();
    defer g_log_mu.unlock();
    g_min_level.store(@intFromEnum(if (verbose) LogLevel.debug else LogLevel.info), .release);
    g_log_max_bytes = max_bytes;
    g_log_backups = @max(@as(usize, 1), backups);
    g_log_alloc = allocator;
    if (log_file_path) |path| {
        if (std.fs.cwd().createFile(path, .{ .truncate = false })) |f| {
            _ = f.seekFromEnd(0) catch {};
            g_log_file = f;
            g_log_path = path;
        } else |_| {}
    }
}

pub fn deinitLogger() void {
    g_log_mu.lock();
    defer g_log_mu.unlock();
    if (g_log_file) |f| {
        f.close();
        g_log_file = null;
    }
    g_log_path = null;
}

pub fn isDebug() bool {
    return g_min_level.load(.acquire) <= @intFromEnum(LogLevel.debug);
}

fn isDomainLabelChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-';
}

fn isTldAlpha(s: []const u8) bool {
    if (s.len < 2) return false;
    for (s) |c| {
        if (!std.ascii.isAlphabetic(c)) return false;
    }
    return true;
}

fn endsWithIgnoreCase(hay: []const u8, needle: []const u8) bool {
    if (hay.len < needle.len) return false;
    return std.ascii.eqlIgnoreCase(hay[hay.len - needle.len ..], needle);
}

pub fn censorLine(in: []const u8, out: []u8) []const u8 {
    var oi: usize = 0;
    var i: usize = 0;
    while (i < in.len and oi < out.len) {
        if (std.ascii.isAlphanumeric(in[i]) and (i == 0 or (!isDomainLabelChar(in[i - 1]) and in[i - 1] != '_'))) {
            // Scan candidate domain: label(.label)+
            var end = i;
            var dots: usize = 0;
            var last_dot: usize = i;
            var valid = true;
            while (end < in.len) {
                const c = in[end];
                if (isDomainLabelChar(c)) {
                    end += 1;
                } else if (c == '.') {
                    if (end == i or in[end - 1] == '.' or in[end - 1] == '-') {
                        valid = false;
                        break;
                    }
                    dots += 1;
                    last_dot = end;
                    end += 1;
                } else {
                    break;
                }
            }
            const next_bad = (end < in.len) and (in[end] == '_');
            const candidate = in[i..end];
            if (valid and !next_bad and dots >= 1 and last_dot + 1 < end and isTldAlpha(in[last_dot + 1 .. end])) {
                const exempt = std.ascii.eqlIgnoreCase(candidate, "telegram.org") or
                    endsWithIgnoreCase(candidate, ".telegram.org") or
                    endsWithIgnoreCase(candidate, ".log");
                if (exempt) {
                    const copy_len = @min(candidate.len, out.len - oi);
                    @memcpy(out[oi .. oi + copy_len], candidate[0..copy_len]);
                    oi += copy_len;
                } else {
                    // Censor each label except TLD
                    var pos: usize = 0;
                    var seg_idx: usize = 0;
                    while (pos < candidate.len and oi < out.len) {
                        const dot_rel = std.mem.indexOfScalarPos(u8, candidate, pos, '.');
                        const seg_end = dot_rel orelse candidate.len;
                        const seg = candidate[pos..seg_end];
                        if (seg_idx > 0 and oi < out.len) {
                            out[oi] = '.';
                            oi += 1;
                        }
                        if (dot_rel == null) {
                            const clen = @min(seg.len, out.len - oi);
                            @memcpy(out[oi .. oi + clen], seg[0..clen]);
                            oi += clen;
                        } else {
                            const half = seg.len / 2;
                            const keep = @min(half, out.len - oi);
                            @memcpy(out[oi .. oi + keep], seg[0..keep]);
                            oi += keep;
                            const mask_n = @min(seg.len - half, out.len - oi);
                            @memset(out[oi .. oi + mask_n], '*');
                            oi += mask_n;
                        }
                        pos = seg_end + 1;
                        seg_idx += 1;
                    }
                }
                i = end;
                continue;
            }
        }
        out[oi] = in[i];
        oi += 1;
        i += 1;
    }
    return out[0..oi];
}

fn rotateLogLocked() void {
    const file = g_log_file orelse return;
    const path = g_log_path orelse return;
    const alloc = g_log_alloc orelse return;
    const size = file.getEndPos() catch return;
    if (size < g_log_max_bytes) return;

    file.close();
    g_log_file = null;

    var idx = g_log_backups;
    while (idx > 0) : (idx -= 1) {
        const dst = std.fmt.allocPrint(alloc, "{s}.{d}", .{ path, idx }) catch break;
        defer alloc.free(dst);
        const src = if (idx == 1)
            alloc.dupe(u8, path) catch break
        else
            std.fmt.allocPrint(alloc, "{s}.{d}", .{ path, idx - 1 }) catch break;
        defer alloc.free(src);
        std.fs.cwd().rename(src, dst) catch {};
    }

    if (std.fs.cwd().createFile(path, .{ .truncate = true })) |nf| {
        g_log_file = nf;
    } else |_| {}
}

pub fn logMsg(level: LogLevel, comptime fmt: []const u8, args: anytype) void {
    if (@intFromEnum(level) < g_min_level.load(.acquire)) return;

    const now_s: u64 = @intCast(@max(@as(i64, 0), std.time.timestamp()));
    const day_secs = now_s % 86400;
    const hh = day_secs / 3600;
    const mm = (day_secs % 3600) / 60;
    const ss = day_secs % 60;

    const lvl_str = switch (level) {
        .debug => "DEBUG",
        .info => "INFO ",
        .warn => "WARN ",
        .err => "ERROR",
    };

    var msg_buf: [1024]u8 = undefined;
    const raw_msg = std.fmt.bufPrint(&msg_buf, fmt, args) catch msg_buf[0..];
    var censored_buf: [1024]u8 = undefined;
    const clean_msg = censorLine(raw_msg, &censored_buf);

    var line_buf: [1152]u8 = undefined;
    const line = std.fmt.bufPrint(&line_buf, "{d:0>2}:{d:0>2}:{d:0>2}  {s}  {s}\n", .{ hh, mm, ss, lvl_str, clean_msg }) catch return;

    g_log_mu.lock();
    defer g_log_mu.unlock();
    _ = std.io.getStdErr().writeAll(line) catch {};
    if (g_log_file) |f| {
        _ = f.writeAll(line) catch {};
        rotateLogLocked();
    }
}

pub fn logInfo(comptime fmt: []const u8, args: anytype) void {
    logMsg(.info, fmt, args);
}

pub fn logWarn(comptime fmt: []const u8, args: anytype) void {
    logMsg(.warn, fmt, args);
}

pub fn logErr(comptime fmt: []const u8, args: anytype) void {
    logMsg(.err, fmt, args);
}

pub fn logDebug(comptime fmt: []const u8, args: anytype) void {
    logMsg(.debug, fmt, args);
}

test "config wsDomains and censorLine" {
    var b0: [64]u8 = undefined;
    var b1: [64]u8 = undefined;
    const r1 = wsDomains(2, false, &b0, &b1);
    try std.testing.expectEqual(@as(usize, 1), r1.len);
    try std.testing.expectEqualStrings("kws2.web.telegram.org", r1.items[0]);

    const r2 = wsDomains(203, true, &b0, &b1);
    try std.testing.expectEqual(@as(usize, 2), r2.len);
    try std.testing.expectEqualStrings("kws2-1.web.telegram.org", r2.items[0]);
    try std.testing.expectEqualStrings("kws2.web.telegram.org", r2.items[1]);

    var cbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("kws2.web.telegram.org ok", censorLine("kws2.web.telegram.org ok", &cbuf));
    try std.testing.expectEqualStrings("host=exa****.c*.uk", censorLine("host=example.co.uk", &cbuf));
}

test "config cli parser" {
    const alloc = std.testing.allocator;
    const argv = [_][]const u8{
        "tg-ws-proxy",
        "--port",
        "2443",
        "--host",
        "0.0.0.0",
        "--secret",
        "0123456789abcdef0123456789abcdef",
        "--dc-ip",
        "2:1.2.3.4",
        "--buf-kb",
        "64",
        "--pool-size",
        "2",
        "--cfproxy-domain",
        "a.example.com,b.example.com",
        "--cfproxy-worker-domain",
        "w.workers.dev",
        "--fake-tls-domain",
        "google.com",
        "--no-secure",
        "--proxy-protocol",
        "--force-test-dc",
        "--insecure",
    };
    var parsed = try parseCliArgs(alloc, &argv);
    defer parsed.cfg.deinit();
    try std.testing.expectEqual(ParseArgsResult.ok, parsed.result);
    try std.testing.expectEqual(@as(u16, 2443), parsed.cfg.port);
    try std.testing.expectEqualStrings("0.0.0.0", parsed.cfg.host);
    try std.testing.expectEqualStrings("1.2.3.4", parsed.cfg.getDcRedirect(2).?);
    try std.testing.expect(parsed.cfg.getDcRedirect(4) == null);
    try std.testing.expectEqual(@as(usize, 64 * 1024), parsed.cfg.buffer_size);
    try std.testing.expectEqual(@as(usize, 2), parsed.cfg.pool_size);
    try std.testing.expectEqual(@as(usize, 2), parsed.cfg.cfproxy_user_domains.items.len);
    try std.testing.expectEqual(@as(usize, 1), parsed.cfg.cfproxy_worker_domains.items.len);
    try std.testing.expectEqualStrings("google.com", parsed.cfg.fake_tls_domain);
    try std.testing.expect(parsed.cfg.disable_secure);
    try std.testing.expect(parsed.cfg.proxy_protocol);
    try std.testing.expect(parsed.cfg.force_test_dc);
    try std.testing.expect(parsed.cfg.insecure);
}
