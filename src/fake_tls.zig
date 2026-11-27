const std = @import("std");
const config = @import("config.zig");
const stats = @import("stats.zig");

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;
pub const TIMESTAMP_TOLERANCE: i64 = 120;
pub const TLS_APPDATA_MAX: usize = 16384;
pub const APPDATA_MIN: u16 = 64;
pub const FALLBACK_APPDATA_MIN: u16 = 64;
pub const FALLBACK_APPDATA_MAX: u16 = 160;
pub const SERVER_HELLO_DELAY_MIN_MS: u64 = 8;
pub const SERVER_HELLO_DELAY_MAX_MS: u64 = 24;
pub const REPLAY_WINDOW_S: i64 = 241;
pub const REPLAY_CACHE_MAX: usize = 16384;

const CIPHER_PREFERENCE = [_]u16{ 0x1301, 0x1303, 0x1302 };
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const X25519MLKEM768_CLIENT_KEY_LEN: u16 = 1216;
const X25519MLKEM768_SERVER_KEY_LEN: u16 = 1120;

/// Thread-safe bounded anti-replay cache for Fake-TLS `client_random` values.
pub const ReplayCache = struct {
    const Entry = struct {
        random: [32]u8,
        ts: i64,
    };

    mutex: std.Thread.Mutex = .{},
    map: std.AutoHashMapUnmanaged([32]u8, i64) = .empty,
    queue: std.ArrayListUnmanaged(Entry) = .empty,
    head: usize = 0,

    pub fn init() ReplayCache {
        return .{};
    }

    pub fn deinit(self: *ReplayCache, allocator: std.mem.Allocator) void {
        self.map.deinit(allocator);
        self.queue.deinit(allocator);
        self.head = 0;
    }

    fn evictExpiredLocked(self: *ReplayCache, now: i64) void {
        while (self.head < self.queue.items.len) {
            const entry = self.queue.items[self.head];
            if (now - entry.ts <= REPLAY_WINDOW_S) break;
            if (self.map.get(entry.random)) |stored_ts| {
                if (stored_ts == entry.ts) {
                    _ = self.map.remove(entry.random);
                }
            }
            self.head += 1;
        }
    }

    fn evictOldestLocked(self: *ReplayCache) void {
        while (self.map.count() >= REPLAY_CACHE_MAX and self.head < self.queue.items.len) {
            const entry = self.queue.items[self.head];
            if (self.map.get(entry.random)) |stored_ts| {
                if (stored_ts == entry.ts) {
                    _ = self.map.remove(entry.random);
                }
            }
            self.head += 1;
        }
    }

    fn compactQueueLocked(self: *ReplayCache) void {
        if (self.head >= 256 and self.head * 2 >= self.queue.items.len) {
            const rem = self.queue.items.len - self.head;
            if (rem > 0) {
                std.mem.copyForwards(Entry, self.queue.items[0..rem], self.queue.items[self.head..]);
            }
            self.queue.shrinkRetainingCapacity(rem);
            self.head = 0;
        }
    }

    pub fn firstSeenAt(self: *ReplayCache, allocator: std.mem.Allocator, client_random: [32]u8, now: i64) !bool {
        self.mutex.lock();
        defer self.mutex.unlock();

        self.evictExpiredLocked(now);

        if (self.map.get(client_random)) |seen_ts| {
            if (now - seen_ts <= REPLAY_WINDOW_S) {
                return false;
            }
        }

        if (self.map.count() >= REPLAY_CACHE_MAX) {
            self.evictOldestLocked();
        }
        self.compactQueueLocked();

        try self.map.put(allocator, client_random, now);
        try self.queue.append(allocator, .{ .random = client_random, .ts = now });
        return true;
    }

    pub fn firstSeen(self: *ReplayCache, allocator: std.mem.Allocator, client_random: [32]u8) !bool {
        return self.firstSeenAt(allocator, client_random, std.time.timestamp());
    }
};

pub const VerifiedHello = struct {
    client_random: [32]u8,
    session_id: [32]u8,
    timestamp: u32,
};

/// Verifies a Fake-TLS ClientHello HMAC and timestamp window against `secret`.
pub fn verifyClientHello(data: []const u8, secret: *const [16]u8, now_unix: i64) ?VerifiedHello {
    if (data.len < 43) return null;
    if (data[0] != TLS_RECORD_HANDSHAKE) return null;
    if (data[5] != 0x01) return null;

    const client_random = data[11..43];
    const zeros = [_]u8{0} ** 32;

    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    hmac.update(data[0..11]);
    hmac.update(&zeros);
    hmac.update(data[43..]);
    var expected: [32]u8 = undefined;
    hmac.final(&expected);

    if (!std.crypto.timing_safe.eql([28]u8, expected[0..28].*, client_random[0..28].*)) {
        return null;
    }

    var ts_bytes: [4]u8 = undefined;
    for (0..4) |i| {
        ts_bytes[i] = client_random[28 + i] ^ expected[28 + i];
    }
    const ts = std.mem.readInt(u32, &ts_bytes, .little);
    if (@abs(now_unix - @as(i64, ts)) > TIMESTAMP_TOLERANCE) {
        return null;
    }

    var session_id: [32]u8 = [_]u8{0} ** 32;
    if (data.len >= 76 and data[43] == 0x20) {
        @memcpy(&session_id, data[44..76]);
    }

    return .{
        .client_random = client_random.*,
        .session_id = session_id,
        .timestamp = ts,
    };
}

pub const ClientHelloInfo = struct {
    selected_cipher: u16 = 0x1301,
    has_x25519_mlkem768: bool = false,
};

/// Extracts preferred TLS 1.3 cipher suite and X25519MLKEM768 key share presence from ClientHello.
pub fn parseClientHello(data: []const u8) ClientHelloInfo {
    var info: ClientHelloInfo = .{};
    if (data.len < 44 or data[0] != TLS_RECORD_HANDSHAKE or data[5] != 0x01) {
        return info;
    }

    var pos: usize = 43;
    const sid_len = data[pos];
    pos += 1;
    if (pos + sid_len > data.len) return info;
    pos += sid_len;

    if (pos + 2 > data.len) return info;
    const cs_len = std.mem.readInt(u16, data[pos..][0..2], .big);
    pos += 2;
    if (pos + cs_len > data.len) return info;

    var best_rank: usize = CIPHER_PREFERENCE.len;
    var cs_off: usize = 0;
    while (cs_off + 2 <= cs_len) : (cs_off += 2) {
        const cs = std.mem.readInt(u16, data[pos + cs_off ..][0..2], .big);
        for (CIPHER_PREFERENCE, 0..) |pref, rank| {
            if (cs == pref and rank < best_rank) {
                best_rank = rank;
                info.selected_cipher = pref;
            }
        }
    }
    pos += cs_len;

    if (pos >= data.len) return info;
    const comp_len = data[pos];
    pos += 1;
    if (pos + comp_len > data.len) return info;
    pos += comp_len;

    if (pos + 2 > data.len) return info;
    const ext_total_len = std.mem.readInt(u16, data[pos..][0..2], .big);
    pos += 2;
    const ext_end = @min(data.len, pos + ext_total_len);

    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, data[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) break;

        if (ext_type == 0x0033 and ext_len >= 2) {
            const ks_list_len = std.mem.readInt(u16, data[pos..][0..2], .big);
            var ks_pos: usize = pos + 2;
            const ks_end = @min(pos + ext_len, ks_pos + ks_list_len);
            while (ks_pos + 4 <= ks_end) {
                const group = std.mem.readInt(u16, data[ks_pos..][0..2], .big);
                const key_len = std.mem.readInt(u16, data[ks_pos + 2 ..][0..2], .big);
                ks_pos += 4;
                if (ks_pos + key_len > ks_end) break;
                if (group == GROUP_X25519MLKEM768 and key_len == X25519MLKEM768_CLIENT_KEY_LEN) {
                    info.has_x25519_mlkem768 = true;
                }
                ks_pos += key_len;
            }
        }
        pos += ext_len;
    }

    return info;
}

/// Builds Fake-TLS ServerHello + ChangeCipherSpec + AppData flight with HMAC in `server_random`.
pub fn buildServerHello(
    allocator: std.mem.Allocator,
    secret: *const [16]u8,
    client_random: [32]u8,
    session_id: [32]u8,
    info: ClientHelloInfo,
    profiled_appdata_len: ?u16,
) ![]u8 {
    const key_share_payload_len: usize = if (info.has_x25519_mlkem768)
        X25519MLKEM768_SERVER_KEY_LEN
    else
        32;
    const key_share_ext_len: usize = 8 + key_share_payload_len;
    const extensions_len: usize = 6 + key_share_ext_len;
    const hs_body_len: usize = 72 + extensions_len;
    const sh_rec_payload_len: usize = 4 + hs_body_len;
    const sh_rec_total_len: usize = 5 + sh_rec_payload_len;

    const appdata_len: u16 = if (profiled_appdata_len) |plen|
        std.math.clamp(plen, APPDATA_MIN, @as(u16, @intCast(TLS_APPDATA_MAX)))
    else
        std.crypto.random.intRangeAtMost(u16, FALLBACK_APPDATA_MIN, FALLBACK_APPDATA_MAX);

    const ccs_len: usize = 6;
    const app_rec_total_len: usize = 5 + @as(usize, appdata_len);
    const total_len: usize = sh_rec_total_len + ccs_len + app_rec_total_len;

    const buf = try allocator.alloc(u8, total_len);
    errdefer allocator.free(buf);

    var p: usize = 0;

    // 1. ServerHello TLS Record Header
    buf[p] = TLS_RECORD_HANDSHAKE;
    buf[p + 1] = 0x03;
    buf[p + 2] = 0x03;
    std.mem.writeInt(u16, buf[p + 3 .. p + 5][0..2], @intCast(sh_rec_payload_len), .big);
    p += 5;

    // Handshake Header (ServerHello = 0x02, 3-byte length)
    buf[p] = 0x02;
    buf[p + 1] = @intCast((hs_body_len >> 16) & 0xff);
    buf[p + 2] = @intCast((hs_body_len >> 8) & 0xff);
    buf[p + 3] = @intCast(hs_body_len & 0xff);
    p += 4;

    // legacy_version = 0x0303
    buf[p] = 0x03;
    buf[p + 1] = 0x03;
    p += 2;

    // server_random (32 zeros during HMAC computation)
    @memset(buf[p .. p + 32], 0);
    p += 32;

    // legacy_session_id_echo (0x20 + 32 bytes)
    buf[p] = 0x20;
    p += 1;
    @memcpy(buf[p .. p + 32], &session_id);
    p += 32;

    // cipher_suite & legacy_compression_method
    std.mem.writeInt(u16, buf[p .. p + 2][0..2], info.selected_cipher, .big);
    p += 2;
    buf[p] = 0x00;
    p += 1;

    // extensions_len
    std.mem.writeInt(u16, buf[p .. p + 2][0..2], @intCast(extensions_len), .big);
    p += 2;

    // Extension: supported_versions (0x002b) = TLS 1.3 (0x0304)
    @memcpy(buf[p .. p + 6], &[_]u8{ 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 });
    p += 6;

    // Extension: key_share (0x0033)
    const kp = std.crypto.dh.X25519.KeyPair.generate();
    std.mem.writeInt(u16, buf[p .. p + 2][0..2], 0x0033, .big);
    std.mem.writeInt(u16, buf[p + 2 .. p + 4][0..2], @intCast(4 + key_share_payload_len), .big);
    const group_id: u16 = if (info.has_x25519_mlkem768) GROUP_X25519MLKEM768 else GROUP_X25519;
    std.mem.writeInt(u16, buf[p + 4 .. p + 6][0..2], group_id, .big);
    std.mem.writeInt(u16, buf[p + 6 .. p + 8][0..2], @intCast(key_share_payload_len), .big);
    p += 8;
    if (info.has_x25519_mlkem768) {
        std.crypto.random.bytes(buf[p .. p + key_share_payload_len - 32]);
        @memcpy(buf[p + key_share_payload_len - 32 .. p + key_share_payload_len], &kp.public_key);
    } else {
        @memcpy(buf[p .. p + 32], &kp.public_key);
    }
    p += key_share_payload_len;

    // 2. ChangeCipherSpec Record
    @memcpy(buf[p .. p + 6], &[_]u8{ TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01 });
    p += 6;

    // 3. ApplicationData Record
    buf[p] = TLS_RECORD_APPDATA;
    buf[p + 1] = 0x03;
    buf[p + 2] = 0x03;
    std.mem.writeInt(u16, buf[p + 3 .. p + 5][0..2], appdata_len, .big);
    p += 5;
    std.crypto.random.bytes(buf[p .. p + appdata_len]);
    p += appdata_len;
    std.debug.assert(p == total_len);

    // Write HMAC-SHA256(secret, client_random || server_flight_zeroed) at offset 11..43
    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    hmac.update(&client_random);
    hmac.update(buf);
    hmac.final(buf[11..43]);

    return buf;
}

/// Scans TLS records in `data` and returns the length of the first `0x17` AppData record.
pub fn firstAppdataRecordLen(data: []const u8) ?u16 {
    var pos: usize = 0;
    while (pos + 5 <= data.len) {
        const rec_type = data[pos];
        const rec_len = std.mem.readInt(u16, data[pos + 3 .. pos + 5][0..2], .big);
        if (rec_type == TLS_RECORD_APPDATA) {
            return rec_len;
        }
        pos += 5 + @as(usize, rec_len);
    }
    return null;
}

fn connectWithTimeout(addr: std.net.Address, timeout_ms: u32) !std.posix.socket_t {
    const fd = try std.posix.socket(
        addr.any.family,
        std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
        0,
    );
    errdefer std.posix.close(fd);

    std.posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock => {
            var pfd = [_]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const poll_ms: i32 = @intCast(@min(timeout_ms, @as(u32, std.math.maxInt(i32))));
            const ready = try std.posix.poll(&pfd, poll_ms);
            if (ready == 0) return error.ConnectionTimedOut;
            try std.posix.getsockoptError(fd);
        },
        else => return err,
    };

    return fd;
}

fn writeAllFd(fd: std.posix.socket_t, data: []const u8, timeout_ms: i32) !void {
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
                if (ready == 0) return error.ConnectionTimedOut;
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.BrokenPipe;
        written += n;
    }
}

fn buildProbeClientHello(domain: []const u8, out: *[512]u8) ?[]const u8 {
    if (domain.len == 0 or domain.len > 255) return null;

    const sni_ext_len: usize = 5 + domain.len; // list_len(2) + type(1) + name_len(2) + domain
    const alpn_ext_len: usize = 14; // list_len(2) + 0x02"h2"(3) + 0x08"http/1.1"(9)
    const groups_ext_len: usize = 4; // list_len(2) + x25519(2)
    const sigalg_ext_len: usize = 8; // list_len(2) + 3 sigalgs(6)
    const supver_ext_len: usize = 3; // list_len(1) + 0x0304(2)
    const keyshare_ext_len: usize = 38; // shares_len(2) + group(2) + key_len(2) + 32

    const exts_len: usize =
        (4 + sni_ext_len) +
        (4 + alpn_ext_len) +
        (4 + groups_ext_len) +
        (4 + sigalg_ext_len) +
        (4 + supver_ext_len) +
        (4 + keyshare_ext_len);

    // 2(ver) + 32(rnd) + 1+32(sid) + 2+6(ciphers) + 2(comp) + 2(ext_len) + exts_len
    const hs_body_len: usize = 79 + exts_len;
    const rec_payload_len: usize = 4 + hs_body_len;
    const total_len: usize = 5 + rec_payload_len;
    if (total_len > out.len) return null;

    var p: usize = 0;

    // TLS Record Header (legacy 0x0301)
    out[p] = TLS_RECORD_HANDSHAKE;
    out[p + 1] = 0x03;
    out[p + 2] = 0x01;
    std.mem.writeInt(u16, out[p + 3 .. p + 5][0..2], @intCast(rec_payload_len), .big);
    p += 5;

    // Handshake Header (ClientHello = 0x01)
    out[p] = 0x01;
    out[p + 1] = @intCast((hs_body_len >> 16) & 0xff);
    out[p + 2] = @intCast((hs_body_len >> 8) & 0xff);
    out[p + 3] = @intCast(hs_body_len & 0xff);
    p += 4;

    // legacy_version = 0x0303
    out[p] = 0x03;
    out[p + 1] = 0x03;
    p += 2;

    // random (32) + session_id (0x20 + 32)
    std.crypto.random.bytes(out[p .. p + 32]);
    p += 32;
    out[p] = 0x20;
    p += 1;
    std.crypto.random.bytes(out[p .. p + 32]);
    p += 32;

    // cipher_suites: 0x1301, 0x1303, 0x1302
    @memcpy(out[p .. p + 8], &[_]u8{ 0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02 });
    p += 8;

    // compression_methods: 0x01 0x00
    out[p] = 0x01;
    out[p + 1] = 0x00;
    p += 2;

    // extensions_len
    std.mem.writeInt(u16, out[p .. p + 2][0..2], @intCast(exts_len), .big);
    p += 2;

    // SNI (0x0000)
    std.mem.writeInt(u16, out[p .. p + 2][0..2], 0x0000, .big);
    std.mem.writeInt(u16, out[p + 2 .. p + 4][0..2], @intCast(sni_ext_len), .big);
    std.mem.writeInt(u16, out[p + 4 .. p + 6][0..2], @intCast(domain.len + 3), .big);
    out[p + 6] = 0x00;
    std.mem.writeInt(u16, out[p + 7 .. p + 9][0..2], @intCast(domain.len), .big);
    p += 9;
    @memcpy(out[p .. p + domain.len], domain);
    p += domain.len;

    // ALPN (0x0010): h2, http/1.1
    @memcpy(out[p .. p + 18], &[_]u8{
        0x00, 0x10, 0x00, 0x0e,
        0x00, 0x0c,
        0x02, 'h',  '2',
        0x08, 'h',  't',  't', 'p', '/', '1', '.', '1',
    });
    p += 18;

    // supported_groups (0x000a): x25519
    @memcpy(out[p .. p + 8], &[_]u8{ 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d });
    p += 8;

    // signature_algorithms (0x000d)
    @memcpy(out[p .. p + 12], &[_]u8{
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    });
    p += 12;

    // supported_versions (0x002b): 0x0304
    @memcpy(out[p .. p + 7], &[_]u8{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
    p += 7;

    // key_share (0x0033): X25519
    const kp = std.crypto.dh.X25519.KeyPair.generate();
    @memcpy(out[p .. p + 10], &[_]u8{ 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20 });
    p += 10;
    @memcpy(out[p .. p + 32], &kp.public_key);
    p += 32;

    std.debug.assert(p == total_len);
    return out[0..total_len];
}

/// Probes `domain:443` with a minimal TLS 1.3 ClientHello to profile its first AppData record size.
pub fn probeAppdataLen(allocator: std.mem.Allocator, domain: []const u8, timeout_ms: u32) ?u16 {
    if (domain.len == 0 or domain.len > 255) return null;
    const addrs = std.net.getAddressList(allocator, domain, 443) catch return null;
    defer addrs.deinit();

    const deadline_ms = std.time.milliTimestamp() + @as(i64, timeout_ms);

    var ch_buf: [512]u8 = undefined;
    const ch = buildProbeClientHello(domain, &ch_buf) orelse return null;

    for (addrs.addrs) |addr| {
        const rem0 = deadline_ms - std.time.milliTimestamp();
        if (rem0 <= 0) return null;

        const fd = connectWithTimeout(addr, @intCast(rem0)) catch continue;
        defer std.posix.close(fd);

        const rem1 = deadline_ms - std.time.milliTimestamp();
        if (rem1 <= 0) return null;
        writeAllFd(fd, ch, @intCast(@min(rem1, std.math.maxInt(i32)))) catch continue;

        var rx_buf: [8192]u8 = undefined;
        var rx_len: usize = 0;

        while (rx_len < rx_buf.len) {
            const rem2 = deadline_ms - std.time.milliTimestamp();
            if (rem2 <= 0) break;

            var pfd = [_]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            const ready = std.posix.poll(&pfd, @intCast(@min(rem2, std.math.maxInt(i32)))) catch break;
            if (ready == 0) break;

            const n = std.posix.read(fd, rx_buf[rx_len..]) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => break,
            };
            if (n == 0) break;
            rx_len += n;

            if (firstAppdataRecordLen(rx_buf[0..rx_len])) |app_len| {
                return std.math.clamp(app_len, APPDATA_MIN, @as(u16, @intCast(TLS_APPDATA_MAX)));
            }
        }
    }

    return null;
}

/// Streaming TLS record unwrapper for Fake-TLS client->proxy traffic.
pub const FakeTlsDecoder = struct {
    hdr_buf: [5]u8 = undefined,
    hdr_len: usize = 0,
    rec_type: u8 = 0,
    rec_rem: usize = 0,
    eof: bool = false,

    pub fn deinit(self: *FakeTlsDecoder, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }

    pub fn isEof(self: *const FakeTlsDecoder) bool {
        return self.eof;
    }

    pub fn feed(
        self: *FakeTlsDecoder,
        allocator: std.mem.Allocator,
        raw: []const u8,
        out: *std.ArrayListUnmanaged(u8),
    ) !void {
        if (self.eof or raw.len == 0) return;

        var pos: usize = 0;
        while (pos < raw.len and !self.eof) {
            if (self.rec_rem == 0) {
                const need = 5 - self.hdr_len;
                const take = @min(need, raw.len - pos);
                @memcpy(self.hdr_buf[self.hdr_len .. self.hdr_len + take], raw[pos .. pos + take]);
                self.hdr_len += take;
                pos += take;
                if (self.hdr_len < 5) break;

                self.hdr_len = 0;
                self.rec_type = self.hdr_buf[0];
                self.rec_rem = std.mem.readInt(u16, self.hdr_buf[3..5], .big);

                if (self.rec_type != TLS_RECORD_APPDATA and self.rec_type != TLS_RECORD_CCS) {
                    self.eof = true;
                    break;
                }
                continue;
            }

            const take = @min(self.rec_rem, raw.len - pos);
            if (self.rec_type == TLS_RECORD_APPDATA) {
                try out.appendSlice(allocator, raw[pos .. pos + take]);
            }
            pos += take;
            self.rec_rem -= take;
        }
    }
};

/// Wraps `data` in TLS 1.2/1.3 ApplicationData (`0x17 0x03 0x03`) records <= 16384 bytes and writes to `fd`.
pub fn writeTlsRecords(fd: std.posix.socket_t, data: []const u8) !void {
    if (data.len == 0) return;

    var pkt: [5 + TLS_APPDATA_MAX]u8 = undefined;
    var offset: usize = 0;
    while (offset < data.len) {
        const chunk_len = @min(TLS_APPDATA_MAX, data.len - offset);
        pkt[0] = TLS_RECORD_APPDATA;
        pkt[1] = 0x03;
        pkt[2] = 0x03;
        std.mem.writeInt(u16, pkt[3..5][0..2], @intCast(chunk_len), .big);
        @memcpy(pkt[5 .. 5 + chunk_len], data[offset .. offset + chunk_len]);
        try writeAllFd(fd, pkt[0 .. 5 + chunk_len], 10_000);
        offset += chunk_len;
    }
}

fn relayTcp(
    client_fd: std.posix.socket_t,
    upstream_fd: std.posix.socket_t,
    initial_data: []const u8,
    shutdown_fd: std.posix.fd_t,
) void {
    if (initial_data.len > 0) {
        writeAllFd(upstream_fd, initial_data, 5000) catch return;
    }

    var client_open = true;
    var upstream_open = true;
    var buf: [16384]u8 = undefined;

    while (client_open or upstream_open) {
        var pfds: [3]std.posix.pollfd = undefined;
        var nfds: usize = 0;
        var clt_idx: ?usize = null;
        var up_idx: ?usize = null;
        var sd_idx: ?usize = null;

        if (client_open) {
            clt_idx = nfds;
            pfds[nfds] = .{ .fd = client_fd, .events = std.posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (upstream_open) {
            up_idx = nfds;
            pfds[nfds] = .{ .fd = upstream_fd, .events = std.posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (shutdown_fd >= 0) {
            sd_idx = nfds;
            pfds[nfds] = .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (nfds == 0) break;

        const ready = std.posix.poll(pfds[0..nfds], 30_000) catch break;
        if (ready == 0) break;

        if (sd_idx) |idx| {
            if (pfds[idx].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR) != 0) {
                break;
            }
        }

        if (clt_idx) |idx| {
            const rev = pfds[idx].revents;
            if (rev & std.posix.POLL.IN != 0) {
                const n = std.posix.read(client_fd, &buf) catch |err| switch (err) {
                    error.WouldBlock => null,
                    else => @as(?usize, 0),
                };
                if (n) |bytes| {
                    if (bytes == 0) {
                        std.posix.shutdown(upstream_fd, .send) catch {};
                        client_open = false;
                    } else {
                        writeAllFd(upstream_fd, buf[0..bytes], 5000) catch break;
                    }
                }
            } else if (rev & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
                std.posix.shutdown(upstream_fd, .send) catch {};
                client_open = false;
            }
        }

        if (up_idx) |idx| {
            const rev = pfds[idx].revents;
            if (rev & std.posix.POLL.IN != 0) {
                const n = std.posix.read(upstream_fd, &buf) catch |err| switch (err) {
                    error.WouldBlock => null,
                    else => @as(?usize, 0),
                };
                if (n) |bytes| {
                    if (bytes == 0) {
                        std.posix.shutdown(client_fd, .send) catch {};
                        upstream_open = false;
                    } else {
                        writeAllFd(client_fd, buf[0..bytes], 5000) catch break;
                    }
                }
            } else if (rev & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL) != 0) {
                std.posix.shutdown(client_fd, .send) catch {};
                upstream_open = false;
            }
        }
    }
}

fn proxyToMaskingHostPort(
    allocator: std.mem.Allocator,
    client_fd: std.posix.socket_t,
    initial_data: []const u8,
    domain: []const u8,
    port: u16,
    shutdown_fd: std.posix.fd_t,
    stats_ptr: *stats.Stats,
    label: []const u8,
) void {
    stats.Stats.inc(&stats_ptr.connections_masked);
    config.logInfo("{s}: masking -> {s}:{d}", .{ label, domain, port });
    if (domain.len == 0) return;

    const addrs = std.net.getAddressList(allocator, domain, port) catch |err| {
        config.logDebug("{s}: masking resolve error: {s}", .{ label, @errorName(err) });
        return;
    };
    defer addrs.deinit();

    var upstream_fd: ?std.posix.socket_t = null;
    for (addrs.addrs) |addr| {
        if (connectWithTimeout(addr, 5000)) |fd| {
            upstream_fd = fd;
            break;
        } else |_| {}
    }

    const ufd = upstream_fd orelse {
        config.logDebug("{s}: masking connect failed", .{label});
        return;
    };
    defer std.posix.close(ufd);

    relayTcp(client_fd, ufd, initial_data, shutdown_fd);
}

/// Transparently forwards unauthenticated/scanner connections to `domain:443`.
pub fn proxyToMaskingDomain(
    allocator: std.mem.Allocator,
    client_fd: std.posix.socket_t,
    initial_data: []const u8,
    domain: []const u8,
    shutdown_fd: std.posix.fd_t,
    stats_ptr: *stats.Stats,
    label: []const u8,
) void {
    proxyToMaskingHostPort(allocator, client_fd, initial_data, domain, 443, shutdown_fd, stats_ptr, label);
}

// ============================================================================
// Unit Tests
// ============================================================================

fn buildTestClientHello(
    allocator: std.mem.Allocator,
    secret: *const [16]u8,
    timestamp: u32,
    ciphers: []const u16,
    include_mlkem: bool,
) ![]u8 {
    var list: std.ArrayListUnmanaged(u8) = .empty;
    errdefer list.deinit(allocator);

    // Extensions first so we know exact lengths
    var exts: std.ArrayListUnmanaged(u8) = .empty;
    defer exts.deinit(allocator);

    // key_share (0x0033)
    var shares: std.ArrayListUnmanaged(u8) = .empty;
    defer shares.deinit(allocator);
    // x25519 share (36 bytes)
    try shares.appendSlice(allocator, &[_]u8{ 0x00, 0x1d, 0x00, 0x20 });
    try shares.appendNTimes(allocator, 0x11, 32);
    if (include_mlkem) {
        try shares.appendSlice(allocator, &[_]u8{ 0x11, 0xec, 0x04, 0xc0 }); // 1216 = 0x04c0
        try shares.appendNTimes(allocator, 0x22, X25519MLKEM768_CLIENT_KEY_LEN);
    }

    try exts.appendSlice(allocator, &[_]u8{ 0x00, 0x33 });
    var u16_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &u16_buf, @intCast(2 + shares.items.len), .big);
    try exts.appendSlice(allocator, &u16_buf);
    std.mem.writeInt(u16, &u16_buf, @intCast(shares.items.len), .big);
    try exts.appendSlice(allocator, &u16_buf);
    try exts.appendSlice(allocator, shares.items);

    const cs_bytes_len: usize = ciphers.len * 2;
    const hs_body_len: usize = 2 + 32 + 1 + 32 + 2 + cs_bytes_len + 2 + 2 + exts.items.len;
    const rec_len: usize = 4 + hs_body_len;

    // Record header
    try list.appendSlice(allocator, &[_]u8{ TLS_RECORD_HANDSHAKE, 0x03, 0x01 });
    std.mem.writeInt(u16, &u16_buf, @intCast(rec_len), .big);
    try list.appendSlice(allocator, &u16_buf);

    // Handshake header
    try list.append(allocator, 0x01);
    try list.append(allocator, @intCast((hs_body_len >> 16) & 0xff));
    try list.append(allocator, @intCast((hs_body_len >> 8) & 0xff));
    try list.append(allocator, @intCast(hs_body_len & 0xff));

    // legacy_version + zero client_random
    try list.appendSlice(allocator, &[_]u8{ 0x03, 0x03 });
    try list.appendNTimes(allocator, 0, 32);

    // session_id
    try list.append(allocator, 0x20);
    for (0..32) |i| try list.append(allocator, @intCast(i + 1));

    // cipher_suites
    std.mem.writeInt(u16, &u16_buf, @intCast(cs_bytes_len), .big);
    try list.appendSlice(allocator, &u16_buf);
    for (ciphers) |c| {
        std.mem.writeInt(u16, &u16_buf, c, .big);
        try list.appendSlice(allocator, &u16_buf);
    }

    // compression + extensions
    try list.appendSlice(allocator, &[_]u8{ 0x01, 0x00 });
    std.mem.writeInt(u16, &u16_buf, @intCast(exts.items.len), .big);
    try list.appendSlice(allocator, &u16_buf);
    try list.appendSlice(allocator, exts.items);

    // Compute Fake-TLS HMAC and embed timestamp in client_random[28..32]
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, list.items, secret);
    var ts_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &ts_bytes, timestamp, .little);
    for (0..4) |i| {
        mac[28 + i] ^= ts_bytes[i];
    }
    @memcpy(list.items[11..43], &mac);

    return try list.toOwnedSlice(allocator);
}

test "verifyClientHello, parseClientHello, and buildServerHello round-trip" {
    const alloc = std.testing.allocator;
    const secret = [16]u8{ 0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const now: i64 = 1_700_000_000;

    // 1. Valid ClientHello with 0x1302, 0x1303 and X25519MLKEM768
    const ch = try buildTestClientHello(alloc, &secret, @intCast(now - 30), &.{ 0x1302, 0x1303 }, true);
    defer alloc.free(ch);

    const vh = verifyClientHello(ch, &secret, now).?;
    try std.testing.expectEqual(@as(u32, @intCast(now - 30)), vh.timestamp);
    try std.testing.expectEqual(@as(u8, 1), vh.session_id[0]);
    try std.testing.expectEqual(@as(u8, 32), vh.session_id[31]);

    // Wrong secret fails
    var bad_secret = secret;
    bad_secret[5] ^= 0x01;
    try std.testing.expect(verifyClientHello(ch, &bad_secret, now) == null);

    // Outside timestamp tolerance fails
    try std.testing.expect(verifyClientHello(ch, &secret, now + TIMESTAMP_TOLERANCE + 100) == null);

    // parseClientHello picks 0x1303 over 0x1302 and detects X25519MLKEM768
    const info = parseClientHello(ch);
    try std.testing.expectEqual(@as(u16, 0x1303), info.selected_cipher);
    try std.testing.expect(info.has_x25519_mlkem768);

    // buildServerHello with profiled appdata len + HMAC verification
    const flight = try buildServerHello(alloc, &secret, vh.client_random, vh.session_id, info, 250);
    defer alloc.free(flight);

    try std.testing.expectEqual(TLS_RECORD_HANDSHAKE, flight[0]);
    try std.testing.expectEqual(@as(u16, 250), firstAppdataRecordLen(flight).?);

    // Verify ServerHello HMAC (zero out server_random at 11..43)
    const flight_copy = try alloc.dupe(u8, flight);
    defer alloc.free(flight_copy);
    @memset(flight_copy[11..43], 0);
    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(&secret);
    hmac.update(&vh.client_random);
    hmac.update(flight_copy);
    var expected_sh_mac: [32]u8 = undefined;
    hmac.final(&expected_sh_mac);
    try std.testing.expectEqualSlices(u8, &expected_sh_mac, flight[11..43]);

    // Also test non-MLKEM fallback ServerHello
    const ch_basic = try buildTestClientHello(alloc, &secret, @intCast(now), &.{ 0x1302, 0x1301 }, false);
    defer alloc.free(ch_basic);
    const info_basic = parseClientHello(ch_basic);
    try std.testing.expectEqual(@as(u16, 0x1301), info_basic.selected_cipher);
    try std.testing.expect(!info_basic.has_x25519_mlkem768);

    const flight_basic = try buildServerHello(alloc, &secret, vh.client_random, vh.session_id, info_basic, null);
    defer alloc.free(flight_basic);
    const app_len = firstAppdataRecordLen(flight_basic).?;
    try std.testing.expect(app_len >= FALLBACK_APPDATA_MIN and app_len <= FALLBACK_APPDATA_MAX);
}

test "ReplayCache deduplication and expiry" {
    const alloc = std.testing.allocator;
    var cache = ReplayCache.init();
    defer cache.deinit(alloc);

    const r1 = [_]u8{0x01} ** 32;
    const r2 = [_]u8{0x02} ** 32;

    try std.testing.expect(try cache.firstSeenAt(alloc, r1, 1000));
    try std.testing.expect(!try cache.firstSeenAt(alloc, r1, 1050));
    try std.testing.expect(try cache.firstSeenAt(alloc, r2, 1100));
    // After REPLAY_WINDOW_S expires, r1 is accepted again
    try std.testing.expect(try cache.firstSeenAt(alloc, r1, 1000 + REPLAY_WINDOW_S + 1));
    try std.testing.expect(!try cache.firstSeenAt(alloc, r1, 1000 + REPLAY_WINDOW_S + 2));
}

test "FakeTlsDecoder partial headers, CCS skip, streaming AppData, and EOF" {
    const alloc = std.testing.allocator;
    var dec: FakeTlsDecoder = .{};
    defer dec.deinit(alloc);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(alloc);

    // Build: CCS (0x14, 3 bytes) + AppData (0x17, "hello world") + AppData (0x17, "!") + Alert (0x15, 2 bytes)
    const wire = [_]u8{
        TLS_RECORD_CCS,      0x03, 0x03, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        TLS_RECORD_APPDATA,  0x03, 0x03, 0x00, 0x0b, 'h',  'e',  'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd',
        TLS_RECORD_APPDATA,  0x03, 0x03, 0x00, 0x01, '!',
        0x15,                0x03, 0x03, 0x00, 0x02, 0x01, 0x00,
    };

    // Feed 1 byte at a time to exercise every header/payload boundary
    for (0..wire.len) |i| {
        try dec.feed(alloc, wire[i .. i + 1], &out);
    }

    try std.testing.expect(dec.isEof());
    try std.testing.expectEqualStrings("hello world!", out.items);
}

test "writeTlsRecords and FakeTlsDecoder multi-record round-trip over socketpair" {
    const alloc = std.testing.allocator;
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds));
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);

    // 40,000 bytes -> 3 TLS records (16384 + 16384 + 7232)
    const payload = try alloc.alloc(u8, 40_000);
    defer alloc.free(payload);
    for (payload, 0..) |*b, idx| {
        b.* = @intCast((idx * 31 + 7) & 0xff);
    }

    const Writer = struct {
        fn run(fd: std.posix.fd_t, data: []const u8) void {
            writeTlsRecords(fd, data) catch {};
            std.posix.shutdown(fd, .send) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Writer.run, .{ fds[0], payload });

    var dec: FakeTlsDecoder = .{};
    defer dec.deinit(alloc);
    var decoded: std.ArrayListUnmanaged(u8) = .empty;
    defer decoded.deinit(alloc);

    var rx: [4096]u8 = undefined;
    while (true) {
        const n = try std.posix.read(fds[1], &rx);
        if (n == 0) break;
        try dec.feed(alloc, rx[0..n], &decoded);
    }
    th.join();

    try std.testing.expect(!dec.isEof());
    try std.testing.expectEqualSlices(u8, payload, decoded.items);
}

test "probeAppdataLen minimal ClientHello builder and proxyToMaskingHostPort local relay" {
    const alloc = std.testing.allocator;
    var ch_buf: [512]u8 = undefined;
    const ch = buildProbeClientHello("example.com", &ch_buf).?;
    try std.testing.expectEqual(TLS_RECORD_HANDSHAKE, ch[0]);
    const info = parseClientHello(ch);
    try std.testing.expectEqual(@as(u16, 0x1301), info.selected_cipher);
    try std.testing.expect(!info.has_x25519_mlkem768);

    // Local TCP loopback test for proxyToMaskingHostPort
    const listen_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    const lfd = try std.posix.socket(listen_addr.any.family, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC, 0);
    defer std.posix.close(lfd);
    try std.posix.bind(lfd, &listen_addr.any, listen_addr.getOsSockLen());
    try std.posix.listen(lfd, 4);

    var bound_addr: std.net.Address = .{ .in = undefined };
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    try std.posix.getsockname(lfd, &bound_addr.any, &addr_len);
    const port = bound_addr.getPort();

    const EchoServer = struct {
        fn run(srv_fd: std.posix.socket_t) void {
            var caddr: std.posix.sockaddr = undefined;
            var clen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr);
            const conn = std.posix.accept(srv_fd, &caddr, &clen, std.posix.SOCK.CLOEXEC) catch return;
            defer std.posix.close(conn);
            var buf: [256]u8 = undefined;
            const n = std.posix.read(conn, &buf) catch return;
            if (n > 0) {
                writeAllFd(conn, buf[0..n], 2000) catch {};
            }
        }
    };
    const srv_th = try std.Thread.spawn(.{}, EchoServer.run, .{lfd});

    var clt_pair: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &clt_pair));
    defer std.posix.close(clt_pair[0]);
    defer std.posix.close(clt_pair[1]);

    var st: stats.Stats = .{};
    try std.posix.shutdown(clt_pair[1], .send);
    proxyToMaskingHostPort(alloc, clt_pair[0], "hello-mask", "127.0.0.1", port, -1, &st, "test");
    srv_th.join();

    var got: [64]u8 = undefined;
    const gn = try std.posix.read(clt_pair[1], &got);
    try std.testing.expectEqualStrings("hello-mask", got[0..gn]);
    try std.testing.expectEqual(@as(u64, 1), stats.Stats.load(&st.connections_masked));

    // Empty domain increments connections_masked and returns cleanly
    proxyToMaskingDomain(alloc, clt_pair[0], "", "", -1, &st, "test");
    try std.testing.expectEqual(@as(u64, 2), stats.Stats.load(&st.connections_masked));
}

test "verifyClientHello minimal 43-byte edge case and firstAppdataRecordLen miss" {
    const secret = [16]u8{ 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 10, 11, 12, 13, 14, 15 };
    const now: i64 = 1_700_000_500;
    var min_ch: [43]u8 = [_]u8{0} ** 43;
    min_ch[0] = TLS_RECORD_HANDSHAKE;
    min_ch[1] = 0x03;
    min_ch[2] = 0x01;
    min_ch[5] = 0x01;

    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, &min_ch, &secret);
    var ts_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &ts_bytes, @intCast(now), .little);
    for (0..4) |i| mac[28 + i] ^= ts_bytes[i];
    @memcpy(min_ch[11..43], &mac);

    const vh = verifyClientHello(&min_ch, &secret, now).?;
    try std.testing.expectEqual(@as(u32, @intCast(now)), vh.timestamp);
    try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &vh.session_id);

    // Too short fails
    try std.testing.expect(verifyClientHello(min_ch[0..42], &secret, now) == null);

    // firstAppdataRecordLen returns null if only handshake + CCS records exist
    const no_app = [_]u8{
        TLS_RECORD_HANDSHAKE, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb,
        TLS_RECORD_CCS,       0x03, 0x03, 0x00, 0x01, 0x01,
    };
    try std.testing.expect(firstAppdataRecordLen(&no_app) == null);
}
