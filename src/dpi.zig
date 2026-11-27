const std = @import("std");
const builtin = @import("builtin");

pub const DpiMode = enum {
    off,
    split,
    tlsrec,
    tlsrec_split,

    pub fn parse(s: []const u8) ?DpiMode {
        if (std.ascii.eqlIgnoreCase(s, "off") or std.ascii.eqlIgnoreCase(s, "none")) return .off;
        if (std.ascii.eqlIgnoreCase(s, "split")) return .split;
        if (std.ascii.eqlIgnoreCase(s, "tlsrec")) return .tlsrec;
        if (std.ascii.eqlIgnoreCase(s, "tlsrec+split") or std.ascii.eqlIgnoreCase(s, "tlsrec_split")) return .tlsrec_split;
        return null;
    }

    pub fn toString(self: DpiMode) []const u8 {
        return switch (self) {
            .off => "off",
            .split => "split",
            .tlsrec => "tlsrec",
            .tlsrec_split => "tlsrec+split",
        };
    }
};

pub const DpiConfig = struct {
    mode: DpiMode = .tlsrec_split,
    split_delay_ms: u32 = 2,
    mss: u16 = 0,
    http_split: bool = true,
    http_mix_case: bool = false,
    tcp_user_timeout_ms: u32 = 15000,
};

// Linux TCP socket option numbers (uniform across x86_64, aarch64, mips in Linux UAPI)
const TCP_MAXSEG: u32 = 2;
const TCP_USER_TIMEOUT: u32 = 18;

pub fn applyPreConnectDpiOpts(fd: std.posix.socket_t, dpi: DpiConfig) void {
    if (builtin.os.tag != .linux) return;
    if (dpi.mss > 0) {
        const mss_val: c_int = @intCast(@max(@as(u16, 64), dpi.mss));
        std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_MAXSEG, std.mem.asBytes(&mss_val)) catch {};
    }
}

pub fn applyPostConnectDpiOpts(fd: std.posix.socket_t, dpi: DpiConfig) void {
    if (builtin.os.tag != .linux) return;
    if (dpi.tcp_user_timeout_ms > 0) {
        const timeout_val: c_uint = @intCast(dpi.tcp_user_timeout_ms);
        std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_USER_TIMEOUT, std.mem.asBytes(&timeout_val)) catch {};
    }
}

/// Locate the midpoint byte offset of the SNI hostname inside a TLS ClientHello
/// handshake payload (starting at handshake byte 0x01).
pub fn findSniSplitOffset(handshake_payload: []const u8) ?usize {
    // 1 (type=0x01) + 3 (len) + 2 (version) + 32 (random) = 38
    if (handshake_payload.len < 40 or handshake_payload[0] != 0x01) return null;
    var pos: usize = 38;

    const sid_len = handshake_payload[pos];
    pos += 1 + sid_len;
    if (pos + 2 > handshake_payload.len) return null;

    const suites_len = std.mem.readInt(u16, handshake_payload[pos..][0..2], .big);
    pos += 2 + suites_len;
    if (pos >= handshake_payload.len) return null;

    const comp_len = handshake_payload[pos];
    pos += 1 + comp_len;
    if (pos + 2 > handshake_payload.len) return null;

    const ext_total = std.mem.readInt(u16, handshake_payload[pos..][0..2], .big);
    pos += 2;
    const ext_end = @min(handshake_payload.len, pos + ext_total);

    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, handshake_payload[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, handshake_payload[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) break;

        if (ext_type == 0x0000 and ext_len >= 5) {
            // server_name list: list_len (2) + name_type (1) + name_len (2) + name
            const list_len = std.mem.readInt(u16, handshake_payload[pos..][0..2], .big);
            if (list_len >= 3 and pos + 2 + list_len <= pos + ext_len) {
                const name_type = handshake_payload[pos + 2];
                const name_len = std.mem.readInt(u16, handshake_payload[pos + 3 ..][0..2], .big);
                const name_start = pos + 5;
                if (name_type == 0x00 and name_len >= 2 and name_start + name_len <= pos + ext_len) {
                    return name_start + (name_len / 2);
                }
            }
        }
        pos += ext_len;
    }
    return null;
}

pub const FragmentPlan = struct {
    buf: [4096]u8 = undefined,
    total_len: usize = 0,
    ranges: [4][2]usize = undefined,
    count: usize = 0,
    use_delay: bool = false,

    pub fn sliceAt(self: *const FragmentPlan, idx: usize) []const u8 {
        const r = self.ranges[idx];
        return self.buf[r[0]..r[1]];
    }
};

pub fn buildFragmentedClientHello(raw_tls_record: []const u8, mode: DpiMode) FragmentPlan {
    var plan: FragmentPlan = .{};
    const fallback = blk: {
        if (raw_tls_record.len <= plan.buf.len) {
            @memcpy(plan.buf[0..raw_tls_record.len], raw_tls_record);
            plan.total_len = raw_tls_record.len;
            plan.ranges[0] = .{ 0, raw_tls_record.len };
            plan.count = 1;
        }
        break :blk plan;
    };

    if (mode == .off) return fallback;
    if (raw_tls_record.len < 45 or raw_tls_record.len + 16 > plan.buf.len) return fallback;
    if (raw_tls_record[0] != 0x16 or raw_tls_record[5] != 0x01) return fallback;

    const rec_len = std.mem.readInt(u16, raw_tls_record[3..5], .big);
    if (5 + rec_len != raw_tls_record.len) return fallback;

    const payload = raw_tls_record[5..];
    const split1: usize = 2;
    var split2: usize = findSniSplitOffset(payload) orelse @min(payload.len -| 1, 64);
    if (split2 <= split1 + 1 or split2 >= payload.len) {
        if (payload.len > 6) {
            split2 = payload.len / 2;
        } else {
            return fallback;
        }
    }

    switch (mode) {
        .off => return fallback,
        .split => {
            @memcpy(plan.buf[0..raw_tls_record.len], raw_tls_record);
            plan.total_len = raw_tls_record.len;
            plan.ranges[0] = .{ 0, 5 + split1 };
            plan.ranges[1] = .{ 5 + split1, 5 + split2 };
            plan.ranges[2] = .{ 5 + split2, raw_tls_record.len };
            plan.count = 3;
            plan.use_delay = true;
            return plan;
        },
        .tlsrec, .tlsrec_split => {
            const ver0 = raw_tls_record[1];
            const ver1 = raw_tls_record[2];
            const parts = [_][]const u8{
                payload[0..split1],
                payload[split1..split2],
                payload[split2..],
            };
            var off: usize = 0;
            for (parts, 0..) |part, idx| {
                const start = off;
                plan.buf[off] = 0x16;
                plan.buf[off + 1] = ver0;
                plan.buf[off + 2] = ver1;
                std.mem.writeInt(u16, plan.buf[off + 3 ..][0..2], @intCast(part.len), .big);
                off += 5;
                @memcpy(plan.buf[off .. off + part.len], part);
                off += part.len;
                plan.ranges[idx] = .{ start, off };
            }
            plan.total_len = off;
            if (mode == .tlsrec_split) {
                plan.count = 3;
                plan.use_delay = true;
            } else {
                plan.ranges[0] = .{ 0, off };
                plan.count = 1;
                plan.use_delay = false;
            }
            return plan;
        },
    }
}

pub const DpiStreamState = struct {
    client_hello_sent: bool = false,
};

/// Stream wrapper implementing tls_client.StreamInterface that fragments the
/// initial ClientHello record/TCP writes according to DpiConfig, then delegates
/// all subsequent reads and writes directly with zero overhead.
pub const DpiStream = struct {
    inner: std.net.Stream,
    dpi: DpiConfig,
    state: *DpiStreamState,

    pub const ReadError = std.net.Stream.ReadError;
    pub const WriteError = std.net.Stream.WriteError;

    pub fn read(self: DpiStream, buffer: []u8) ReadError!usize {
        return self.inner.read(buffer);
    }

    pub fn readAtLeast(self: DpiStream, buffer: []u8, len: usize) ReadError!usize {
        return self.inner.readAtLeast(buffer, len);
    }

    pub fn readv(self: DpiStream, iovecs: []std.posix.iovec) ReadError!usize {
        return self.inner.readv(iovecs);
    }

    pub fn writeAll(self: DpiStream, bytes: []const u8) WriteError!void {
        return self.inner.writeAll(bytes);
    }

    pub fn writev(self: DpiStream, iovecs: []const std.posix.iovec_const) WriteError!usize {
        return self.inner.writev(iovecs);
    }

    pub fn writevAll(self: DpiStream, iovecs: []std.posix.iovec_const) WriteError!void {
        if (!self.state.client_hello_sent and self.dpi.mode != .off) {
            var total: usize = 0;
            for (iovecs) |v| total += v.len;
            if (total <= 4080) {
                var raw_buf: [4080]u8 = undefined;
                var pos: usize = 0;
                for (iovecs) |v| {
                    @memcpy(raw_buf[pos .. pos + v.len], v.base[0..v.len]);
                    pos += v.len;
                }
                const plan = buildFragmentedClientHello(raw_buf[0..pos], self.dpi.mode);
                if (plan.count > 0) {
                    var idx: usize = 0;
                    while (idx < plan.count) : (idx += 1) {
                        const seg = plan.sliceAt(idx);
                        try self.inner.writeAll(seg);
                        if (plan.use_delay and idx + 1 < plan.count and self.dpi.split_delay_ms > 0) {
                            std.Thread.sleep(@as(u64, self.dpi.split_delay_ms) * std.time.ns_per_ms);
                        }
                    }
                    self.state.client_hello_sent = true;
                    return;
                }
            }
            self.state.client_hello_sent = true;
        }
        return self.inner.writevAll(iovecs);
    }
};

/// Sends an HTTP/1.1 WebSocket Upgrade request with optional Host header case
/// randomization and TCP split across the Host header hostname midpoint.
pub fn writeHttpUpgradeWithDpi(stream: anytype, req: []const u8, dpi: DpiConfig) !void {
    if ((!dpi.http_split and !dpi.http_mix_case) or req.len > 2048) {
        try stream.writeAll(req);
        return;
    }

    var buf: [2048]u8 = undefined;
    @memcpy(buf[0..req.len], req);
    const data = buf[0..req.len];

    // Locate "\r\nHost:" case-insensitively
    var host_hdr_pos: ?usize = null;
    var i: usize = 0;
    while (i + 7 <= data.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(data[i .. i + 7], "\r\nHost:")) {
            host_hdr_pos = i + 2; // points to 'H'
            break;
        }
    }

    if (host_hdr_pos) |hpos| {
        if (dpi.http_mix_case) {
            @memcpy(data[hpos .. hpos + 5], "hOsT:");
        }
        if (dpi.http_split) {
            var val_start = hpos + 5;
            while (val_start < data.len and data[val_start] == ' ') : (val_start += 1) {}
            const line_end = std.mem.indexOfPos(u8, data, val_start, "\r\n") orelse data.len;
            if (line_end > val_start + 2) {
                const split_pos = val_start + (line_end - val_start) / 2;
                try stream.writeAll(data[0..split_pos]);
                if (dpi.split_delay_ms > 0) {
                    std.Thread.sleep(@as(u64, dpi.split_delay_ms) * std.time.ns_per_ms);
                }
                try stream.writeAll(data[split_pos..]);
                return;
            }
        }
    }

    try stream.writeAll(data);
}

test "findSniSplitOffset and buildFragmentedClientHello" {
    // Construct a minimal valid TLS ClientHello with SNI "kws2.web.telegram.org"
    const sni = "kws2.web.telegram.org";
    var ch: [128]u8 = undefined;
    var p: usize = 0;
    // TLS record header placeholder (5 bytes)
    ch[0] = 0x16;
    ch[1] = 0x03;
    ch[2] = 0x01;
    p = 5;
    // Handshake header: ClientHello(1) + 24-bit len
    ch[p] = 0x01;
    p += 4;
    // Legacy version 0x0303 + 32-byte random
    ch[p] = 0x03;
    ch[p + 1] = 0x03;
    p += 2;
    @memset(ch[p .. p + 32], 0xaa);
    p += 32;
    // Session ID len = 0
    ch[p] = 0;
    p += 1;
    // Cipher suites (2 bytes len + 1 suite)
    std.mem.writeInt(u16, ch[p..][0..2], 2, .big);
    p += 2;
    std.mem.writeInt(u16, ch[p..][0..2], 0x1301, .big);
    p += 2;
    // Compression methods (1 byte len + null)
    ch[p] = 1;
    ch[p + 1] = 0;
    p += 2;
    // Extensions len
    const ext_total = 4 + 2 + 1 + 2 + sni.len;
    std.mem.writeInt(u16, ch[p..][0..2], @intCast(ext_total), .big);
    p += 2;
    // SNI extension
    std.mem.writeInt(u16, ch[p..][0..2], 0x0000, .big);
    p += 2;
    std.mem.writeInt(u16, ch[p..][0..2], @intCast(2 + 1 + 2 + sni.len), .big);
    p += 2;
    std.mem.writeInt(u16, ch[p..][0..2], @intCast(1 + 2 + sni.len), .big);
    p += 2;
    ch[p] = 0x00;
    p += 1;
    std.mem.writeInt(u16, ch[p..][0..2], @intCast(sni.len), .big);
    p += 2;
    const sni_start_in_payload = p - 5;
    @memcpy(ch[p .. p + sni.len], sni);
    p += sni.len;

    // Fill lengths
    const hs_body_len = p - 9;
    std.mem.writeInt(u24, ch[6..9], @intCast(hs_body_len), .big);
    std.mem.writeInt(u16, ch[3..5], @intCast(p - 5), .big);

    const split_off = findSniSplitOffset(ch[5..p]).?;
    try std.testing.expectEqual(sni_start_in_payload + sni.len / 2, split_off);

    const plan = buildFragmentedClientHello(ch[0..p], .tlsrec_split);
    try std.testing.expectEqual(@as(usize, 3), plan.count);
    try std.testing.expect(plan.use_delay);

    // Reassembling the 3 TLS records' payloads must reconstruct the exact original ClientHello handshake payload
    var reassembled: [256]u8 = undefined;
    var rpos: usize = 0;
    for (0..3) |idx| {
        const rec = plan.sliceAt(idx);
        try std.testing.expectEqual(@as(u8, 0x16), rec[0]);
        try std.testing.expectEqual(@as(u8, 0x03), rec[1]);
        try std.testing.expectEqual(@as(u8, 0x01), rec[2]);
        const rlen = std.mem.readInt(u16, rec[3..5], .big);
        try std.testing.expectEqual(rec.len - 5, rlen);
        @memcpy(reassembled[rpos .. rpos + rlen], rec[5..]);
        rpos += rlen;
    }
    try std.testing.expectEqualSlices(u8, ch[5..p], reassembled[0..rpos]);
    // Verify record 1 has only 2 bytes and record 2 ends right in the middle of SNI
    try std.testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, plan.sliceAt(0)[3..5], .big));
}

test "writeHttpUpgradeWithDpi splits Host value and mixes case" {
    const MockStream = struct {
        writes: [4][256]u8 = undefined,
        lens: [4]usize = .{ 0, 0, 0, 0 },
        count: usize = 0,
        pub fn writeAll(self: *@This(), data: []const u8) !void {
            @memcpy(self.writes[self.count][0..data.len], data);
            self.lens[self.count] = data.len;
            self.count += 1;
        }
    };
    var ms: MockStream = .{};
    const req = "GET /apiws HTTP/1.1\r\nHost: kws2.web.telegram.org\r\nUpgrade: websocket\r\n\r\n";
    try writeHttpUpgradeWithDpi(&ms, req, .{ .split_delay_ms = 0, .http_split = true, .http_mix_case = true });
    try std.testing.expectEqual(@as(usize, 2), ms.count);
    const part0 = ms.writes[0][0..ms.lens[0]];
    const part1 = ms.writes[1][0..ms.lens[1]];
    try std.testing.expect(std.mem.indexOf(u8, part0, "hOsT: kws2.web.t") != null);
    try std.testing.expect(std.mem.startsWith(u8, part1, "elegram.org\r\n"));
}
