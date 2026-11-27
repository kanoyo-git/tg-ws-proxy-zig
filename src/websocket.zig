const std = @import("std");
const transport = @import("transport.zig");
const dpi = @import("dpi.zig");

/// Event decoded by `RawWebSocket.readStep`.
/// Ownership: for `.message` and `.ping`, the slice is heap-allocated with the
/// `RawWebSocket` allocator and owned by the caller; free it with
/// `RawWebSocket.freeEvent(allocator, ev)` (or `freeEvent(allocator, ev)`).
pub const WsEvent = union(enum) {
    message: []u8,
    ping: []u8,
    pong: void,
    close: ?u16,
};

pub fn freeEvent(allocator: std.mem.Allocator, ev: WsEvent) void {
    switch (ev) {
        .message => |buf| allocator.free(buf),
        .ping => |buf| allocator.free(buf),
        .pong, .close => {},
    }
}

pub const WsConnectOutcome = union(enum) {
    ok: *RawWebSocket,
    http_error: u16,
};

pub fn appendFrame(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    opcode: u8,
    data: []const u8,
    mask: bool,
) !void {
    const first_byte: u8 = 0x80 | (opcode & 0x0F);
    const mask_bit: u8 = if (mask) 0x80 else 0x00;
    const len = data.len;

    const header_extra: usize = if (len < 126) 0 else if (len < 65536) 2 else 8;
    const mask_len: usize = if (mask) 4 else 0;
    try out.ensureUnusedCapacity(allocator, 2 + header_extra + mask_len + len);

    out.appendAssumeCapacity(first_byte);
    if (len < 126) {
        out.appendAssumeCapacity(mask_bit | @as(u8, @intCast(len)));
    } else if (len < 65536) {
        out.appendAssumeCapacity(mask_bit | 126);
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, @intCast(len), .big);
        out.appendSliceAssumeCapacity(&b);
    } else {
        out.appendAssumeCapacity(mask_bit | 127);
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, @intCast(len), .big);
        out.appendSliceAssumeCapacity(&b);
    }

    if (mask) {
        var mask_key: [4]u8 = undefined;
        std.crypto.random.bytes(&mask_key);
        out.appendSliceAssumeCapacity(&mask_key);

        const start = out.items.len;
        out.items.len += len;
        const dst = out.items[start..];
        for (data, 0..) |byte, i| {
            dst[i] = byte ^ mask_key[i & 3];
        }
    } else {
        out.appendSliceAssumeCapacity(data);
    }
}

fn xorMaskInPlace(buf: []u8, mask_key: [4]u8) void {
    for (buf, 0..) |*b, i| {
        b.* ^= mask_key[i & 3];
    }
}

fn hasCompleteFrame(buf: []const u8) bool {
    if (buf.len < 2) return false;
    var idx: usize = 2;
    const len7: u64 = buf[1] & 0x7F;
    var payload_len: u64 = len7;
    if (len7 == 126) {
        if (buf.len < idx + 2) return false;
        payload_len = std.mem.readInt(u16, buf[idx..][0..2], .big);
        idx += 2;
    } else if (len7 == 127) {
        if (buf.len < idx + 8) return false;
        payload_len = std.mem.readInt(u64, buf[idx..][0..8], .big);
        idx += 8;
    }
    if ((buf[1] & 0x80) != 0) idx += 4;
    if (payload_len > RawWebSocket.MAX_MESSAGE_LEN) return true;
    return buf.len >= idx + @as(usize, @intCast(payload_len));
}

pub const RawWebSocket = struct {
    pub const OP_CONT: u8 = 0x0;
    pub const OP_TEXT: u8 = 0x1;
    pub const OP_BINARY: u8 = 0x2;
    pub const OP_CLOSE: u8 = 0x8;
    pub const OP_PING: u8 = 0x9;
    pub const OP_PONG: u8 = 0xA;

    pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
    const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

    allocator: std.mem.Allocator,
    stream: *transport.Stream,
    rx_buf: std.ArrayListUnmanaged(u8) = .empty,
    frag_buf: std.ArrayListUnmanaged(u8) = .empty,
    in_fragment: bool = false,
    closed: bool = false,

    pub fn freeEvent(allocator: std.mem.Allocator, ev: WsEvent) void {
        switch (ev) {
            .message => |buf| allocator.free(buf),
            .ping => |buf| allocator.free(buf),
            .pong, .close => {},
        }
    }

    pub fn connect(
        allocator: std.mem.Allocator,
        host: []const u8,
        domain: []const u8,
        path: []const u8,
        sni: ?[]const u8,
        secure: bool,
        ca_store: *const transport.CaStore,
        insecure: bool,
        timeout_ms: u32,
        buffer_size: usize,
        dpi_cfg: dpi.DpiConfig,
    ) !WsConnectOutcome {
        const port: u16 = if (secure) 443 else 80;
        return connectWithPort(allocator, host, port, domain, path, sni, secure, ca_store, insecure, timeout_ms, buffer_size, dpi_cfg);
    }

    pub fn connectWithPort(
        allocator: std.mem.Allocator,
        host: []const u8,
        port: u16,
        domain: []const u8,
        path: []const u8,
        sni: ?[]const u8,
        secure: bool,
        ca_store: *const transport.CaStore,
        insecure: bool,
        timeout_ms: u32,
        buffer_size: usize,
        dpi_cfg: dpi.DpiConfig,
    ) !WsConnectOutcome {
        const tls_sni: ?[]const u8 = if (secure) (sni orelse domain) else null;
        const verify_host: ?[]const u8 = if (secure) domain else null;
        // Domain fronting (sni != null) connects to Telegram IP while presenting
        // a different SNI, so cert verification is disabled when fronting.
        const verify_cert = secure and (sni == null) and !insecure and ca_store.available;

        const stream = try transport.Stream.connect(
            allocator,
            host,
            port,
            tls_sni,
            verify_host,
            verify_cert,
            ca_store,
            timeout_ms,
            buffer_size,
            dpi_cfg,
        );
        errdefer stream.closeAndDestroy();

        var rand_key: [16]u8 = undefined;
        std.crypto.random.bytes(&rand_key);
        var ws_key_buf: [24]u8 = undefined;
        const ws_key = std.base64.standard.Encoder.encode(&ws_key_buf, &rand_key);

        const req = try std.fmt.allocPrint(
            allocator,
            "GET {s} HTTP/1.1\r\n" ++
                "Host: {s}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: {s}\r\n" ++
                "Sec-WebSocket-Version: 13\r\n" ++
                "Sec-WebSocket-Protocol: binary\r\n" ++
                "\r\n",
            .{ path, domain, ws_key },
        );
        defer allocator.free(req);

        if (!secure) {
            try dpi.writeHttpUpgradeWithDpi(stream, req, dpi_cfg);
        } else {
            try stream.writeAll(req);
        }

        var resp_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer resp_buf.deinit(allocator);

        var tmp: [2048]u8 = undefined;
        const hdr_end: usize = while (true) {
            if (std.mem.indexOf(u8, resp_buf.items, "\r\n\r\n")) |idx| {
                break idx;
            }
            if (resp_buf.items.len >= MAX_HTTP_HEADER_BYTES) {
                return error.HttpHeadersTooLarge;
            }
            const n = try stream.readBlocking(&tmp);
            if (n == 0) {
                return error.UnexpectedEof;
            }
            try resp_buf.appendSlice(allocator, tmp[0..n]);
        };

        const hdr_bytes = resp_buf.items[0..hdr_end];
        const line_end = std.mem.indexOf(u8, hdr_bytes, "\r\n") orelse hdr_bytes.len;
        const status_line = hdr_bytes[0..line_end];

        var status_code: u16 = 0;
        var tok_it = std.mem.tokenizeScalar(u8, status_line, ' ');
        _ = tok_it.next(); // HTTP/1.1
        if (tok_it.next()) |code_str| {
            status_code = std.fmt.parseInt(u16, code_str, 10) catch 0;
        }

        if (status_code != 101) {
            stream.closeAndDestroy();
            return .{ .http_error = status_code };
        }

        const ws = try allocator.create(RawWebSocket);
        errdefer allocator.destroy(ws);
        ws.* = .{
            .allocator = allocator,
            .stream = stream,
        };
        errdefer ws.rx_buf.deinit(allocator);

        const leftover = resp_buf.items[hdr_end + 4 ..];
        if (leftover.len > 0) {
            try ws.rx_buf.appendSlice(allocator, leftover);
        }

        stream.setTimeouts(null);
        return .{ .ok = ws };
    }

    pub fn fd(self: *const RawWebSocket) std.posix.socket_t {
        return self.stream.fd();
    }

    pub fn isClosed(self: *const RawWebSocket) bool {
        return self.closed;
    }

    pub fn hasBufferedData(self: *const RawWebSocket) bool {
        return hasCompleteFrame(self.rx_buf.items) or self.stream.hasBufferedRead();
    }

    fn sendFrame(self: *RawWebSocket, opcode: u8, data: []const u8) !void {
        if (self.closed) return error.WebSocketClosed;
        var frame_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer frame_buf.deinit(self.allocator);
        try appendFrame(&frame_buf, self.allocator, opcode, data, true);
        try self.stream.writeAll(frame_buf.items);
    }

    pub fn sendInit(self: *RawWebSocket, data: []const u8) !void {
        self.stream.setTimeouts(10_000);
        self.sendBinary(data) catch |err| {
            self.closed = true;
            self.stream.abort();
            return err;
        };
        self.stream.setTimeouts(null);
    }

    pub fn sendBinary(self: *RawWebSocket, data: []const u8) !void {
        try self.sendFrame(OP_BINARY, data);
    }

    pub fn sendBatch(self: *RawWebSocket, parts: []const []const u8) !void {
        if (self.closed) return error.WebSocketClosed;
        if (parts.len == 0) return;
        var batch_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer batch_buf.deinit(self.allocator);
        for (parts) |part| {
            try appendFrame(&batch_buf, self.allocator, OP_BINARY, part, true);
        }
        try self.stream.writeAll(batch_buf.items);
    }

    pub fn sendPong(self: *RawWebSocket, payload: []const u8) !void {
        try self.sendFrame(OP_PONG, payload);
    }

    pub fn sendClose(self: *RawWebSocket, payload: []const u8) !void {
        try self.sendFrame(OP_CLOSE, payload);
    }

    pub fn readStep(self: *RawWebSocket, events: *std.ArrayListUnmanaged(WsEvent)) !bool {
        if (self.closed) return false;

        if (!hasCompleteFrame(self.rx_buf.items)) {
            var tmp: [65536]u8 = undefined;
            const outcome = try self.stream.readOnce(&tmp);
            switch (outcome) {
                .eof => {
                    self.closed = true;
                    return false;
                },
                .need_more => return true,
                .bytes => |n| {
                    try self.rx_buf.appendSlice(self.allocator, tmp[0..n]);
                },
            }
        }

        return try self.decodeRxFrames(events);
    }

    pub fn decodeRxFrames(self: *RawWebSocket, events: *std.ArrayListUnmanaged(WsEvent)) !bool {
        var pos: usize = 0;
        var keep_open = true;

        defer if (pos > 0) {
            const rem = self.rx_buf.items.len - pos;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.rx_buf.items[0..rem], self.rx_buf.items[pos..]);
                self.rx_buf.items.len = rem;
            } else {
                self.rx_buf.items.len = 0;
                if (self.rx_buf.capacity > 65536) {
                    self.rx_buf.shrinkAndFree(self.allocator, 0);
                }
            }
        };

        while (!self.closed) {
            const avail = self.rx_buf.items[pos..];
            if (avail.len < 2) break;

            const fin = (avail[0] & 0x80) != 0;
            const opcode = avail[0] & 0x0F;
            const masked = (avail[1] & 0x80) != 0;
            const len7: u64 = avail[1] & 0x7F;

            var hdr_len: usize = 2;
            var payload_len_u64: u64 = len7;
            if (len7 == 126) {
                if (avail.len < hdr_len + 2) break;
                payload_len_u64 = std.mem.readInt(u16, avail[hdr_len..][0..2], .big);
                hdr_len += 2;
            } else if (len7 == 127) {
                if (avail.len < hdr_len + 8) break;
                payload_len_u64 = std.mem.readInt(u64, avail[hdr_len..][0..8], .big);
                hdr_len += 8;
            }

            if (payload_len_u64 > MAX_MESSAGE_LEN) {
                return error.MessageTooLarge;
            }
            const payload_len: usize = @intCast(payload_len_u64);

            var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
            if (masked) {
                if (avail.len < hdr_len + 4) break;
                @memcpy(&mask_key, avail[hdr_len..][0..4]);
                hdr_len += 4;
            }

            if (avail.len < hdr_len + payload_len) break;

            const raw_payload = avail[hdr_len..][0..payload_len];
            pos += hdr_len + payload_len;

            if (opcode == OP_CLOSE) {
                self.closed = true;
                keep_open = false;
                var code: ?u16 = null;
                if (raw_payload.len >= 2) {
                    var close_hdr: [2]u8 = raw_payload[0..2].*;
                    if (masked) {
                        close_hdr[0] ^= mask_key[0];
                        close_hdr[1] ^= mask_key[1];
                    }
                    code = std.mem.readInt(u16, &close_hdr, .big);
                }
                try events.append(self.allocator, .{ .close = code });
                break;
            }

            if (opcode == OP_PING) {
                const ping_copy = try self.allocator.dupe(u8, raw_payload);
                errdefer self.allocator.free(ping_copy);
                if (masked) xorMaskInPlace(ping_copy, mask_key);
                try events.append(self.allocator, .{ .ping = ping_copy });
                continue;
            }

            if (opcode == OP_PONG) {
                try events.append(self.allocator, .pong);
                continue;
            }

            if (opcode == OP_BINARY or opcode == OP_TEXT) {
                if (self.in_fragment) return error.WebSocketProtocolError;
                if (fin) {
                    const msg = try self.allocator.dupe(u8, raw_payload);
                    errdefer self.allocator.free(msg);
                    if (masked) xorMaskInPlace(msg, mask_key);
                    try events.append(self.allocator, .{ .message = msg });
                } else {
                    const start = self.frag_buf.items.len;
                    try self.frag_buf.appendSlice(self.allocator, raw_payload);
                    if (masked) xorMaskInPlace(self.frag_buf.items[start..], mask_key);
                    self.in_fragment = true;
                }
                continue;
            }

            if (opcode == OP_CONT) {
                if (!self.in_fragment) return error.WebSocketProtocolError;
                if (self.frag_buf.items.len + payload_len > MAX_MESSAGE_LEN) {
                    return error.MessageTooLarge;
                }
                const start = self.frag_buf.items.len;
                try self.frag_buf.appendSlice(self.allocator, raw_payload);
                if (masked) xorMaskInPlace(self.frag_buf.items[start..], mask_key);
                if (fin) {
                    const msg = try self.frag_buf.toOwnedSlice(self.allocator);
                    self.in_fragment = false;
                    try events.append(self.allocator, .{ .message = msg });
                }
                continue;
            }
        }

        return keep_open;
    }

    pub fn closeAndDestroy(self: *RawWebSocket) void {
        if (!self.closed) {
            self.closed = true;
            self.stream.setTimeouts(500);
            var close_buf: std.ArrayListUnmanaged(u8) = .empty;
            defer close_buf.deinit(self.allocator);
            if (appendFrame(&close_buf, self.allocator, OP_CLOSE, &.{}, true)) |_| {
                self.stream.writeAll(close_buf.items) catch {};
            } else |_| {}
        }
        self.stream.closeAndDestroy();
        self.rx_buf.deinit(self.allocator);
        self.frag_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }
};

fn freeEvents(alloc: std.mem.Allocator, events: *std.ArrayListUnmanaged(WsEvent)) void {
    for (events.items) |ev| {
        RawWebSocket.freeEvent(alloc, ev);
    }
    events.deinit(alloc);
}

test "WebSocket frame encode/decode 7-bit, 16-bit, 64-bit, masked, fragmented, ping, close" {
    const alloc = std.testing.allocator;

    // Helper: create a dummy RawWebSocket backed by a socketpair for pure frame decode testing
    var fds: [2]std.posix.socket_t = undefined;
    const rc = std.os.linux.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds);
    try std.testing.expectEqual(@as(usize, 0), rc);
    defer std.posix.close(fds[1]);

    const stream = try alloc.create(transport.Stream);
    stream.* = .{
        .sock_fd = fds[0],
        .net_stream = .{ .handle = fds[0] },
        .tls_ptr = null,
        .allocator = alloc,
        .closed = false,
    };

    const ws = try alloc.create(RawWebSocket);
    ws.* = .{
        .allocator = alloc,
        .stream = stream,
    };
    defer ws.closeAndDestroy();

    // 1. Small (<126), medium (126..65535), large (>=65536) masked & unmasked frames
    const small_msg = "hello ws";
    const med_msg = try alloc.alloc(u8, 300);
    defer alloc.free(med_msg);
    @memset(med_msg, 0xAB);
    const large_msg = try alloc.alloc(u8, 70000);
    defer alloc.free(large_msg);
    for (large_msg, 0..) |*b, idx| b.* = @truncate(idx);

    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_BINARY, small_msg, false);
    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_BINARY, med_msg, true);
    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_BINARY, large_msg, false);

    // 2. Fragmented frame with interleaved PING
    const frag1 = [_]u8{ 0x00 | RawWebSocket.OP_BINARY, 3, 'a', 'b', 'c' };
    try ws.rx_buf.appendSlice(alloc, &frag1);
    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_PING, "hi", true);
    const frag2 = [_]u8{ 0x80 | RawWebSocket.OP_CONT, 3, 'd', 'e', 'f' };
    try ws.rx_buf.appendSlice(alloc, &frag2);

    // 3. PONG and CLOSE (1000)
    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_PONG, "", false);
    var close_payload: [2]u8 = undefined;
    std.mem.writeInt(u16, &close_payload, 1000, .big);
    try appendFrame(&ws.rx_buf, alloc, RawWebSocket.OP_CLOSE, &close_payload, true);

    var events: std.ArrayListUnmanaged(WsEvent) = .empty;
    defer freeEvents(alloc, &events);

    const alive = try ws.readStep(&events);
    try std.testing.expect(!alive);
    try std.testing.expect(ws.isClosed());
    try std.testing.expectEqual(@as(usize, 0), ws.rx_buf.items.len);
    try std.testing.expectEqual(@as(usize, 7), events.items.len);

    try std.testing.expectEqualStrings(small_msg, events.items[0].message);
    try std.testing.expectEqualSlices(u8, med_msg, events.items[1].message);
    try std.testing.expectEqualSlices(u8, large_msg, events.items[2].message);
    try std.testing.expectEqualStrings("hi", events.items[3].ping);
    try std.testing.expectEqualStrings("abcdef", events.items[4].message);
    try std.testing.expectEqual(WsEvent.pong, events.items[5]);
    try std.testing.expectEqual(@as(?u16, 1000), events.items[6].close);

    // Partial frame in rx_buf must NOT report hasBufferedData(), completed frame must.
    try ws.rx_buf.appendSlice(alloc, &[_]u8{ 0x82, 0x05, 'h', 'e' });
    try std.testing.expect(!ws.hasBufferedData());
    try ws.rx_buf.appendSlice(alloc, &[_]u8{ 'l', 'l', 'o' });
    try std.testing.expect(ws.hasBufferedData());
}

test "WebSocket connect preserves leftover rx_buf and handles HTTP errors" {
    const alloc = std.testing.allocator;
    const bind_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    var server = try bind_addr.listen(.{ .reuse_address = true });
    defer server.deinit();
    const port = server.listen_address.getPort();

    var ca_store: transport.CaStore = .{};
    defer ca_store.deinit(alloc);

    const ServerCtx = struct {
        srv: *std.net.Server,
        fn run(ctx: *@This()) void {
            // Connection 1: HTTP 429
            {
                const conn = ctx.srv.accept() catch return;
                defer conn.stream.close();
                var rbuf: [1024]u8 = undefined;
                _ = conn.stream.read(&rbuf) catch return;
                _ = conn.stream.writeAll("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n") catch {};
            }
            // Connection 2: HTTP 101 + immediate concatenated WS binary frame
            {
                const conn = ctx.srv.accept() catch return;
                defer conn.stream.close();
                var rbuf: [1024]u8 = undefined;
                _ = conn.stream.read(&rbuf) catch return;
                var resp: std.ArrayListUnmanaged(u8) = .empty;
                defer resp.deinit(std.heap.page_allocator);
                resp.appendSlice(
                    std.heap.page_allocator,
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                ) catch return;
                appendFrame(&resp, std.heap.page_allocator, RawWebSocket.OP_BINARY, "leftover-payload", false) catch return;
                _ = conn.stream.writeAll(resp.items) catch {};

                // Read client's sendInit + sendBatch + sendPong + close until EOF
                while (conn.stream.read(&rbuf)) |rn| {
                    if (rn == 0) break;
                } else |_| {}
            }
        }
    };

    var sctx = ServerCtx{ .srv = &server };
    const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer th.join();

    // Connection 1: HTTP 429 via connectWithPort
    const out_err = try RawWebSocket.connectWithPort(
        alloc,
        "127.0.0.1",
        port,
        "example.com",
        "/apiws",
        null,
        false,
        &ca_store,
        false,
        2000,
        16384,
        .{ .http_split = false },
    );
    try std.testing.expectEqual(WsConnectOutcome{ .http_error = 429 }, out_err);

    // Connection 2: HTTP 101 + leftover rx_buf via connectWithPort
    const out_ok = try RawWebSocket.connectWithPort(
        alloc,
        "127.0.0.1",
        port,
        "example.com",
        "/apiws",
        null,
        false,
        &ca_store,
        false,
        2000,
        16384,
        .{ .http_split = false },
    );
    const ws = switch (out_ok) {
        .ok => |w| w,
        .http_error => return error.TestUnexpectedResult,
    };
    defer ws.closeAndDestroy();

    try std.testing.expect(ws.hasBufferedData());
    var events: std.ArrayListUnmanaged(WsEvent) = .empty;
    defer freeEvents(alloc, &events);
    const alive = try ws.readStep(&events);
    try std.testing.expect(alive);
    try std.testing.expectEqual(@as(usize, 1), events.items.len);
    try std.testing.expectEqualStrings("leftover-payload", events.items[0].message);

    try ws.sendInit("init-pkt");
    const batch = [_][]const u8{ "p1", "p2" };
    try ws.sendBatch(&batch);
    try ws.sendPong("p");
}
