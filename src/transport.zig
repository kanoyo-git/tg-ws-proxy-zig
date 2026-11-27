const std = @import("std");
const config = @import("config.zig");
const dpi = @import("dpi.zig");
const tls_client = @import("tls_client.zig");

pub const CaStore = struct {
    bundle: std.crypto.Certificate.Bundle = .{},
    available: bool = false,

    pub fn init(allocator: std.mem.Allocator, ca_file: ?[]const u8) CaStore {
        var store: CaStore = .{};
        if (ca_file) |path| {
            const res = if (std.fs.path.isAbsolute(path))
                store.bundle.addCertsFromFilePathAbsolute(allocator, path)
            else
                store.bundle.addCertsFromFilePath(allocator, std.fs.cwd(), path);
            res catch |err| {
                config.logWarn("Failed to load CA bundle from {s}: {s}; TLS verification disabled", .{ path, @errorName(err) });
                store.bundle.deinit(allocator);
                store.bundle = .{};
                store.available = false;
                return store;
            };
        } else {
            store.bundle.rescan(allocator) catch |err| {
                config.logWarn("Failed to scan system CA certificates: {s}; TLS verification disabled", .{@errorName(err)});
                store.bundle.deinit(allocator);
                store.bundle = .{};
                store.available = false;
                return store;
            };
        }

        if (store.bundle.bytes.items.len == 0 or store.bundle.map.count() == 0) {
            config.logWarn("No CA certificates found; TLS certificate verification unavailable", .{});
            store.bundle.deinit(allocator);
            store.bundle = .{};
            store.available = false;
            return store;
        }

        store.available = true;
        return store;
    }

    pub fn deinit(self: *CaStore, allocator: std.mem.Allocator) void {
        self.bundle.deinit(allocator);
        self.* = .{};
    }
};

pub fn setTimeoutsFd(fd: std.posix.socket_t, timeout_ms: ?u32) void {
    const ms = timeout_ms orelse 0;
    const tv: std.posix.timeval = .{
        .sec = @intCast(ms / 1000),
        .usec = @intCast((ms % 1000) * 1000),
    };
    const tv_bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, tv_bytes) catch {};
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, tv_bytes) catch {};
}

pub fn setSockOpts(fd: std.posix.socket_t, buffer_size: usize, timeout_ms: ?u32) void {
    const one: i32 = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};

    // buffer_size == 0 preserves Linux kernel TCP auto-tuning for max download throughput.
    if (buffer_size > 0) {
        const buf_sz: i32 = @intCast(@min(buffer_size, @as(usize, std.math.maxInt(i32))));
        const buf_bytes = std.mem.asBytes(&buf_sz);
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, buf_bytes) catch {};
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, buf_bytes) catch {};
    }

    if (timeout_ms != null) {
        setTimeoutsFd(fd, timeout_ms);
    }
}

fn setBlockingMode(fd: std.posix.socket_t, blocking: bool) !void {
    const nonblock_bit = @as(usize, 1) << @bitOffsetOf(std.posix.O, "NONBLOCK");
    const fl_flags = try std.posix.fcntl(fd, std.posix.F.GETFL, 0);
    const new_flags = if (blocking) (fl_flags & ~nonblock_bit) else (fl_flags | nonblock_bit);
    if (new_flags != fl_flags) {
        _ = try std.posix.fcntl(fd, std.posix.F.SETFL, new_flags);
    }
}

fn connectSingleAddr(addr: std.net.Address, timeout_ms: u32, dpi_cfg: dpi.DpiConfig) !std.posix.socket_t {
    const sock_type = std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
    const fd = try std.posix.socket(addr.any.family, sock_type, std.posix.IPPROTO.TCP);
    errdefer std.posix.close(fd);

    dpi.applyPreConnectDpiOpts(fd, dpi_cfg);

    const start_ms = std.time.milliTimestamp();
    if (std.posix.connect(fd, &addr.any, addr.getOsSockLen())) |_| {
        try setBlockingMode(fd, true);
        dpi.applyPostConnectDpiOpts(fd, dpi_cfg);
        return fd;
    } else |err| switch (err) {
        error.WouldBlock => {
            const deadline_ms = start_ms + @as(i64, timeout_ms);
            while (true) {
                const now_ms = std.time.milliTimestamp();
                const rem_ms = deadline_ms - now_ms;
                if (rem_ms <= 0 and now_ms > start_ms) {
                    return error.ConnectTimeout;
                }
                const poll_ms: i32 = if (rem_ms <= 0) 0 else @intCast(@min(rem_ms, std.math.maxInt(i32)));
                var pfds = [1]std.posix.pollfd{.{
                    .fd = fd,
                    .events = std.posix.POLL.OUT,
                    .revents = 0,
                }};
                const n = try std.posix.poll(&pfds, poll_ms);
                if (n == 0) return error.ConnectTimeout;
                try std.posix.getsockoptError(fd);
                try setBlockingMode(fd, true);
                dpi.applyPostConnectDpiOpts(fd, dpi_cfg);
                return fd;
            }
        },
        else => return err,
    }
}

pub fn tcpConnectTimeout(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    timeout_ms: u32,
    dpi_cfg: dpi.DpiConfig,
) !std.posix.socket_t {
    if (std.net.Address.parseIp(host, port)) |addr| {
        return connectSingleAddr(addr, timeout_ms, dpi_cfg);
    } else |_| {}

    const list = try std.net.getAddressList(allocator, host, port);
    defer list.deinit();

    if (list.addrs.len == 0) return error.UnknownHostName;

    var last_err: anyerror = error.ConnectionRefused;
    const start_ms = std.time.milliTimestamp();
    for (list.addrs) |addr| {
        const elapsed: i64 = @max(0, std.time.milliTimestamp() - start_ms);
        if (elapsed >= @as(i64, timeout_ms)) return error.ConnectTimeout;
        const rem_ms: u32 = @intCast(@as(i64, timeout_ms) - elapsed);
        if (connectSingleAddr(addr, rem_ms, dpi_cfg)) |fd| {
            return fd;
        } else |err| {
            last_err = err;
        }
    }
    return last_err;
}

pub const ReadOutcome = union(enum) {
    bytes: usize,
    need_more: void,
    eof: void,
};

pub const Stream = struct {
    sock_fd: std.posix.socket_t,
    net_stream: std.net.Stream,
    tls_ptr: ?*tls_client,
    allocator: std.mem.Allocator,
    closed: bool = false,

    pub fn connect(
        allocator: std.mem.Allocator,
        host: []const u8,
        port: u16,
        sni: ?[]const u8,
        verify_host: ?[]const u8,
        verify_cert: bool,
        ca_store: *const CaStore,
        timeout_ms: u32,
        buffer_size: usize,
        dpi_cfg: dpi.DpiConfig,
    ) !*Stream {
        const start_ms = std.time.milliTimestamp();
        const sock_fd = try tcpConnectTimeout(allocator, host, port, timeout_ms, dpi_cfg);
        errdefer std.posix.close(sock_fd);

        const elapsed_ms: i64 = @max(0, std.time.milliTimestamp() - start_ms);
        const rem_ms: u32 = if (elapsed_ms >= @as(i64, timeout_ms))
            1
        else
            @intCast(@as(i64, timeout_ms) - elapsed_ms);

        setSockOpts(sock_fd, buffer_size, rem_ms);
        const net_stream: std.net.Stream = .{ .handle = sock_fd };

        var tls_ptr: ?*tls_client = null;
        errdefer if (tls_ptr) |c| allocator.destroy(c);

        const use_tls = (sni != null) or (verify_host != null) or verify_cert;
        if (use_tls) {
            const wire_sni = sni orelse verify_host orelse host;
            const client = try allocator.create(tls_client);
            errdefer allocator.destroy(client);

            var dpi_state: dpi.DpiStreamState = .{};
            const dpi_stream: dpi.DpiStream = .{
                .inner = net_stream,
                .dpi = dpi_cfg,
                .state = &dpi_state,
            };

            if (verify_cert and ca_store.available) {
                const check_host = verify_host orelse wire_sni;
                client.* = try tls_client.init(dpi_stream, .{
                    .host = if (check_host.len > 0) .{ .explicit = check_host } else .no_verification,
                    .sni = if (wire_sni.len > 0) wire_sni else null,
                    .ca = .{ .bundle = ca_store.bundle },
                });
            } else {
                client.* = try tls_client.init(dpi_stream, .{
                    .host = .no_verification,
                    .sni = if (wire_sni.len > 0) wire_sni else null,
                    .ca = .no_verification,
                });
            }
            tls_ptr = client;
        }

        const self = try allocator.create(Stream);
        self.* = .{
            .sock_fd = sock_fd,
            .net_stream = net_stream,
            .tls_ptr = tls_ptr,
            .allocator = allocator,
            .closed = false,
        };
        return self;
    }

    pub fn fd(self: *const Stream) std.posix.socket_t {
        return self.sock_fd;
    }

    pub fn hasBufferedRead(self: *const Stream) bool {
        if (self.tls_ptr) |c| {
            return c.partial_cleartext_idx < c.partial_ciphertext_idx;
        }
        return false;
    }

    pub fn readOnce(self: *Stream, buf: []u8) !ReadOutcome {
        if (self.closed) return .eof;
        if (self.tls_ptr) |c| {
            if (c.eof()) return .eof;
            var iovecs = [1]std.posix.iovec{.{
                .base = buf.ptr,
                .len = buf.len,
            }};
            const amt = c.readvAdvanced(self.net_stream, &iovecs) catch |err| switch (err) {
                error.TlsConnectionTruncated => {
                    if (c.allow_truncation_attacks or c.eof()) return .eof;
                    return err;
                },
                else => return err,
            };
            if (amt == 0) {
                if (c.eof()) return .eof;
                return .need_more;
            }
            return .{ .bytes = amt };
        }
        const n = try std.posix.read(self.sock_fd, buf);
        if (n == 0) return .eof;
        return .{ .bytes = n };
    }

    pub fn readBlocking(self: *Stream, buf: []u8) !usize {
        if (self.closed) return 0;
        if (self.tls_ptr) |c| {
            return c.read(self.net_stream, buf) catch |err| switch (err) {
                error.TlsConnectionTruncated => {
                    if (c.allow_truncation_attacks or c.eof()) return 0;
                    return err;
                },
                else => return err,
            };
        }
        return std.posix.read(self.sock_fd, buf);
    }

    pub fn writeAll(self: *Stream, data: []const u8) !void {
        if (self.closed) return error.BrokenPipe;
        if (data.len == 0) return;
        if (self.tls_ptr) |c| {
            try c.writeAll(self.net_stream, data);
        } else {
            try self.net_stream.writeAll(data);
        }
    }

    pub fn setTimeouts(self: *Stream, timeout_ms: ?u32) void {
        if (self.closed) return;
        setTimeoutsFd(self.sock_fd, timeout_ms);
    }

    pub fn abort(self: *Stream) void {
        if (!self.closed) {
            self.closed = true;
            std.posix.close(self.sock_fd);
        }
    }

    pub fn closeAndDestroy(self: *Stream) void {
        if (!self.closed) {
            self.closed = true;
            std.posix.close(self.sock_fd);
        }
        if (self.tls_ptr) |c| {
            self.allocator.destroy(c);
            self.tls_ptr = null;
        }
        self.allocator.destroy(self);
    }
};

test "CaStore missing custom file degrades gracefully" {
    const alloc = std.testing.allocator;
    var store = CaStore.init(alloc, "/nonexistent/ca-bundle-missing.pem");
    defer store.deinit(alloc);
    try std.testing.expect(!store.available);
}

test "tcpConnectTimeout and plain Stream loopback" {
    const alloc = std.testing.allocator;
    const bind_addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    var server = try bind_addr.listen(.{ .reuse_address = true });
    defer server.deinit();

    const port = server.listen_address.getPort();
    var ca_store: CaStore = .{};
    defer ca_store.deinit(alloc);

    const ThreadCtx = struct {
        srv: *std.net.Server,
        fn run(ctx: *@This()) void {
            const conn = ctx.srv.accept() catch return;
            defer conn.stream.close();
            var buf: [64]u8 = undefined;
            const n = conn.stream.read(&buf) catch return;
            _ = conn.stream.writeAll(buf[0..n]) catch {};
        }
    };
    var tctx = ThreadCtx{ .srv = &server };
    const th = try std.Thread.spawn(.{}, ThreadCtx.run, .{&tctx});
    defer th.join();

    const stream = try Stream.connect(alloc, "127.0.0.1", port, null, null, false, &ca_store, 2000, 0, .{});
    defer stream.closeAndDestroy();

    try std.testing.expect(!stream.hasBufferedRead());
    try stream.writeAll("ping");

    var rbuf: [16]u8 = undefined;
    const out = try stream.readOnce(&rbuf);
    switch (out) {
        .bytes => |n| try std.testing.expectEqualStrings("ping", rbuf[0..n]),
        else => return error.TestUnexpectedResult,
    }
    const eof_out = try stream.readOnce(&rbuf);
    try std.testing.expectEqual(ReadOutcome.eof, eof_out);
}
