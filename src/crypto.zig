const std = @import("std");

pub const HANDSHAKE_LEN: usize = 64;
pub const SKIP_LEN: usize = 8;
pub const PREKEY_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const IV_LEN: usize = 16;
pub const PROTO_TAG_POS: usize = 56;
pub const DC_IDX_POS: usize = 60;

pub const PROTO_TAG_ABRIDGED = [4]u8{ 0xef, 0xef, 0xef, 0xef };
pub const PROTO_TAG_INTERMEDIATE = [4]u8{ 0xee, 0xee, 0xee, 0xee };
pub const PROTO_TAG_SECURE = [4]u8{ 0xdd, 0xdd, 0xdd, 0xdd };

pub const PROTO_ABRIDGED_INT: u32 = 0xEFEFEFEF;
pub const PROTO_INTERMEDIATE_INT: u32 = 0xEEEEEEEE;
pub const PROTO_PADDED_INTERMEDIATE_INT: u32 = 0xDDDDDDDD;

const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

/// Streaming AES-256-CTR cipher state with arbitrary chunk alignment.
pub const Aes256Ctr = struct {
    ctx: std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256),
    counter: [16]u8,
    keystream: [16]u8,
    ks_pos: usize = 16,

    pub fn init(key: [32]u8, iv: [16]u8) Aes256Ctr {
        return .{
            .ctx = std.crypto.core.aes.Aes256.initEnc(key),
            .counter = iv,
            .keystream = [_]u8{0} ** 16,
            .ks_pos = 16,
        };
    }

    fn nextBlock(self: *Aes256Ctr) void {
        self.ctx.encrypt(&self.keystream, &self.counter);
        // Increment 16-byte big-endian counter from index 15 down to 0
        var idx: usize = 16;
        while (idx > 0) {
            idx -= 1;
            self.counter[idx] +%= 1;
            if (self.counter[idx] != 0) break;
        }
        self.ks_pos = 0;
    }

    pub fn xorInPlace(self: *Aes256Ctr, data: []u8) void {
        var i: usize = 0;
        while (i < data.len) {
            if (self.ks_pos == 16) {
                self.nextBlock();
            }
            const take = @min(16 - self.ks_pos, data.len - i);
            for (0..take) |j| {
                data[i + j] ^= self.keystream[self.ks_pos + j];
            }
            self.ks_pos += take;
            i += take;
        }
    }

    pub fn xorCopy(self: *Aes256Ctr, dst: []u8, src: []const u8) void {
        std.debug.assert(dst.len == src.len);
        var i: usize = 0;
        while (i < src.len) {
            if (self.ks_pos == 16) {
                self.nextBlock();
            }
            const take = @min(16 - self.ks_pos, src.len - i);
            for (0..take) |j| {
                dst[i + j] = src[i + j] ^ self.keystream[self.ks_pos + j];
            }
            self.ks_pos += take;
            i += take;
        }
    }

    pub fn fastForward64(self: *Aes256Ctr) void {
        var zeros: [64]u8 = [_]u8{0} ** 64;
        self.xorInPlace(&zeros);
    }
};

pub const HandshakeResult = struct {
    dc_id: u16,
    is_media: bool,
    proto_tag: [4]u8,
    proto_int: u32,
    dec_prekey_and_iv: [48]u8,
};

fn sha256PrekeySecret(prekey: *const [32]u8, secret: *const [16]u8) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(prekey);
    hasher.update(secret);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Validates a 64-byte MTProto obfuscated2 client handshake against `secret`.
pub fn tryHandshake(handshake: *const [64]u8, secret: *const [16]u8) ?HandshakeResult {
    const dec_prekey = handshake[SKIP_LEN .. SKIP_LEN + PREKEY_LEN];
    const dec_iv = handshake[SKIP_LEN + PREKEY_LEN .. SKIP_LEN + PREKEY_LEN + IV_LEN];
    const dec_key = sha256PrekeySecret(dec_prekey, secret);

    var decrypted: [HANDSHAKE_LEN]u8 = handshake.*;
    var ctr = Aes256Ctr.init(dec_key, dec_iv.*);
    ctr.xorInPlace(&decrypted);

    const tag = decrypted[PROTO_TAG_POS .. PROTO_TAG_POS + 4];
    const proto_int: u32 = if (std.mem.eql(u8, tag, &PROTO_TAG_ABRIDGED))
        PROTO_ABRIDGED_INT
    else if (std.mem.eql(u8, tag, &PROTO_TAG_INTERMEDIATE))
        PROTO_INTERMEDIATE_INT
    else if (std.mem.eql(u8, tag, &PROTO_TAG_SECURE))
        PROTO_PADDED_INTERMEDIATE_INT
    else
        return null;

    const dc_idx = std.mem.readInt(i16, decrypted[DC_IDX_POS .. DC_IDX_POS + 2], .little);
    if (dc_idx == 0) return null;

    // @abs on i16 returns u16 in Zig, safely handling -32768 without overflow.
    const dc_id: u16 = @intCast(@abs(dc_idx));

    return .{
        .dc_id = dc_id,
        .is_media = dc_idx < 0,
        .proto_tag = tag.*,
        .proto_int = proto_int,
        .dec_prekey_and_iv = handshake[SKIP_LEN .. SKIP_LEN + PREKEY_LEN + IV_LEN].*,
    };
}

fn isDisallowedInitPrefix(rnd: *const [64]u8) bool {
    if (rnd[0] == 0xEF) return true;
    const head4 = rnd[0..4];
    if (std.mem.eql(u8, head4, "HEAD") or
        std.mem.eql(u8, head4, "POST") or
        std.mem.eql(u8, head4, "GET ") or
        std.mem.eql(u8, head4, "OPTI") or
        std.mem.eql(u8, head4, "\xee\xee\xee\xee") or
        std.mem.eql(u8, head4, "\xdd\xdd\xdd\xdd") or
        std.mem.eql(u8, head4, "\x16\x03\x01\x02"))
    {
        return true;
    }
    if (std.mem.eql(u8, rnd[4..8], "\x00\x00\x00\x00")) return true;
    return false;
}

/// Generates a 64-byte MTProto obfuscated2 relay initialization packet for upstream WS.
pub fn generateRelayInit(proto_tag: [4]u8, dc_idx: i16) [64]u8 {
    var rnd: [64]u8 = undefined;
    while (true) {
        std.crypto.random.bytes(&rnd);
        if (!isDisallowedInitPrefix(&rnd)) break;
    }

    const enc_key = rnd[SKIP_LEN .. SKIP_LEN + KEY_LEN].*;
    const enc_iv = rnd[SKIP_LEN + KEY_LEN .. SKIP_LEN + KEY_LEN + IV_LEN].*;

    var tail_plain: [8]u8 = undefined;
    @memcpy(tail_plain[0..4], &proto_tag);
    std.mem.writeInt(i16, tail_plain[4..6], dc_idx, .little);
    std.crypto.random.bytes(tail_plain[6..8]);

    var enc: [64]u8 = rnd;
    var ctr = Aes256Ctr.init(enc_key, enc_iv);
    ctr.xorInPlace(&enc);

    var result: [64]u8 = rnd;
    for (0..8) |i| {
        const keystream_byte = enc[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i];
        result[PROTO_TAG_POS + i] = tail_plain[i] ^ keystream_byte;
    }
    return result;
}

/// Holds the four directional AES-256-CTR streams for re-encrypting between client and Telegram.
pub const CryptoCtx = struct {
    clt_dec: Aes256Ctr,
    clt_enc: Aes256Ctr,
    tg_enc: Aes256Ctr,
    tg_dec: Aes256Ctr,

    pub fn init(client_dec_prekey_iv: [48]u8, secret: [16]u8, relay_init: [64]u8) CryptoCtx {
        // Client -> Proxy decrypt stream (post-64-byte handshake)
        const clt_dec_key = sha256PrekeySecret(client_dec_prekey_iv[0..32], &secret);
        var clt_dec = Aes256Ctr.init(clt_dec_key, client_dec_prekey_iv[32..48].*);
        clt_dec.fastForward64();

        // Proxy -> Client encrypt stream (reversed 48-byte prekey+iv, not fast-forwarded)
        var rev: [48]u8 = undefined;
        for (0..48) |i| {
            rev[i] = client_dec_prekey_iv[47 - i];
        }
        const clt_enc_key = sha256PrekeySecret(rev[0..32], &secret);
        const clt_enc = Aes256Ctr.init(clt_enc_key, rev[32..48].*);

        // Proxy -> Telegram encrypt stream (raw key+iv from relay_init, post-64-byte init)
        var tg_enc = Aes256Ctr.init(relay_init[8..40].*, relay_init[40..56].*);
        tg_enc.fastForward64();

        // Telegram -> Proxy decrypt stream (reversed 48-byte relay_init[8..56], not fast-forwarded)
        var rrev: [48]u8 = undefined;
        for (0..48) |i| {
            rrev[i] = relay_init[55 - i];
        }
        const tg_dec = Aes256Ctr.init(rrev[0..32].*, rrev[32..48].*);

        return .{
            .clt_dec = clt_dec,
            .clt_enc = clt_enc,
            .tg_enc = tg_enc,
            .tg_dec = tg_dec,
        };
    }
};

/// Splits re-encrypted MTProto byte streams along packet boundaries for WebSocket frames.
pub const MsgSplitter = struct {
    proto_int: u32,
    cipher_buf: std.ArrayListUnmanaged(u8) = .empty,
    plain_buf: std.ArrayListUnmanaged(u8) = .empty,
    disabled: bool = false,

    pub fn init(proto_int: u32) MsgSplitter {
        const supported = (proto_int == PROTO_ABRIDGED_INT or
            proto_int == PROTO_INTERMEDIATE_INT or
            proto_int == PROTO_PADDED_INTERMEDIATE_INT);
        return .{
            .proto_int = proto_int,
            .disabled = !supported,
        };
    }

    pub fn deinit(self: *MsgSplitter, allocator: std.mem.Allocator) void {
        self.cipher_buf.deinit(allocator);
        self.plain_buf.deinit(allocator);
    }

    const FrameParse = union(enum) {
        need_more,
        invalid,
        frame: usize,
    };

    fn parseFrameLen(self: *const MsgSplitter, plain: []const u8) FrameParse {
        if (self.proto_int == PROTO_ABRIDGED_INT) {
            if (plain.len < 1) return .need_more;
            const b0 = plain[0] & 0x7f;
            if (b0 < 0x7f) {
                if (b0 == 0) return .invalid;
                return .{ .frame = 1 + @as(usize, b0) * 4 };
            }
            if (plain.len < 4) return .need_more;
            const words: usize = @as(usize, plain[1]) |
                (@as(usize, plain[2]) << 8) |
                (@as(usize, plain[3]) << 16);
            if (words == 0) return .invalid;
            const total = 4 + words * 4;
            if (total > MAX_FRAME_LEN) return .invalid;
            return .{ .frame = total };
        }

        // Intermediate (0xEEEEEEEE) and Padded Intermediate (0xDDDDDDDD)
        if (plain.len < 4) return .need_more;
        const raw_len = std.mem.readInt(u32, plain[0..4], .little);
        const payload_len: usize = @intCast(raw_len & 0x7FFF_FFFF);
        if (payload_len == 0 or payload_len > MAX_FRAME_LEN) return .invalid;
        return .{ .frame = 4 + payload_len };
    }

    fn consumePrefix(self: *MsgSplitter, pos: usize) void {
        if (pos == 0) return;
        const total = self.cipher_buf.items.len;
        if (pos >= total) {
            self.cipher_buf.clearRetainingCapacity();
            self.plain_buf.clearRetainingCapacity();
            return;
        }
        const rem = total - pos;
        std.mem.copyForwards(u8, self.cipher_buf.items[0..rem], self.cipher_buf.items[pos..total]);
        self.cipher_buf.shrinkRetainingCapacity(rem);
        std.mem.copyForwards(u8, self.plain_buf.items[0..rem], self.plain_buf.items[pos..total]);
        self.plain_buf.shrinkRetainingCapacity(rem);
    }

    pub fn split(
        self: *MsgSplitter,
        allocator: std.mem.Allocator,
        chunk: []const u8,
        plain: []const u8,
        out_parts: *std.ArrayListUnmanaged([]u8),
    ) !void {
        std.debug.assert(chunk.len == plain.len);
        if (chunk.len == 0) return;

        if (self.disabled) {
            if (self.cipher_buf.items.len > 0) {
                try self.cipher_buf.appendSlice(allocator, chunk);
                const owned = try allocator.dupe(u8, self.cipher_buf.items);
                errdefer allocator.free(owned);
                try out_parts.append(allocator, owned);
                self.cipher_buf.clearRetainingCapacity();
                self.plain_buf.clearRetainingCapacity();
            } else {
                const owned = try allocator.dupe(u8, chunk);
                errdefer allocator.free(owned);
                try out_parts.append(allocator, owned);
            }
            return;
        }

        try self.cipher_buf.appendSlice(allocator, chunk);
        try self.plain_buf.appendSlice(allocator, plain);

        var pos: usize = 0;
        while (pos < self.plain_buf.items.len) {
            switch (self.parseFrameLen(self.plain_buf.items[pos..])) {
                .need_more => break,
                .invalid => {
                    self.disabled = true;
                    const rem = self.cipher_buf.items[pos..];
                    if (rem.len > 0) {
                        const owned = try allocator.dupe(u8, rem);
                        errdefer allocator.free(owned);
                        try out_parts.append(allocator, owned);
                    }
                    pos = self.cipher_buf.items.len;
                    break;
                },
                .frame => |frame_len| {
                    if (pos + frame_len > self.plain_buf.items.len) break;
                    const owned = try allocator.dupe(u8, self.cipher_buf.items[pos .. pos + frame_len]);
                    errdefer allocator.free(owned);
                    try out_parts.append(allocator, owned);
                    pos += frame_len;
                },
            }
        }

        self.consumePrefix(pos);
    }

    pub fn flush(self: *MsgSplitter, allocator: std.mem.Allocator) !?[]u8 {
        if (self.cipher_buf.items.len == 0) return null;
        const owned = try allocator.dupe(u8, self.cipher_buf.items);
        self.cipher_buf.clearRetainingCapacity();
        self.plain_buf.clearRetainingCapacity();
        return owned;
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

test "Aes256Ctr NIST SP 800-38A F.5.5 test vector and arbitrary split equivalence" {
    const key = [32]u8{
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    };
    const iv = [16]u8{
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    };
    const plaintext = [64]u8{
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
        0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    const expected_ct = [64]u8{
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
        0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a,
        0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
        0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c,
        0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
        0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6,
        0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
    };

    var one_shot: [64]u8 = plaintext;
    var c1 = Aes256Ctr.init(key, iv);
    c1.xorInPlace(&one_shot);
    try std.testing.expectEqualSlices(u8, &expected_ct, &one_shot);

    // Split across odd boundaries (1, 5, 11, 17, 30) using xorCopy & xorInPlace
    var split_ct: [64]u8 = undefined;
    var c2 = Aes256Ctr.init(key, iv);
    const splits = [_]usize{ 1, 5, 11, 17, 30 };
    var off: usize = 0;
    for (splits) |sz| {
        c2.xorCopy(split_ct[off .. off + sz], plaintext[off .. off + sz]);
        off += sz;
    }
    try std.testing.expectEqualSlices(u8, &expected_ct, &split_ct);

    // Verify fastForward64 matches 64-byte offset
    var c3 = Aes256Ctr.init(key, iv);
    c3.fastForward64();
    var c4 = Aes256Ctr.init(key, iv);
    var dummy: [64]u8 = [_]u8{0} ** 64;
    c4.xorInPlace(&dummy);
    var b3 = [_]u8{0xaa} ** 23;
    var b4 = [_]u8{0xaa} ** 23;
    c3.xorInPlace(&b3);
    c4.xorInPlace(&b4);
    try std.testing.expectEqualSlices(u8, &b4, &b3);
}

test "Aes256Ctr counter wrap across 0xff" {
    const key = [_]u8{0x42} ** 32;
    var iv = [_]u8{0xff} ** 16;
    iv[15] = 0xfe;
    var c = Aes256Ctr.init(key, iv);
    var buf: [48]u8 = [_]u8{0} ** 48;
    c.xorInPlace(&buf);
    // Block 0: ...fe -> ...ff; Block 1: ...ff -> 00..00; Block 2: 00..00 -> 00..01
    try std.testing.expectEqual(@as(u8, 0x01), c.counter[15]);
    try std.testing.expectEqual(@as(u8, 0x00), c.counter[0]);
}

test "tryHandshake, generateRelayInit, and CryptoCtx end-to-end" {
    const secret = [16]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

    // Build a valid client obfuscated2 handshake for DC -2 (media, padded intermediate)
    var clt_init: [64]u8 = undefined;
    std.crypto.random.bytes(&clt_init);
    clt_init[0] = 0x12;

    const dec_key = sha256PrekeySecret(clt_init[8..40], &secret);
    var clt_enc_stream = Aes256Ctr.init(dec_key, clt_init[40..56].*);

    var tail_plain: [8]u8 = undefined;
    @memcpy(tail_plain[0..4], &PROTO_TAG_SECURE);
    std.mem.writeInt(i16, tail_plain[4..6], -2, .little);
    tail_plain[6] = 0xaa;
    tail_plain[7] = 0xbb;

    var keystream_64: [64]u8 = [_]u8{0} ** 64;
    clt_enc_stream.xorInPlace(&keystream_64);
    for (0..8) |i| {
        clt_init[56 + i] = tail_plain[i] ^ keystream_64[56 + i];
    }

    const res = tryHandshake(&clt_init, &secret).?;
    try std.testing.expectEqual(@as(u16, 2), res.dc_id);
    try std.testing.expect(res.is_media);
    try std.testing.expectEqual(PROTO_PADDED_INTERMEDIATE_INT, res.proto_int);
    try std.testing.expectEqualSlices(u8, &PROTO_TAG_SECURE, &res.proto_tag);

    // Reject wrong secret
    var bad_secret = secret;
    bad_secret[0] ^= 0xff;
    try std.testing.expect(tryHandshake(&clt_init, &bad_secret) == null);

    // Reject dc_idx == 0
    var zero_dc_init = clt_init;
    zero_dc_init[60] ^= 0xfe; // flip -2 -> 0? Let's construct cleanly:
    {
        var ks_tmp = Aes256Ctr.init(dec_key, clt_init[40..56].*);
        var z: [64]u8 = [_]u8{0} ** 64;
        ks_tmp.xorInPlace(&z);
        zero_dc_init[60] = 0 ^ z[60];
        zero_dc_init[61] = 0 ^ z[61];
    }
    try std.testing.expect(tryHandshake(&zero_dc_init, &secret) == null);

    // Handle -32768 safely without @abs overflow
    var min_dc_init = clt_init;
    {
        var ks_tmp = Aes256Ctr.init(dec_key, clt_init[40..56].*);
        var z: [64]u8 = [_]u8{0} ** 64;
        ks_tmp.xorInPlace(&z);
        var min_bytes: [2]u8 = undefined;
        std.mem.writeInt(i16, &min_bytes, std.math.minInt(i16), .little);
        min_dc_init[60] = min_bytes[0] ^ z[60];
        min_dc_init[61] = min_bytes[1] ^ z[61];
    }
    const min_res = tryHandshake(&min_dc_init, &secret).?;
    try std.testing.expectEqual(@as(u16, 32768), min_res.dc_id);
    try std.testing.expect(min_res.is_media);

    // generateRelayInit round-trip
    const relay_init = generateRelayInit(res.proto_tag, -2);
    try std.testing.expect(relay_init[0] != 0xEF);
    try std.testing.expect(!isDisallowedInitPrefix(&relay_init));

    // Decrypt relay_init using raw key+iv (no secret)
    var tg_srv_dec = Aes256Ctr.init(relay_init[8..40].*, relay_init[40..56].*);
    var relay_dec: [64]u8 = relay_init;
    tg_srv_dec.xorInPlace(&relay_dec);
    try std.testing.expectEqualSlices(u8, &PROTO_TAG_SECURE, relay_dec[56..60]);
    try std.testing.expectEqual(@as(i16, -2), std.mem.readInt(i16, relay_dec[60..62], .little));

    // CryptoCtx end-to-end bidirectional relay check
    var ctx = CryptoCtx.init(res.dec_prekey_and_iv, secret, relay_init);

    // Client -> Proxy -> Telegram
    const c2t_msg = "hello telegram mtproto payload!";
    var c2t_wire: [c2t_msg.len]u8 = undefined;
    clt_enc_stream.xorCopy(&c2t_wire, c2t_msg);

    var c2t_plain: [c2t_msg.len]u8 = undefined;
    ctx.clt_dec.xorCopy(&c2t_plain, &c2t_wire);
    try std.testing.expectEqualStrings(c2t_msg, &c2t_plain);

    var c2t_tg_wire: [c2t_msg.len]u8 = undefined;
    ctx.tg_enc.xorCopy(&c2t_tg_wire, &c2t_plain);

    var tg_srv_received: [c2t_msg.len]u8 = undefined;
    tg_srv_dec.xorCopy(&tg_srv_received, &c2t_tg_wire);
    try std.testing.expectEqualStrings(c2t_msg, &tg_srv_received);

    // Telegram -> Proxy -> Client
    var rrev: [48]u8 = undefined;
    for (0..48) |i| rrev[i] = relay_init[55 - i];
    var tg_srv_enc = Aes256Ctr.init(rrev[0..32].*, rrev[32..48].*);

    var rev: [48]u8 = undefined;
    for (0..48) |i| rev[i] = clt_init[55 - i];
    const clt_dec_key = sha256PrekeySecret(rev[0..32], &secret);
    var clt_dec_stream = Aes256Ctr.init(clt_dec_key, rev[32..48].*);

    const t2c_msg = "response from telegram dc2!";
    var t2c_wire: [t2c_msg.len]u8 = undefined;
    tg_srv_enc.xorCopy(&t2c_wire, t2c_msg);

    var t2c_plain: [t2c_msg.len]u8 = undefined;
    ctx.tg_dec.xorCopy(&t2c_plain, &t2c_wire);
    try std.testing.expectEqualStrings(t2c_msg, &t2c_plain);

    var t2c_clt_wire: [t2c_msg.len]u8 = undefined;
    ctx.clt_enc.xorCopy(&t2c_clt_wire, &t2c_plain);

    var clt_received: [t2c_msg.len]u8 = undefined;
    clt_dec_stream.xorCopy(&clt_received, &t2c_clt_wire);
    try std.testing.expectEqualStrings(t2c_msg, &clt_received);
}

test "MsgSplitter abridged across arbitrary split boundaries" {
    const alloc = std.testing.allocator;
    var splitter = MsgSplitter.init(PROTO_ABRIDGED_INT);
    defer splitter.deinit(alloc);

    // Packet 1: short (2 words = 8 bytes payload => 9 bytes total)
    var p1_plain: [9]u8 = undefined;
    p1_plain[0] = 2;
    @memset(p1_plain[1..], 0x11);
    var p1_cipher: [9]u8 = undefined;
    @memset(&p1_cipher, 0xA1);

    // Packet 2: long (130 words = 520 bytes payload => 4 + 520 = 524 bytes total)
    var p2_plain: [524]u8 = undefined;
    p2_plain[0] = 0x7f;
    p2_plain[1] = 130;
    p2_plain[2] = 0;
    p2_plain[3] = 0;
    @memset(p2_plain[4..], 0x22);
    var p2_cipher: [524]u8 = undefined;
    @memset(&p2_cipher, 0xB2);

    var stream_plain: [9 + 524]u8 = undefined;
    @memcpy(stream_plain[0..9], &p1_plain);
    @memcpy(stream_plain[9..], &p2_plain);

    var stream_cipher: [9 + 524]u8 = undefined;
    @memcpy(stream_cipher[0..9], &p1_cipher);
    @memcpy(stream_cipher[9..], &p2_cipher);

    var out: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (out.items) |part| alloc.free(part);
        out.deinit(alloc);
    }

    // Feed in fragmented chunks: 4 bytes, 7 bytes (crosses p1/p2 boundary & splits 4-byte hdr!), rest
    try splitter.split(alloc, stream_cipher[0..4], stream_plain[0..4], &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    try splitter.split(alloc, stream_cipher[4..11], stream_plain[4..11], &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqualSlices(u8, &p1_cipher, out.items[0]);

    try splitter.split(alloc, stream_cipher[11..], stream_plain[11..], &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqualSlices(u8, &p2_cipher, out.items[1]);
    try std.testing.expect((try splitter.flush(alloc)) == null);
}

test "MsgSplitter intermediate and padded intermediate across split boundaries + flush" {
    const alloc = std.testing.allocator;
    for ([_]u32{ PROTO_INTERMEDIATE_INT, PROTO_PADDED_INTERMEDIATE_INT }) |proto| {
        var splitter = MsgSplitter.init(proto);
        defer splitter.deinit(alloc);

        var p1_plain: [4 + 12]u8 = undefined;
        std.mem.writeInt(u32, p1_plain[0..4], 12, .little);
        @memset(p1_plain[4..], 0x33);
        var p1_cipher: [16]u8 = undefined;
        @memset(&p1_cipher, 0xC1);

        var p2_plain: [4 + 8]u8 = undefined;
        std.mem.writeInt(u32, p2_plain[0..4], 8 | 0x8000_0000, .little); // quick-ack bit set
        @memset(p2_plain[4..], 0x44);
        var p2_cipher: [12]u8 = undefined;
        @memset(&p2_cipher, 0xD2);

        const tail_plain = [_]u8{ 10, 0, 0, 0, 0x55, 0x55 }; // incomplete trailing frame
        const tail_cipher = [_]u8{ 0xE3, 0xE3, 0xE3, 0xE3, 0xE3, 0xE3 };

        var all_plain: [16 + 12 + 6]u8 = undefined;
        @memcpy(all_plain[0..16], &p1_plain);
        @memcpy(all_plain[16..28], &p2_plain);
        @memcpy(all_plain[28..34], &tail_plain);

        var all_cipher: [16 + 12 + 6]u8 = undefined;
        @memcpy(all_cipher[0..16], &p1_cipher);
        @memcpy(all_cipher[16..28], &p2_cipher);
        @memcpy(all_cipher[28..34], &tail_cipher);

        var out: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (out.items) |part| alloc.free(part);
            out.deinit(alloc);
        }

        // Feed 2 bytes at a time
        var off: usize = 0;
        while (off < all_plain.len) : (off += 2) {
            try splitter.split(alloc, all_cipher[off .. off + 2], all_plain[off .. off + 2], &out);
        }

        try std.testing.expectEqual(@as(usize, 2), out.items.len);
        try std.testing.expectEqualSlices(u8, &p1_cipher, out.items[0]);
        try std.testing.expectEqualSlices(u8, &p2_cipher, out.items[1]);

        const flushed = (try splitter.flush(alloc)).?;
        defer alloc.free(flushed);
        try std.testing.expectEqualSlices(u8, &tail_cipher, flushed);
        try std.testing.expect((try splitter.flush(alloc)) == null);
    }
}

test "MsgSplitter disables cleanly on invalid frame length" {
    const alloc = std.testing.allocator;
    var splitter = MsgSplitter.init(PROTO_INTERMEDIATE_INT);
    defer splitter.deinit(alloc);

    var out: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (out.items) |part| alloc.free(part);
        out.deinit(alloc);
    }

    // 0-length intermediate header triggers fallback passthrough
    const bad_plain = [_]u8{ 0, 0, 0, 0, 1, 2 };
    const bad_cipher = [_]u8{ 0x90, 0x91, 0x92, 0x93, 0x94, 0x95 };
    try splitter.split(alloc, &bad_cipher, &bad_plain, &out);
    try std.testing.expect(splitter.disabled);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expectEqualSlices(u8, &bad_cipher, out.items[0]);

    // Subsequent chunks pass straight through
    const next_plain = [_]u8{ 0x10, 0x20 };
    const next_cipher = [_]u8{ 0xa0, 0xa1 };
    try splitter.split(alloc, &next_cipher, &next_plain, &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    try std.testing.expectEqualSlices(u8, &next_cipher, out.items[1]);
}
