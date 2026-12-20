const std = @import("std");
const Allocator = std.mem.Allocator;

pub const default_digits: u8 = 6;
pub const default_period: u32 = 30;
pub const min_digits: u8 = 1;
pub const max_digits: u8 = 10;

pub const Algorithm = enum {
    sha1,
    sha256,
    sha512,

    pub fn parse(raw: []const u8) error{UnsupportedAlgorithm}!Algorithm {
        if (raw.len == 0 or std.ascii.eqlIgnoreCase(raw, "SHA1") or std.ascii.eqlIgnoreCase(raw, "SHA-1")) {
            return .sha1;
        }
        if (std.ascii.eqlIgnoreCase(raw, "SHA256") or std.ascii.eqlIgnoreCase(raw, "SHA-256")) {
            return .sha256;
        }
        if (std.ascii.eqlIgnoreCase(raw, "SHA512") or std.ascii.eqlIgnoreCase(raw, "SHA-512")) {
            return .sha512;
        }
        return error.UnsupportedAlgorithm;
    }

    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .sha1 => "SHA1",
            .sha256 => "SHA256",
            .sha512 => "SHA512",
        };
    }
};

pub const CodeBuf = struct {
    buf: [max_digits]u8 = undefined,
    len: u8 = 0,

    pub fn slice(self: *const CodeBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Codes = struct {
    prev: CodeBuf,
    curr: CodeBuf,
    next: CodeBuf,
};

pub const Params = struct {
    raw_secret: []const u8,
    algorithm: Algorithm = .sha1,
    digits: u8 = default_digits,
    period: u32 = default_period,
};

pub const TotpError = error{
    InvalidBase32,
    InvalidDigits,
    InvalidPeriod,
    NegativeTimestamp,
    OutOfMemory,
};

/// Decodes a Base32-encoded OTP secret following RFC 4648 with forgiving
/// input handling matching `creachadair/otp`:
/// - ASCII whitespace is ignored
/// - Lowercase letters are accepted
/// - Trailing `=` padding is optional (and extra trailing `=` is tolerated)
/// Caller owns the returned slice and should wipe it with `std.crypto.secureZero`.
pub fn decodeBase32(allocator: Allocator, input: []const u8) error{ InvalidBase32, OutOfMemory }![]u8 {
    // Pass 1: validate characters and count non-whitespace data symbols.
    var data_len: usize = 0;
    var seen_pad = false;
    for (input) |c| {
        if (std.ascii.isWhitespace(c)) continue;
        if (c == '=') {
            seen_pad = true;
            continue;
        }
        if (seen_pad) return error.InvalidBase32;
        if (base32Value(c) == null) return error.InvalidBase32;
        data_len += 1;
    }

    if (data_len == 0) return error.InvalidBase32;

    // Impossible trailing symbol counts in RFC 4648 Base32 (not enough bits for a whole byte).
    switch (data_len % 8) {
        1, 3, 6 => return error.InvalidBase32,
        else => {},
    }

    const out_len = (data_len * 5) / 8;
    const out = try allocator.alloc(u8, out_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }

    var out_idx: usize = 0;
    var bit_buf: u32 = 0;
    var bits_in_buf: u5 = 0;

    for (input) |c| {
        if (std.ascii.isWhitespace(c) or c == '=') continue;
        const val = base32Value(c).?;
        bit_buf = (bit_buf << 5) | @as(u32, val);
        bits_in_buf += 5;
        if (bits_in_buf >= 8) {
            bits_in_buf -= 8;
            out[out_idx] = @truncate(bit_buf >> bits_in_buf);
            out_idx += 1;
        }
    }

    // Clear stack registers/locals as best effort.
    bit_buf = 0;
    return out;
}

fn base32Value(c: u8) ?u5 {
    return switch (c) {
        'A'...'Z' => @intCast(c - 'A'),
        'a'...'z' => @intCast(c - 'a'),
        '2'...'7' => @intCast(c - '2' + 26),
        else => null,
    };
}

/// Computes an HOTP code per RFC 4226 for a raw decoded key and counter.
pub fn hotp(key: []const u8, counter: u64, algorithm: Algorithm, digits: u8) error{InvalidDigits}!CodeBuf {
    if (digits < min_digits or digits > max_digits) return error.InvalidDigits;

    var ctr_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &ctr_bytes, counter, .big);

    const truncated: u32 = switch (algorithm) {
        .sha1 => hmacTruncate(std.crypto.auth.hmac.HmacSha1, key, &ctr_bytes),
        .sha256 => hmacTruncate(std.crypto.auth.hmac.sha2.HmacSha256, key, &ctr_bytes),
        .sha512 => hmacTruncate(std.crypto.auth.hmac.sha2.HmacSha512, key, &ctr_bytes),
    };

    return formatCode(truncated, digits);
}

fn hmacTruncate(comptime Hmac: type, key: []const u8, msg: []const u8) u32 {
    var mac: [Hmac.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    Hmac.create(&mac, msg, key);
    return dynamicTruncate(&mac);
}

/// Dynamic truncation per RFC 4226 §5.3 (and RFC 6238 §4).
fn dynamicTruncate(digest: []const u8) u32 {
    const offset: usize = digest[digest.len - 1] & 0x0f;
    const raw = std.mem.readInt(u32, digest[offset..][0..4], .big);
    return raw & 0x7fffffff;
}

fn formatCode(code: u32, digits: u8) CodeBuf {
    var result: CodeBuf = .{ .len = digits };
    var val: u32 = code;
    var i: usize = digits;
    while (i > 0) {
        i -= 1;
        result.buf[i] = @intCast('0' + (val % 10));
        val /= 10;
    }
    return result;
}

/// Returns the previous, current, and next TOTP codes for a given time step.
pub fn codesAtTimeStep(allocator: Allocator, params: Params, time_step: u64) TotpError!Codes {
    const digits = if (params.digits == 0) default_digits else params.digits;
    if (digits < min_digits or digits > max_digits) return error.InvalidDigits;

    const key = try decodeBase32(allocator, params.raw_secret);
    defer {
        std.crypto.secureZero(u8, key);
        allocator.free(key);
    }

    return .{
        .prev = try hotp(key, time_step -| 1, params.algorithm, digits),
        .curr = try hotp(key, time_step, params.algorithm, digits),
        .next = try hotp(key, time_step + 1, params.algorithm, digits),
    };
}

/// Returns the previous, current, and next TOTP codes for a given Unix timestamp (seconds).
pub fn codesAtUnixTime(allocator: Allocator, params: Params, unix_secs: i64) TotpError!Codes {
    const period = if (params.period == 0) default_period else params.period;
    if (unix_secs < 0) return error.NegativeTimestamp;

    const step: u64 = @as(u64, @intCast(unix_secs)) / @as(u64, period);
    return codesAtTimeStep(allocator, params, step);
}

test "gauth reference vector" {
    const allocator = std.testing.allocator;
    const codes = try codesAtTimeStep(allocator, .{ .raw_secret = "ABCDEFGH" }, 51790421);
    try std.testing.expectEqualStrings("305441", codes.curr.slice());
}

test "RFC 4226 Appendix D HOTP test vectors" {
    const secret = "12345678901234567890";
    const expected = [_][]const u8{
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489",
    };
    for (expected, 0..) |want, counter| {
        const got = try hotp(secret, counter, .sha1, 6);
        try std.testing.expectEqualStrings(want, got.slice());
    }
}

test "RFC 6238 Appendix B TOTP test vectors" {
    const sha1_key = "12345678901234567890";
    const sha256_key = "12345678901234567890123456789012";
    const sha512_key = "1234567890123456789012345678901234567890123456789012345678901234";

    const Vector = struct {
        time: u64,
        sha1: []const u8,
        sha256: []const u8,
        sha512: []const u8,
    };

    const vectors = [_]Vector{
        .{ .time = 59, .sha1 = "94287082", .sha256 = "46119246", .sha512 = "90693936" },
        .{ .time = 1111111109, .sha1 = "07081804", .sha256 = "68084774", .sha512 = "25091201" },
        .{ .time = 1111111111, .sha1 = "14050471", .sha256 = "67062674", .sha512 = "99943326" },
        .{ .time = 1234567890, .sha1 = "89005924", .sha256 = "91819424", .sha512 = "93441116" },
        .{ .time = 2000000000, .sha1 = "69279037", .sha256 = "90698825", .sha512 = "38618901" },
        .{ .time = 20000000000, .sha1 = "65353130", .sha256 = "77737706", .sha512 = "47863826" },
    };

    for (vectors) |v| {
        const step = v.time / 30;
        const c1 = try hotp(sha1_key, step, .sha1, 8);
        const c256 = try hotp(sha256_key, step, .sha256, 8);
        const c512 = try hotp(sha512_key, step, .sha512, 8);
        try std.testing.expectEqualStrings(v.sha1, c1.slice());
        try std.testing.expectEqualStrings(v.sha256, c256.slice());
        try std.testing.expectEqualStrings(v.sha512, c512.slice());
    }
}

test "decodeBase32 forgiving inputs and errors" {
    const allocator = std.testing.allocator;

    // Lowercase, spaces, missing padding
    {
        const dec = try decodeBase32(allocator, "jbsw y3dp ehpk 3pxp");
        defer allocator.free(dec);
        try std.testing.expectEqualStrings("Hello!\xde\xad\xbe\xef", dec);
    }

    // Extra trailing padding as seen in gauth/testdata/plaintext.csv
    {
        const dec1 = try decodeBase32(allocator, "AAAQEAYEAUDAOCAJ");
        defer allocator.free(dec1);
        const dec2 = try decodeBase32(allocator, "AAAQEAYEAUDAOCAJ======");
        defer allocator.free(dec2);
        try std.testing.expectEqualSlices(u8, dec1, dec2);
    }

    // Invalid inputs
    try std.testing.expectError(error.InvalidBase32, decodeBase32(allocator, ""));
    try std.testing.expectError(error.InvalidBase32, decodeBase32(allocator, "   "));
    try std.testing.expectError(error.InvalidBase32, decodeBase32(allocator, "blargh!"));
    try std.testing.expectError(error.InvalidBase32, decodeBase32(allocator, "A"));
    try std.testing.expectError(error.InvalidBase32, decodeBase32(allocator, "AA=AA"));
}
