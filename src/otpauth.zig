const std = @import("std");
const Allocator = std.mem.Allocator;
const totp = @import("totp.zig");
const crypto = @import("crypto.zig");

pub const ParseError = error{
    InvalidScheme,
    InvalidTypeOrLabel,
    UnsupportedType,
    InvalidPercentEncoding,
    InvalidControlChar,
    EmptyIssuer,
    EmptyAccount,
    MissingSecret,
    UnsupportedAlgorithm,
    InvalidDigits,
    InvalidPeriod,
    InvalidCounter,
    OutOfMemory,
};

/// Returns true if `s` contains any ASCII control character (0x00..0x1F or 0x7F).
pub fn hasControlChars(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

pub const ParsedUri = struct {
    issuer: ?[]u8 = null,
    account: []u8,
    raw_secret: []u8,
    algorithm: totp.Algorithm = .sha1,
    digits: u8 = totp.default_digits,
    period: u32 = totp.default_period,
    counter: ?u64 = null,

    pub fn deinit(self: *ParsedUri, allocator: Allocator) void {
        if (self.issuer) |iss| allocator.free(iss);
        allocator.free(self.account);
        std.crypto.secureZero(u8, self.raw_secret);
        allocator.free(self.raw_secret);
        self.* = undefined;
    }
};

pub const FormatParams = struct {
    issuer: ?[]const u8 = null,
    account: ?[]const u8 = null,
    raw_secret: []const u8,
    algorithm: totp.Algorithm = .sha1,
    digits: u8 = totp.default_digits,
    period: u32 = totp.default_period,
};

/// Parses an `otpauth://totp/...` URI per the Google Authenticator Key URI Format.
/// Unknown provider query parameters (e.g. `image`, `color`, `encoder`) are ignored.
pub fn parseUrl(allocator: Allocator, input: []const u8) ParseError!ParsedUri {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    if (hasControlChars(trimmed)) return error.InvalidControlChar;
    const scheme_prefix = "otpauth://";
    if (!std.mem.startsWith(u8, trimmed, scheme_prefix)) {
        return error.InvalidScheme;
    }

    const after_scheme = trimmed[scheme_prefix.len..];
    var type_label: []const u8 = after_scheme;
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, after_scheme, '?')) |q_idx| {
        type_label = after_scheme[0..q_idx];
        query = after_scheme[q_idx + 1 ..];
    }

    const slash_idx = std.mem.indexOfScalar(u8, type_label, '/') orelse return error.InvalidTypeOrLabel;
    const otp_type = type_label[0..slash_idx];
    const encoded_label = type_label[slash_idx + 1 ..];
    if (otp_type.len == 0 or encoded_label.len == 0) return error.InvalidTypeOrLabel;

    if (!std.ascii.eqlIgnoreCase(otp_type, "totp")) {
        return error.UnsupportedType;
    }

    const decoded_label = try percentDecodeAlloc(allocator, encoded_label, false);
    defer allocator.free(decoded_label);

    var issuer: ?[]u8 = null;
    errdefer if (issuer) |iss| allocator.free(iss);

    const account: []u8 = blk: {
        if (std.mem.indexOfScalar(u8, decoded_label, ':')) |colon_idx| {
            const iss_part = std.mem.trim(u8, decoded_label[0..colon_idx], " \t");
            const acc_part = std.mem.trim(u8, decoded_label[colon_idx + 1 ..], " \t");
            if (iss_part.len == 0) return error.EmptyIssuer;
            if (acc_part.len == 0) return error.EmptyAccount;
            if (hasControlChars(iss_part) or hasControlChars(acc_part)) return error.InvalidControlChar;
            issuer = try allocator.dupe(u8, iss_part);
            break :blk try allocator.dupe(u8, acc_part);
        } else {
            const acc_part = std.mem.trim(u8, decoded_label, " \t");
            if (acc_part.len == 0) return error.EmptyAccount;
            if (hasControlChars(acc_part)) return error.InvalidControlChar;
            break :blk try allocator.dupe(u8, acc_part);
        }
    };
    errdefer allocator.free(account);

    var raw_secret: ?[]u8 = null;
    errdefer if (raw_secret) |s| {
        std.crypto.secureZero(u8, s);
        allocator.free(s);
    };

    var algorithm: totp.Algorithm = .sha1;
    var digits: u8 = totp.default_digits;
    var period: u32 = totp.default_period;
    var counter: ?u64 = null;

    if (query.len > 0) {
        var param_it = std.mem.splitScalar(u8, query, '&');
        while (param_it.next()) |param| {
            if (param.len == 0) continue;
            var key: []const u8 = param;
            var raw_val: []const u8 = "";
            if (std.mem.indexOfScalar(u8, param, '=')) |eq_idx| {
                key = param[0..eq_idx];
                raw_val = param[eq_idx + 1 ..];
            }

            if (std.mem.eql(u8, key, "secret")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                if (raw_secret) |old| {
                    std.crypto.secureZero(u8, old);
                    allocator.free(old);
                }
                raw_secret = decoded;
            } else if (std.mem.eql(u8, key, "issuer")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                defer allocator.free(decoded);
                const iss_trim = std.mem.trim(u8, decoded, " \t");
                if (iss_trim.len > 0) {
                    if (hasControlChars(iss_trim)) return error.InvalidControlChar;
                    const dup = try allocator.dupe(u8, iss_trim);
                    if (issuer) |old| allocator.free(old);
                    issuer = dup;
                }
            } else if (std.mem.eql(u8, key, "algorithm")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                defer allocator.free(decoded);
                algorithm = try totp.Algorithm.parse(decoded);
            } else if (std.mem.eql(u8, key, "digits")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                defer allocator.free(decoded);
                const parsed = std.fmt.parseInt(u8, decoded, 10) catch return error.InvalidDigits;
                if (parsed < totp.min_digits or parsed > totp.max_digits) return error.InvalidDigits;
                digits = parsed;
            } else if (std.mem.eql(u8, key, "period")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                defer allocator.free(decoded);
                const parsed = std.fmt.parseInt(u32, decoded, 10) catch return error.InvalidPeriod;
                if (parsed == 0) return error.InvalidPeriod;
                period = parsed;
            } else if (std.mem.eql(u8, key, "counter")) {
                const decoded = try percentDecodeAlloc(allocator, raw_val, true);
                defer allocator.free(decoded);
                counter = std.fmt.parseInt(u64, decoded, 10) catch return error.InvalidCounter;
            } else {
                // Unknown provider-specific parameters (e.g. image, color, encoder) are ignored.
            }
        }
    }

    const secret = raw_secret orelse return error.MissingSecret;
    if (std.mem.trim(u8, secret, " \t\r\n").len == 0) return error.MissingSecret;

    return .{
        .issuer = issuer,
        .account = account,
        .raw_secret = secret,
        .algorithm = algorithm,
        .digits = digits,
        .period = period,
        .counter = counter,
    };
}

/// Formats a canonical `otpauth://totp/...` URI for exporting structured entries.
/// Caller owns the returned slice and should wipe it with `std.crypto.secureZero`.
pub fn formatUrl(allocator: Allocator, params: FormatParams) Allocator.Error![]u8 {
    var zeroing = crypto.ZeroingAllocator.init(allocator);
    const zalloc = zeroing.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(zalloc);

    try out.appendSlice(zalloc, "otpauth://totp/");

    if (params.issuer) |iss| {
        try appendPercentEncoded(&out, zalloc, iss);
        if (params.account) |acc| {
            try out.append(zalloc, ':');
            try appendPercentEncoded(&out, zalloc, acc);
        }
    } else if (params.account) |acc| {
        try appendPercentEncoded(&out, zalloc, acc);
    }

    try out.appendSlice(zalloc, "?secret=");
    for (params.raw_secret) |c| {
        if (std.ascii.isWhitespace(c) or c == '=') continue;
        try out.append(zalloc, std.ascii.toUpper(c));
    }

    if (params.issuer) |iss| {
        try out.appendSlice(zalloc, "&issuer=");
        try appendPercentEncoded(&out, zalloc, iss);
    }

    if (params.algorithm != .sha1) {
        try out.appendSlice(zalloc, "&algorithm=");
        try out.appendSlice(zalloc, params.algorithm.name());
    }

    if (params.digits != totp.default_digits and params.digits != 0) {
        try appendDecimalParam(&out, zalloc, "&digits=", params.digits);
    }

    if (params.period != totp.default_period and params.period != 0) {
        try appendDecimalParam(&out, zalloc, "&period=", params.period);
    }

    return out.toOwnedSlice(zalloc);
}

fn appendDecimalParam(out: *std.ArrayList(u8), allocator: Allocator, prefix: []const u8, value: anytype) Allocator.Error!void {
    try out.appendSlice(allocator, prefix);
    var num_buf: [16]u8 = undefined;
    const num_str = std.fmt.bufPrint(&num_buf, "{d}", .{value}) catch unreachable;
    try out.appendSlice(allocator, num_str);
}

fn percentDecodeAlloc(allocator: Allocator, input: []const u8, plus_as_space: bool) error{ InvalidPercentEncoding, OutOfMemory }![]u8 {
    var zeroing = crypto.ZeroingAllocator.init(allocator);
    const zalloc = zeroing.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(zalloc);

    var i: usize = 0;
    while (i < input.len) {
        const c = input[i];
        if (c == '%') {
            if (i + 2 >= input.len) return error.InvalidPercentEncoding;
            const hi = hexDigit(input[i + 1]) orelse return error.InvalidPercentEncoding;
            const lo = hexDigit(input[i + 2]) orelse return error.InvalidPercentEncoding;
            try out.append(zalloc, (@as(u8, hi) << 4) | @as(u8, lo));
            i += 3;
        } else if (plus_as_space and c == '+') {
            try out.append(zalloc, ' ');
            i += 1;
        } else {
            try out.append(zalloc, c);
            i += 1;
        }
    }

    return out.toOwnedSlice(zalloc);
}

fn hexDigit(c: u8) ?u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => null,
    };
}

fn appendPercentEncoded(out: *std.ArrayList(u8), allocator: Allocator, input: []const u8) Allocator.Error!void {
    const hex = "0123456789ABCDEF";
    for (input) |c| {
        if (isUnreserved(c)) {
            try out.append(allocator, c);
        } else {
            try out.appendSlice(allocator, &.{ '%', hex[c >> 4], hex[c & 0x0f] });
        }
    }
}

fn isUnreserved(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
}

test "parseUrl full URI with unknown provider params" {
    const allocator = std.testing.allocator;
    var parsed = try parseUrl(
        allocator,
        "otpauth://totp/Example%20Org:alice%40google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example+Org&algorithm=SHA512&digits=8&period=60&image=https://example.com/icon.png&color=blue",
    );
    defer parsed.deinit(allocator);

    try std.testing.expectEqualStrings("Example Org", parsed.issuer.?);
    try std.testing.expectEqualStrings("alice@google.com", parsed.account);
    try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", parsed.raw_secret);
    try std.testing.expectEqual(totp.Algorithm.sha512, parsed.algorithm);
    try std.testing.expectEqual(@as(u8, 8), parsed.digits);
    try std.testing.expectEqual(@as(u32, 60), parsed.period);
}

test "parseUrl issuer parameter overrides label issuer" {
    const allocator = std.testing.allocator;
    var parsed = try parseUrl(
        allocator,
        "otpauth://totp/OldIssuer:user@example.com?secret=ABCDEFGH&issuer=NewIssuer",
    );
    defer parsed.deinit(allocator);

    try std.testing.expectEqualStrings("NewIssuer", parsed.issuer.?);
    try std.testing.expectEqualStrings("user@example.com", parsed.account);
    try std.testing.expectEqual(totp.Algorithm.sha1, parsed.algorithm);
    try std.testing.expectEqual(@as(u8, 6), parsed.digits);
    try std.testing.expectEqual(@as(u32, 30), parsed.period);
}

test "parseUrl validation errors" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidScheme, parseUrl(allocator, "https://totp/foo?secret=ABCDEFGH"));
    try std.testing.expectError(error.UnsupportedType, parseUrl(allocator, "otpauth://hotp/foo?secret=ABCDEFGH&counter=1"));
    try std.testing.expectError(error.MissingSecret, parseUrl(allocator, "otpauth://totp/Example:alice"));
    try std.testing.expectError(error.EmptyIssuer, parseUrl(allocator, "otpauth://totp/:alice?secret=ABCDEFGH"));
    try std.testing.expectError(error.EmptyAccount, parseUrl(allocator, "otpauth://totp/Example:?secret=ABCDEFGH"));
    try std.testing.expectError(error.InvalidDigits, parseUrl(allocator, "otpauth://totp/a?secret=ABCDEFGH&digits=0"));
    try std.testing.expectError(error.InvalidPeriod, parseUrl(allocator, "otpauth://totp/a?secret=ABCDEFGH&period=0"));
    try std.testing.expectError(error.UnsupportedAlgorithm, parseUrl(allocator, "otpauth://totp/a?secret=ABCDEFGH&algorithm=MD5"));
    try std.testing.expectError(error.InvalidControlChar, parseUrl(allocator, "otpauth://totp/Foo%0ABar:alice?secret=ABCDEFGH"));
    try std.testing.expectError(error.InvalidControlChar, parseUrl(allocator, "otpauth://totp/Foo:alice%1B[31m?secret=ABCDEFGH"));
    try std.testing.expectError(error.InvalidControlChar, parseUrl(allocator, "otpauth://totp/Foo:alice?secret=ABCDEFGH&issuer=Evil%09Desc"));
    try std.testing.expectError(error.InvalidControlChar, parseUrl(allocator, "otpauth://totp/Foo:alice?secret=ABCDEFGH&image=bad\x1b[31m"));
    try std.testing.expectError(error.InvalidControlChar, parseUrl(allocator, "otpauth://totp/Foo:alice?secret=ABCDEFGH&image=line1\nline2"));
}

test "formatUrl canonical and issuer-only round-trip" {
    const allocator = std.testing.allocator;

    {
        const uri = try formatUrl(allocator, .{
            .issuer = "My Org",
            .account = "alice@example.com",
            .raw_secret = "jbsw y3dp ehpk 3pxp====",
            .algorithm = .sha256,
            .digits = 8,
            .period = 60,
        });
        defer allocator.free(uri);
        try std.testing.expectEqualStrings(
            "otpauth://totp/My%20Org:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=My%20Org&algorithm=SHA256&digits=8&period=60",
            uri,
        );

        var reparsed = try parseUrl(allocator, uri);
        defer reparsed.deinit(allocator);
        try std.testing.expectEqualStrings("My Org", reparsed.issuer.?);
        try std.testing.expectEqualStrings("alice@example.com", reparsed.account);
        try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", reparsed.raw_secret);
        try std.testing.expectEqual(totp.Algorithm.sha256, reparsed.algorithm);
        try std.testing.expectEqual(@as(u8, 8), reparsed.digits);
        try std.testing.expectEqual(@as(u32, 60), reparsed.period);
    }

    // Issuer-only structured entry
    {
        const uri = try formatUrl(allocator, .{
            .issuer = "Cloudflare",
            .raw_secret = "AEBAGBAFAYDQQCIK",
        });
        defer allocator.free(uri);
        try std.testing.expectEqualStrings(
            "otpauth://totp/Cloudflare?secret=AEBAGBAFAYDQQCIK&issuer=Cloudflare",
            uri,
        );
    }
}
