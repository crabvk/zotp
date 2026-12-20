const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const totp = @import("totp.zig");
const otpauth = @import("otpauth.zig");
const crypto = @import("crypto.zig");

pub const max_file_size: usize = 10 * 1024 * 1024;

pub const EntrySource = enum {
    uri_string,
    uri_object,
    structured,
};

pub const Account = struct {
    source: EntrySource,
    original_uri: ?[]u8 = null,
    alias: ?[]u8 = null,
    issuer: ?[]u8 = null,
    account: ?[]u8 = null,
    raw_secret: []u8,
    algorithm: totp.Algorithm = .sha1,
    digits: u8 = totp.default_digits,
    period: u32 = totp.default_period,

    pub fn deinit(self: *Account, allocator: Allocator) void {
        if (self.original_uri) |u| {
            std.crypto.secureZero(u8, u);
            allocator.free(u);
        }
        if (self.alias) |a| allocator.free(a);
        if (self.issuer) |i| allocator.free(i);
        if (self.account) |a| allocator.free(a);
        std.crypto.secureZero(u8, self.raw_secret);
        allocator.free(self.raw_secret);
        self.* = undefined;
    }

    /// Formats the user-visible label without losing issuer/account info:
    ///   alias -> issuer:account -> issuer -> account
    pub fn displayLabel(self: *const Account, allocator: Allocator) Allocator.Error![]u8 {
        if (self.alias) |a| return allocator.dupe(u8, a);
        if (self.issuer) |iss| {
            if (self.account) |acc| {
                return std.fmt.allocPrint(allocator, "{s}:{s}", .{ iss, acc });
            }
            return allocator.dupe(u8, iss);
        }
        if (self.account) |acc| return allocator.dupe(u8, acc);
        return allocator.dupe(u8, "");
    }

    pub fn totpParams(self: *const Account) totp.Params {
        return .{
            .raw_secret = self.raw_secret,
            .algorithm = self.algorithm,
            .digits = self.digits,
            .period = self.period,
        };
    }

    /// Returns the preserved original URI if present, otherwise builds a canonical `otpauth://` URI.
    /// Caller owns the returned slice and must wipe it with `std.crypto.secureZero`.
    pub fn exportUri(self: *const Account, allocator: Allocator) Allocator.Error![]u8 {
        if (self.original_uri) |u| {
            return allocator.dupe(u8, u);
        }
        return otpauth.formatUrl(allocator, .{
            .issuer = self.issuer,
            .account = self.account,
            .raw_secret = self.raw_secret,
            .algorithm = self.algorithm,
            .digits = self.digits,
            .period = self.period,
        });
    }
};

pub const AccountStore = struct {
    accounts: std.ArrayList(Account) = .empty,
    is_encrypted: bool = false,
    passphrase: ?[]u8 = null,

    pub fn deinit(self: *AccountStore, allocator: Allocator) void {
        for (self.accounts.items) |*acc| {
            acc.deinit(allocator);
        }
        self.accounts.deinit(allocator);
        if (self.passphrase) |p| {
            std.crypto.secureZero(u8, p);
            allocator.free(p);
        }
        self.* = undefined;
    }

    /// Validates an `otpauth://` URI (parsing + Base32/TOTP check) and appends it verbatim.
    pub fn addFromUri(self: *AccountStore, allocator: Allocator, raw_uri: []const u8) !*const Account {
        var entry = try accountFromUri(allocator, .uri_string, raw_uri, null);
        errdefer entry.deinit(allocator);

        // Validate Base32 secret before storing.
        _ = try totp.codesAtTimeStep(allocator, entry.totpParams(), 1);

        try self.accounts.append(allocator, entry);
        return &self.accounts.items[self.accounts.items.len - 1];
    }

    /// Validates a required issuer + Base32 secret and appends it as a structured object.
    pub fn addIssuerSecret(
        self: *AccountStore,
        allocator: Allocator,
        issuer_raw: []const u8,
        secret_raw: []const u8,
    ) !*const Account {
        const issuer = std.mem.trim(u8, issuer_raw, " \t\r\n");
        const secret = std.mem.trim(u8, secret_raw, " \t\r\n");
        if (issuer.len == 0) return error.MissingIssuer;
        if (otpauth.hasControlChars(issuer)) return error.InvalidControlChar;
        if (secret.len == 0) return error.MissingSecret;

        // Validate Base32 secret before storing.
        _ = try totp.codesAtTimeStep(allocator, .{ .raw_secret = secret }, 1);

        const iss_dup = try allocator.dupe(u8, issuer);
        errdefer allocator.free(iss_dup);

        const sec_dup = try allocator.dupe(u8, secret);
        errdefer {
            std.crypto.secureZero(u8, sec_dup);
            allocator.free(sec_dup);
        }

        try self.accounts.append(allocator, .{
            .source = .structured,
            .issuer = iss_dup,
            .raw_secret = sec_dup,
        });
        return &self.accounts.items[self.accounts.items.len - 1];
    }

    pub fn removeAt(self: *AccountStore, allocator: Allocator, index: usize) void {
        var removed = self.accounts.orderedRemove(index);
        removed.deinit(allocator);
    }
};

pub const ParseJsonError = error{
    InvalidJson,
    RootMustBeArray,
    InvalidEntryType,
    InvalidFieldType,
    MissingIssuer,
    MissingSecret,
    InvalidDigits,
    InvalidPeriod,
    UnsupportedAlgorithm,
    OutOfMemory,
} || otpauth.ParseError;

pub const ParseDiagnostic = struct {
    entry_index: ?usize = null,
};

fn getNonEmptyEnv(environ_map: *const std.process.Environ.Map, key: []const u8) ?[]const u8 {
    const val = environ_map.get(key) orelse return null;
    return if (val.len > 0) val else null;
}

/// Resolves the `accounts.json` path:
///   $ZOTP_ACCOUNTS -> $XDG_CONFIG_HOME/zotp/accounts.json -> ~/.config/zotp/accounts.json
///   (Windows fallback: %APPDATA%\zotp\accounts.json -> %USERPROFILE%\.config\zotp\accounts.json)
pub fn resolveAccountsPath(allocator: Allocator, environ_map: *const std.process.Environ.Map) ![]u8 {
    if (getNonEmptyEnv(environ_map, "ZOTP_ACCOUNTS")) |p| {
        return allocator.dupe(u8, p);
    }
    if (getNonEmptyEnv(environ_map, "XDG_CONFIG_HOME")) |xdg| {
        return std.fs.path.join(allocator, &.{ xdg, "zotp", "accounts.json" });
    }
    if (builtin.os.tag == .windows) {
        if (getNonEmptyEnv(environ_map, "APPDATA")) |appdata| {
            return std.fs.path.join(allocator, &.{ appdata, "zotp", "accounts.json" });
        }
        if (getNonEmptyEnv(environ_map, "USERPROFILE")) |profile| {
            return std.fs.path.join(allocator, &.{ profile, ".config", "zotp", "accounts.json" });
        }
        return error.HomeDirNotFound;
    }
    if (getNonEmptyEnv(environ_map, "HOME")) |home| {
        return std.fs.path.join(allocator, &.{ home, ".config", "zotp", "accounts.json" });
    }
    return error.HomeDirNotFound;
}

/// Parses `accounts.json` content into an `AccountStore`.
pub fn parseAccountsJson(
    allocator: Allocator,
    json_bytes: []const u8,
    diag: ?*ParseDiagnostic,
) ParseJsonError!AccountStore {
    var zeroing = crypto.ZeroingAllocator.init(allocator);
    var parsed = std.json.parseFromSlice(std.json.Value, zeroing.allocator(), json_bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    defer parsed.deinit();

    const arr = switch (parsed.value) {
        .array => |a| a,
        else => return error.RootMustBeArray,
    };

    var store: AccountStore = .{};
    errdefer store.deinit(allocator);
    try store.accounts.ensureUnusedCapacity(allocator, arr.items.len);

    for (arr.items, 0..) |item, idx| {
        if (diag) |d| d.entry_index = idx;
        var entry = try parseJsonEntry(allocator, item);
        errdefer entry.deinit(allocator);
        store.accounts.appendAssumeCapacity(entry);
    }

    if (diag) |d| d.entry_index = null;
    return store;
}

fn accountFromUri(
    allocator: Allocator,
    source: EntrySource,
    raw_uri: []const u8,
    alias: ?[]u8,
) otpauth.ParseError!Account {
    const trimmed = std.mem.trim(u8, raw_uri, " \t\r\n");
    var parsed = try otpauth.parseUrl(allocator, trimmed);
    errdefer parsed.deinit(allocator);

    const orig_uri = try allocator.dupe(u8, trimmed);
    errdefer {
        std.crypto.secureZero(u8, orig_uri);
        allocator.free(orig_uri);
    }

    const entry = Account{
        .source = source,
        .original_uri = orig_uri,
        .alias = alias,
        .issuer = parsed.issuer,
        .account = parsed.account,
        .raw_secret = parsed.raw_secret,
        .algorithm = parsed.algorithm,
        .digits = parsed.digits,
        .period = parsed.period,
    };
    parsed = undefined;
    return entry;
}

fn parseJsonEntry(allocator: Allocator, item: std.json.Value) ParseJsonError!Account {
    switch (item) {
        .string => |s| return accountFromUri(allocator, .uri_string, s, null),
        .object => |obj| {
            if (obj.get("uri")) |uri_val| {
                const uri_str = switch (uri_val) {
                    .string => |s| s,
                    else => return error.InvalidFieldType,
                };
                const alias_dup = try dupeOptionalTrimmedField(allocator, obj, "alias");
                errdefer if (alias_dup) |a| allocator.free(a);
                return accountFromUri(allocator, .uri_object, uri_str, alias_dup);
            }

            // Structured object: requires `issuer` and `secret`.
            const issuer_raw = try getOptionalStringField(obj, "issuer") orelse return error.MissingIssuer;
            const issuer_trim = std.mem.trim(u8, issuer_raw, " \t\r\n");
            if (issuer_trim.len == 0) return error.MissingIssuer;
            if (otpauth.hasControlChars(issuer_trim)) return error.InvalidControlChar;

            const secret_raw = try getOptionalStringField(obj, "secret") orelse return error.MissingSecret;
            const secret_trim = std.mem.trim(u8, secret_raw, " \t\r\n");
            if (secret_trim.len == 0) return error.MissingSecret;

            const alg_opt = try getOptionalStringField(obj, "algorithm");
            const algorithm = if (alg_opt) |a| try totp.Algorithm.parse(a) else totp.Algorithm.sha1;

            var digits: u8 = totp.default_digits;
            if (obj.get("digits")) |d_val| {
                switch (d_val) {
                    .null => {},
                    .integer => |n| {
                        if (n < totp.min_digits or n > totp.max_digits) return error.InvalidDigits;
                        digits = @intCast(n);
                    },
                    else => return error.InvalidFieldType,
                }
            }

            var period: u32 = totp.default_period;
            if (obj.get("period")) |p_val| {
                switch (p_val) {
                    .null => {},
                    .integer => |n| {
                        if (n <= 0 or n > std.math.maxInt(u32)) return error.InvalidPeriod;
                        period = @intCast(n);
                    },
                    else => return error.InvalidFieldType,
                }
            }

            const iss_dup = try allocator.dupe(u8, issuer_trim);
            errdefer allocator.free(iss_dup);

            const sec_dup = try allocator.dupe(u8, secret_trim);
            errdefer {
                std.crypto.secureZero(u8, sec_dup);
                allocator.free(sec_dup);
            }

            const acc_dup = try dupeOptionalTrimmedField(allocator, obj, "account");
            errdefer if (acc_dup) |a| allocator.free(a);

            const alias_dup = try dupeOptionalTrimmedField(allocator, obj, "alias");
            errdefer if (alias_dup) |a| allocator.free(a);

            return .{
                .source = .structured,
                .alias = alias_dup,
                .issuer = iss_dup,
                .account = acc_dup,
                .raw_secret = sec_dup,
                .algorithm = algorithm,
                .digits = digits,
                .period = period,
            };
        },
        else => return error.InvalidEntryType,
    }
}

fn getOptionalStringField(obj: std.json.ObjectMap, key: []const u8) error{InvalidFieldType}!?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .null => null,
        .string => |s| s,
        else => error.InvalidFieldType,
    };
}

fn dupeOptionalTrimmedField(
    allocator: Allocator,
    obj: std.json.ObjectMap,
    key: []const u8,
) error{ InvalidFieldType, InvalidControlChar, OutOfMemory }!?[]u8 {
    const raw = try getOptionalStringField(obj, key) orelse return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;
    if (otpauth.hasControlChars(trimmed)) return error.InvalidControlChar;
    return try allocator.dupe(u8, trimmed);
}

fn writeJsonField(jw: *std.json.Stringify, key: []const u8, value: anytype) Allocator.Error!void {
    jw.objectField(key) catch return error.OutOfMemory;
    jw.write(value) catch return error.OutOfMemory;
}

/// Serializes `accounts` to pretty-printed 2-space indented JSON, preserving each entry's
/// original `EntrySource` representation.
/// Caller owns the returned slice and must wipe it with `std.crypto.secureZero`.
pub fn serializeAccountsJson(allocator: Allocator, accounts: []const Account) Allocator.Error![]u8 {
    var zeroing = crypto.ZeroingAllocator.init(allocator);
    var aw: Io.Writer.Allocating = .init(zeroing.allocator());
    errdefer aw.deinit();

    var jw: std.json.Stringify = .{
        .writer = &aw.writer,
        .options = .{ .whitespace = .indent_2 },
    };

    jw.beginArray() catch return error.OutOfMemory;
    for (accounts) |acc| {
        switch (acc.source) {
            .uri_string => {
                jw.write(acc.original_uri.?) catch return error.OutOfMemory;
            },
            .uri_object => {
                jw.beginObject() catch return error.OutOfMemory;
                try writeJsonField(&jw, "uri", acc.original_uri.?);
                if (acc.alias) |a| try writeJsonField(&jw, "alias", a);
                jw.endObject() catch return error.OutOfMemory;
            },
            .structured => {
                jw.beginObject() catch return error.OutOfMemory;
                if (acc.issuer) |iss| try writeJsonField(&jw, "issuer", iss);
                if (acc.account) |a| try writeJsonField(&jw, "account", a);
                if (acc.alias) |a| try writeJsonField(&jw, "alias", a);
                try writeJsonField(&jw, "secret", acc.raw_secret);
                if (acc.algorithm != .sha1) try writeJsonField(&jw, "algorithm", acc.algorithm.name());
                if (acc.digits != totp.default_digits) try writeJsonField(&jw, "digits", acc.digits);
                if (acc.period != totp.default_period) try writeJsonField(&jw, "period", acc.period);
                jw.endObject() catch return error.OutOfMemory;
            },
        }
    }
    jw.endArray() catch return error.OutOfMemory;
    aw.writer.writeByte('\n') catch return error.OutOfMemory;

    return aw.toOwnedSlice();
}

/// Loads `accounts.json` from `path`, prompting once for a passphrase if encrypted.
pub fn loadAccountsFile(
    allocator: Allocator,
    io: Io,
    path: []const u8,
    password_ctx: anytype,
    comptime getPasswordFn: fn (@TypeOf(password_ctx), Allocator) anyerror![]u8,
    diag: ?*ParseDiagnostic,
) !AccountStore {
    const raw = try Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_file_size));
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }

    if (crypto.isEncrypted(raw)) {
        const pass = try getPasswordFn(password_ctx, allocator);
        errdefer {
            std.crypto.secureZero(u8, pass);
            allocator.free(pass);
        }

        const plain = try crypto.decrypt(allocator, pass, raw);
        defer {
            std.crypto.secureZero(u8, plain);
            allocator.free(plain);
        }

        var store = try parseAccountsJson(allocator, plain, diag);
        store.is_encrypted = true;
        store.passphrase = pass;
        return store;
    }

    return try parseAccountsJson(allocator, raw, diag);
}

/// Atomically writes `store` to `path` (`0700` parent dir, `0600` file on POSIX).
/// If `store.is_encrypted`, encrypts with a fresh random 8-byte salt.
pub fn saveAccountsFile(
    allocator: Allocator,
    io: Io,
    path: []const u8,
    store: *const AccountStore,
) !void {
    const json_buf = try serializeAccountsJson(allocator, store.accounts.items);
    defer {
        std.crypto.secureZero(u8, json_buf);
        allocator.free(json_buf);
    }

    var encrypted_buf: ?[]u8 = null;
    defer if (encrypted_buf) |eb| allocator.free(eb);

    const payload: []const u8 = if (store.is_encrypted) blk: {
        const pass = store.passphrase orelse return error.MissingPassphrase;
        var salt: [crypto.salt_size]u8 = undefined;
        io.random(&salt);
        const ct = try crypto.encrypt(allocator, &salt, pass, json_buf);
        encrypted_buf = ct;
        break :blk ct;
    } else json_buf;

    const dir_path = std.fs.path.dirname(path) orelse ".";
    const file_name = std.fs.path.basename(path);

    const dir_perms: Io.File.Permissions = if (builtin.os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);
    const file_perms: Io.File.Permissions = if (builtin.os.tag == .windows)
        .default_file
    else
        .fromMode(0o600);

    var parent_dir = try Io.Dir.cwd().createDirPathOpen(io, dir_path, .{
        .permissions = dir_perms,
    });
    defer parent_dir.close(io);

    var atomic = try parent_dir.createFileAtomic(io, file_name, .{
        .permissions = file_perms,
        .replace = true,
    });
    defer atomic.deinit(io);

    try atomic.file.writeStreamingAll(io, payload);
    try atomic.file.sync(io);
    try atomic.replace(io);
}

pub const UniqueMatch = union(enum) {
    none,
    unique: usize,
    ambiguous: []usize,

    pub fn deinit(self: *UniqueMatch, allocator: Allocator) void {
        switch (self.*) {
            .ambiguous => |indices| allocator.free(indices),
            else => {},
        }
        self.* = .none;
    }
};

fn accountMatchesQuery(
    allocator: Allocator,
    acc: *const Account,
    query: []const u8,
    comptime pred: fn ([]const u8, []const u8) bool,
) Allocator.Error!bool {
    if ((acc.alias != null and pred(acc.alias.?, query)) or
        (acc.issuer != null and pred(acc.issuer.?, query)) or
        (acc.account != null and pred(acc.account.?, query)))
    {
        return true;
    }
    const label = try acc.displayLabel(allocator);
    defer allocator.free(label);
    return pred(label, query);
}

/// Returns all account indices matching `query` (case-insensitive substring match against
/// display label, alias, issuer, or account).
pub fn findMatches(allocator: Allocator, accounts: []const Account, query: []const u8) Allocator.Error![]usize {
    var matches: std.ArrayList(usize) = .empty;
    errdefer matches.deinit(allocator);

    for (accounts, 0..) |*acc, idx| {
        if (try accountMatchesQuery(allocator, acc, query, containsIgnoreCase)) {
            try matches.append(allocator, idx);
        }
    }

    return matches.toOwnedSlice(allocator);
}

/// Resolves `query` to a single account index. If multiple substring matches exist,
/// an exact case-insensitive match on label, alias, issuer, or account disambiguates.
pub fn findUnique(allocator: Allocator, accounts: []const Account, query: []const u8) Allocator.Error!UniqueMatch {
    const matches = try findMatches(allocator, accounts, query);
    errdefer allocator.free(matches);

    if (matches.len == 0) {
        allocator.free(matches);
        return .none;
    }
    if (matches.len == 1) {
        const idx = matches[0];
        allocator.free(matches);
        return .{ .unique = idx };
    }

    // First try exact case-insensitive match on displayLabel (or alias), so an
    // issuer-only account like "GitHub" stays selectable alongside "Work GitHub"
    // or "GitHub:alice".
    var label_exact_idx: ?usize = null;
    var label_exact_count: usize = 0;
    for (matches) |idx| {
        const acc = &accounts[idx];
        const label = try acc.displayLabel(allocator);
        defer allocator.free(label);
        if (std.ascii.eqlIgnoreCase(label, query) or
            (acc.alias != null and std.ascii.eqlIgnoreCase(acc.alias.?, query)))
        {
            label_exact_idx = idx;
            label_exact_count += 1;
        }
    }
    if (label_exact_count == 1) {
        allocator.free(matches);
        return .{ .unique = label_exact_idx.? };
    }

    // Fallback: exact case-insensitive match on issuer or account.
    var exact_idx: ?usize = null;
    var exact_count: usize = 0;
    for (matches) |idx| {
        if (try accountMatchesQuery(allocator, &accounts[idx], query, std.ascii.eqlIgnoreCase)) {
            exact_idx = idx;
            exact_count += 1;
        }
    }

    if (exact_count == 1) {
        allocator.free(matches);
        return .{ .unique = exact_idx.? };
    }

    return .{ .ambiguous = matches };
}

pub fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return true;
        }
    }
    return false;
}

test "parse and serialize round-trip on testdata/accounts.json" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const raw = try Io.Dir.cwd().readFileAlloc(io, "testdata/accounts.json", allocator, .limited(1024 * 1024));
    defer allocator.free(raw);

    var store = try parseAccountsJson(allocator, raw, null);
    defer store.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 4), store.accounts.items.len);

    // Entry 0: URI string with unknown `image` param preserved verbatim
    {
        const a = &store.accounts.items[0];
        try std.testing.expectEqual(EntrySource.uri_string, a.source);
        const label = try a.displayLabel(allocator);
        defer allocator.free(label);
        try std.testing.expectEqualStrings("Example:alice@google.com", label);
        const exp = try a.exportUri(allocator);
        defer allocator.free(exp);
        try std.testing.expectEqualStrings(
            "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&image=https://example.com/icon.png",
            exp,
        );
    }

    // Entry 1: URI object with alias
    {
        const a = &store.accounts.items[1];
        try std.testing.expectEqual(EntrySource.uri_object, a.source);
        const label = try a.displayLabel(allocator);
        defer allocator.free(label);
        try std.testing.expectEqualStrings("Work GitHub", label);
    }

    // Entry 2: Structured object with issuer + account + SHA512 + 8 digits
    {
        const a = &store.accounts.items[2];
        try std.testing.expectEqual(EntrySource.structured, a.source);
        const label = try a.displayLabel(allocator);
        defer allocator.free(label);
        try std.testing.expectEqualStrings("AWS:prod-admin", label);
        try std.testing.expectEqual(totp.Algorithm.sha512, a.algorithm);
        try std.testing.expectEqual(@as(u8, 8), a.digits);
    }

    // Entry 3: Structured object with issuer + secret only
    {
        const a = &store.accounts.items[3];
        try std.testing.expectEqual(EntrySource.structured, a.source);
        const label = try a.displayLabel(allocator);
        defer allocator.free(label);
        try std.testing.expectEqualStrings("Cloudflare", label);
        const exp = try a.exportUri(allocator);
        defer allocator.free(exp);
        try std.testing.expectEqualStrings(
            "otpauth://totp/Cloudflare?secret=AEBAGBAFAYDQQCIK&issuer=Cloudflare",
            exp,
        );
    }

    // Serialize and re-parse losslessly
    const serialized = try serializeAccountsJson(allocator, store.accounts.items);
    defer {
        std.crypto.secureZero(u8, serialized);
        allocator.free(serialized);
    }

    var reparsed = try parseAccountsJson(allocator, serialized, null);
    defer reparsed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), reparsed.accounts.items.len);
    try std.testing.expectEqualStrings(store.accounts.items[0].original_uri.?, reparsed.accounts.items[0].original_uri.?);
    try std.testing.expectEqualStrings("Work GitHub", reparsed.accounts.items[1].alias.?);
    try std.testing.expectEqual(totp.Algorithm.sha512, reparsed.accounts.items[2].algorithm);
    try std.testing.expectEqualStrings("Cloudflare", reparsed.accounts.items[3].issuer.?);
}

test "loadAccountsFile decrypts testdata/accounts.json.enc" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const PassCtx = struct {
        called: bool = false,
        fn get(self: *@This(), alloc: Allocator) ![]u8 {
            self.called = true;
            return alloc.dupe(u8, "x");
        }
    };

    var ctx: PassCtx = .{};
    var store = try loadAccountsFile(allocator, io, "testdata/accounts.json.enc", &ctx, PassCtx.get, null);
    defer store.deinit(allocator);

    try std.testing.expect(ctx.called);
    try std.testing.expect(store.is_encrypted);
    try std.testing.expectEqual(@as(usize, 4), store.accounts.items.len);
}

test "findUnique handles exact disambiguation and ambiguity" {
    const allocator = std.testing.allocator;
    var store: AccountStore = .{};
    defer store.deinit(allocator);

    _ = try store.addIssuerSecret(allocator, "GitHub", "ABCDEFGH");
    _ = try store.addIssuerSecret(allocator, "GitHub Work", "AEBAGBAF");

    // Exact match disambiguates "github" vs "github work"
    {
        var m = try findUnique(allocator, store.accounts.items, "github");
        defer m.deinit(allocator);
        try std.testing.expectEqual(UniqueMatch{ .unique = 0 }, m);
    }

    // Ambiguous substring "git"
    {
        var m = try findUnique(allocator, store.accounts.items, "git");
        defer m.deinit(allocator);
        switch (m) {
            .ambiguous => |indices| try std.testing.expectEqual(@as(usize, 2), indices.len),
            else => return error.TestUnexpectedResult,
        }
    }

    // No match
    {
        var m = try findUnique(allocator, store.accounts.items, "nonexistent");
        defer m.deinit(allocator);
        try std.testing.expectEqual(UniqueMatch.none, m);
    }
}

test "structured object requires issuer and secret and rejects control chars" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.MissingIssuer,
        parseAccountsJson(allocator, "[{\"account\":\"alice\",\"secret\":\"ABCDEFGH\"}]", null),
    );
    try std.testing.expectError(
        error.MissingSecret,
        parseAccountsJson(allocator, "[{\"issuer\":\"GitHub\"}]", null),
    );
    try std.testing.expectError(
        error.InvalidControlChar,
        parseAccountsJson(allocator, "[{\"issuer\":\"Bad\\nName\",\"secret\":\"ABCDEFGH\"}]", null),
    );
    try std.testing.expectError(
        error.InvalidControlChar,
        parseAccountsJson(allocator, "[{\"issuer\":\"Ok\",\"alias\":\"Bad\\tAlias\",\"secret\":\"ABCDEFGH\"}]", null),
    );
}

test "findUnique selects issuer-only account alongside aliased or named account with same issuer" {
    const allocator = std.testing.allocator;
    const json =
        \\[
        \\  {"uri": "otpauth://totp/GitHub:crabvk?secret=ABCDEFGH&issuer=GitHub", "alias": "Work GitHub"},
        \\  {"issuer": "GitHub", "secret": "AEBAGBAF"}
        \\]
    ;
    var store = try parseAccountsJson(allocator, json, null);
    defer store.deinit(allocator);

    // Exact displayLabel "GitHub" uniquely resolves entry 1 despite entry 0 sharing issuer "GitHub".
    {
        var m = try findUnique(allocator, store.accounts.items, "GitHub");
        defer m.deinit(allocator);
        try std.testing.expectEqual(UniqueMatch{ .unique = 1 }, m);
    }

    // Exact displayLabel "Work GitHub" uniquely resolves entry 0.
    {
        var m = try findUnique(allocator, store.accounts.items, "Work GitHub");
        defer m.deinit(allocator);
        try std.testing.expectEqual(UniqueMatch{ .unique = 0 }, m);
    }
}
