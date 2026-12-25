const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const build_options = @import("build_options");

const totp = @import("totp.zig");
const otpauth = @import("otpauth.zig");
const crypto = @import("crypto.zig");
const accounts = @import("accounts.zig");
const term = @import("term.zig");
const clip = @import("clip.zig");

const usage_text =
    \\Usage: zotp [command] [args]
    \\
    \\Commands:
    \\  (default)             Show TOTP table (prev, curr, next) with countdown
    \\  code [-c] [-w[SECS]] <query>
    \\                        Print bare current TOTP code
    \\                        -c, --copy  Also copy it to the clipboard
    \\                        -w[SECS], --wait[=SECS]
    \\                                    If it expires in under SECS seconds (default 2),
    \\                                    wait for the next code
    \\  list [--names]        List configured accounts (without codes or secrets)
    \\  add                   Add a new account (interactive prompt or stdin; never via argv)
    \\  remove <query>        Remove a matching account (with confirmation)
    \\  export [query]        Print otpauth:// URI(s) for all or matching accounts
    \\
    \\Options:
    \\  -h, --help            Show help message
    \\  --version             Show version
    \\
;

pub fn main(init: std.process.Init) u8 {
    return run(init) catch |err| {
        writeStderr(init.io, "error: {s}\n", .{@errorName(err)});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    // Handle -h / --help anywhere in args.
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            try writeStdoutAll(io, usage_text);
            return 0;
        }
    }

    if (args.len == 1) {
        return cmdDefault(gpa, io, init.environ_map);
    }

    const sub = args[1];
    if (std.mem.eql(u8, sub, "--version")) {
        if (args.len > 2) {
            writeStderr(io, "error: --version takes no arguments\n", .{});
            return 1;
        }
        try writeStdout(io, "zotp {s}\n", .{build_options.version});
        return 0;
    }

    if (std.mem.eql(u8, sub, "code")) {
        return cmdCode(gpa, io, init.environ_map, args[2..]);
    }
    if (std.mem.eql(u8, sub, "list")) {
        return cmdList(gpa, io, init.environ_map, args[2..]);
    }
    if (std.mem.eql(u8, sub, "add")) {
        return cmdAdd(gpa, io, init.environ_map, args[2..]);
    }
    if (std.mem.eql(u8, sub, "remove")) {
        return cmdRemove(gpa, io, init.environ_map, args[2..]);
    }
    if (std.mem.eql(u8, sub, "export")) {
        return cmdExport(gpa, io, init.environ_map, args[2..]);
    }

    writeStderr(io, "error: unknown command '{s}'\n\n{s}", .{ sub, usage_text });
    return 1;
}

const code_usage = "usage: zotp code [-c|--copy] [-w[SECS]|--wait[=SECS]] <query>\n";

/// With a bare `--wait`, codes with less than this long left are skipped in favor of the next one.
const default_wait_threshold_secs: u32 = 2;

const WaitFlag = union(enum) {
    /// `-w` or `--wait` without a value.
    default,
    /// `-wSECS` or `--wait=SECS`.
    secs: u32,
};

/// Parses `arg` as a wait flag, or returns null if it is something else. The value must be
/// attached to the flag, so that `-w 5` can't be confused with a query of `5`.
fn parseWaitFlag(arg: []const u8) error{InvalidWaitValue}!?WaitFlag {
    if (std.mem.eql(u8, arg, "-w") or std.mem.eql(u8, arg, "--wait")) return .default;
    const value = std.mem.cutPrefix(u8, arg, "--wait=") orelse
        std.mem.cutPrefix(u8, arg, "-w") orelse return null;
    const secs = parseWaitSecs(value) orelse return error.InvalidWaitValue;
    return .{ .secs = secs };
}

fn parseWaitSecs(value: []const u8) ?u32 {
    // `parseInt` also accepts signs and underscores.
    for (value) |c| if (!std.ascii.isDigit(c)) return null;
    const secs = std.fmt.parseInt(u32, value, 10) catch return null;
    return if (secs == 0) null else secs;
}

const PasswordPromptCtx = struct {
    io: Io,

    fn getPassword(self: *const PasswordPromptCtx, allocator: Allocator) ![]u8 {
        return term.readPassword(allocator, self.io, "Encryption password: ");
    }
};

fn loadStoreOrReport(
    allocator: Allocator,
    io: Io,
    environ_map: *const std.process.Environ.Map,
    allow_missing: bool,
) !?struct { path: []u8, store: accounts.AccountStore } {
    const path = accounts.resolveAccountsPath(allocator, environ_map) catch {
        writeStderr(io, "error: could not determine accounts.json path (set ZOTP_ACCOUNTS or HOME)\n", .{});
        return null;
    };
    var keep_path = false;
    defer if (!keep_path) allocator.free(path);

    const pass_ctx: PasswordPromptCtx = .{ .io = io };
    var diag: accounts.ParseDiagnostic = .{};

    const store = accounts.loadAccountsFile(
        allocator,
        io,
        path,
        &pass_ctx,
        PasswordPromptCtx.getPassword,
        &diag,
    ) catch |err| switch (err) {
        error.FileNotFound => {
            if (allow_missing) {
                keep_path = true;
                return .{ .path = path, .store = .{} };
            }
            writeStderr(io, "No accounts file found at {s}\nRun 'zotp add' to add your first account.\n", .{path});
            return null;
        },
        error.InvalidPasswordOrPadding => {
            writeStderr(io, "error: decryption failed (wrong password or corrupted file)\n", .{});
            return null;
        },
        error.InvalidHeader, error.InvalidCiphertextLength => {
            writeStderr(io, "error: invalid encrypted accounts file at {s}\n", .{path});
            return null;
        },
        error.EndOfStream => {
            writeStderr(io, "error: aborted reading encryption password\n", .{});
            return null;
        },
        else => {
            if (diag.entry_index) |idx| {
                writeStderr(io, "error: invalid accounts file {s} at entry {d}: {s}\n", .{ path, idx, @errorName(err) });
            } else {
                writeStderr(io, "error: failed to load {s}: {s}\n", .{ path, @errorName(err) });
            }
            return null;
        },
    };

    keep_path = true;
    return .{ .path = path, .store = store };
}

const DisplayLabels = struct {
    items: [][]u8,
    max_len: usize,

    fn collect(allocator: Allocator, accs: []const accounts.Account) Allocator.Error!DisplayLabels {
        const items = try allocator.alloc([]u8, accs.len);
        var initialized: usize = 0;
        errdefer {
            for (items[0..initialized]) |l| allocator.free(l);
            allocator.free(items);
        }

        var max_len: usize = 0;
        for (accs, 0..) |acc, i| {
            items[i] = try acc.displayLabel(allocator);
            initialized += 1;
            max_len = @max(max_len, items[i].len);
        }

        return .{ .items = items, .max_len = max_len };
    }

    fn deinit(self: DisplayLabels, allocator: Allocator) void {
        for (self.items) |l| allocator.free(l);
        allocator.free(self.items);
    }
};

fn cmdDefault(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map) !u8 {
    var loaded = (try loadStoreOrReport(allocator, io, environ_map, false)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const items = loaded.store.accounts.items;
    if (items.len == 0) {
        writeStderr(io, "No accounts configured in {s}\n", .{loaded.path});
        return 0;
    }

    const now_secs: i64 = Io.Clock.real.now(io).toSeconds();

    const labels = try DisplayLabels.collect(allocator, items);
    defer labels.deinit(allocator);

    const all_codes = try allocator.alloc(totp.Codes, items.len);
    defer allocator.free(all_codes);

    var max_code: usize = 4; // at least strlen("prev")
    for (items, 0..) |acc, i| {
        all_codes[i] = totp.codesAtUnixTime(allocator, acc.totpParams(), now_secs) catch |err| {
            writeStderr(io, "error: generating code for '{s}': {s}\n", .{ labels.items[i], @errorName(err) });
            return 1;
        };
        max_code = @max(max_code, all_codes[i].curr.len);
    }

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;

    // Header row
    try writeSpaces(out, labels.max_len + 2);
    try writePadded(out, "prev", max_code + 2);
    try writePadded(out, "curr", max_code + 2);
    try writePadded(out, "next", max_code + 2);
    try out.writeAll("ttl\n");

    for (items, 0..) |acc, i| {
        try writePadded(out, labels.items[i], labels.max_len + 2);
        try writePadded(out, all_codes[i].prev.slice(), max_code + 2);
        try writePadded(out, all_codes[i].curr.slice(), max_code + 2);
        try writePadded(out, all_codes[i].next.slice(), max_code + 2);
        try out.print("{d}s\n", .{remainingSeconds(now_secs, acc.period)});
    }

    try out.flush();
    return 0;
}

fn cmdCode(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    var copy_to_clip = false;
    var wait: ?WaitFlag = null;
    var query: ?[]const u8 = null;
    var end_of_flags = false;

    for (args) |arg| {
        if (!end_of_flags and std.mem.eql(u8, arg, "--")) {
            end_of_flags = true;
            continue;
        }
        if (!end_of_flags and (std.mem.eql(u8, arg, "-c") or std.mem.eql(u8, arg, "--copy"))) {
            if (copy_to_clip) {
                writeStderr(io, "error: " ++ code_usage, .{});
                return 1;
            }
            copy_to_clip = true;
            continue;
        }
        if (!end_of_flags) {
            const wait_flag = parseWaitFlag(arg) catch {
                writeStderr(io, "error: invalid wait value in '{s}' (expected whole seconds, at least 1)\n" ++ code_usage, .{arg});
                return 1;
            };
            if (wait_flag) |flag| {
                if (wait != null) {
                    writeStderr(io, "error: " ++ code_usage, .{});
                    return 1;
                }
                wait = flag;
                continue;
            }
        }
        if (!end_of_flags and std.mem.startsWith(u8, arg, "-")) {
            writeStderr(io, "error: unknown flag '{s}'\n" ++ code_usage, .{arg});
            return 1;
        }
        if (query) |first| {
            if (wait != null and wait.? == .default) {
                if (parseWaitSecs(first)) |secs| {
                    writeStderr(io, "error: the wait value must be attached to the flag: -w{d} or --wait={d}\n" ++ code_usage, .{ secs, secs });
                    return 1;
                }
            }
            writeStderr(io, "error: " ++ code_usage, .{});
            return 1;
        }
        query = arg;
    }

    const q = query orelse {
        writeStderr(io, "error: " ++ code_usage, .{});
        return 1;
    };

    var loaded = (try loadStoreOrReport(allocator, io, environ_map, false)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const idx = (try resolveUniqueOrReport(allocator, io, loaded.store.accounts.items, q)) orelse return 1;
    const acc = &loaded.store.accounts.items[idx];

    var now = Io.Clock.real.now(io);
    if (wait) |flag| {
        const threshold_secs = switch (flag) {
            .default => default_wait_threshold_secs,
            .secs => |secs| secs,
        };
        const period = effectivePeriod(acc.period);
        if (flag == .secs and threshold_secs >= period) {
            writeStderr(io, "error: wait value ({d}s) must be shorter than the account's period ({d}s)\n", .{ threshold_secs, period });
            return 1;
        }
        // Loop because the sleep may end slightly before the wall clock reaches the next period.
        while (waitDuration(now, period, threshold_secs)) |duration| {
            try io.sleep(duration, .awake);
            now = Io.Clock.real.now(io);
        }
    }

    const codes = totp.codesAtUnixTime(allocator, acc.totpParams(), now.toSeconds()) catch |err| {
        const label = try acc.displayLabel(allocator);
        defer allocator.free(label);
        writeStderr(io, "error: generating code for '{s}': {s}\n", .{ label, @errorName(err) });
        return 1;
    };

    if (copy_to_clip) {
        clip.copy(io, environ_map, codes.curr.slice()) catch |err| switch (err) {
            error.NoClipboardTool => {
                writeStderr(io, "error: no clipboard tool found (install wl-copy, xclip, or xsel, or set ZOTP_CLIP_COPY)\n", .{});
                return 1;
            },
            error.ClipboardCommandFailed => {
                writeStderr(io, "error: clipboard command failed\n", .{});
                return 1;
            },
        };
    }

    // Bare current code with no trailing newline.
    try writeStdoutAll(io, codes.curr.slice());
    return 0;
}

fn cmdList(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    if (args.len == 1 and std.mem.eql(u8, args[0], "--names")) {
        return cmdListNamesQuiet(allocator, io, environ_map);
    }
    if (args.len != 0) {
        writeStderr(io, "error: usage: zotp list [--names]\n", .{});
        return 1;
    }

    var loaded = (try loadStoreOrReport(allocator, io, environ_map, false)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const items = loaded.store.accounts.items;
    if (items.len == 0) {
        writeStderr(io, "No accounts configured in {s}\n", .{loaded.path});
        return 0;
    }

    const labels = try DisplayLabels.collect(allocator, items);
    defer labels.deinit(allocator);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;

    for (items, 0..) |acc, i| {
        const has_non_default = acc.algorithm != .sha1 or
            acc.digits != totp.default_digits or
            acc.period != totp.default_period;
        if (has_non_default) {
            try writePadded(out, labels.items[i], labels.max_len + 2);
            try out.print("({s}, {d} digits, {d}s)\n", .{ acc.algorithm.name(), acc.digits, acc.period });
        } else {
            try out.writeAll(labels.items[i]);
            try out.writeByte('\n');
        }
    }

    try out.flush();
    return 0;
}

/// Prints bare display labels one per line for shell completions.
/// Silently returns 0 with empty output if `accounts.json` is missing, unreadable,
/// or encrypted so tab-completion never hangs waiting for a password prompt.
fn cmdListNamesQuiet(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map) !u8 {
    const path = accounts.resolveAccountsPath(allocator, environ_map) catch return 0;
    defer allocator.free(path);

    const NoPromptCtx = struct {
        fn skip(_: *const @This(), _: Allocator) ![]u8 {
            return error.EncryptedSkipped;
        }
    };
    const ctx: NoPromptCtx = .{};

    var store = accounts.loadAccountsFile(allocator, io, path, &ctx, NoPromptCtx.skip, null) catch return 0;
    defer store.deinit(allocator);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;

    for (store.accounts.items) |acc| {
        const label = try acc.displayLabel(allocator);
        defer allocator.free(label);
        try out.writeAll(label);
        try out.writeByte('\n');
    }

    try out.flush();
    return 0;
}

fn cmdAdd(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    if (args.len != 0) {
        writeStderr(
            io,
            "error: 'zotp add' does not accept secrets or URIs as CLI arguments (to keep them out of shell history).\n" ++
                "Run 'zotp add' interactively, or pipe a URI / issuer:secret via stdin.\n",
            .{},
        );
        return 1;
    }

    const is_tty = term.isStdinTty(io);

    // Load the store before prompting for the new entry so encrypted-file password prompts run first.
    var loaded = (try loadStoreOrReport(allocator, io, environ_map, true)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const first_prompt: ?[]const u8 = if (is_tty)
        "URI or issuer:secret (leave blank for manual entry): "
    else
        null;

    const first_line = (try term.readLine(allocator, io, first_prompt)) orelse {
        writeStderr(io, "error: no input provided\n", .{});
        return 1;
    };
    defer {
        std.crypto.secureZero(u8, first_line);
        allocator.free(first_line);
    }

    const trimmed = std.mem.trim(u8, first_line, " \t\r\n");

    const added: *const accounts.Account = blk: {
        if (std.mem.startsWith(u8, trimmed, "otpauth://")) {
            break :blk loaded.store.addFromUri(allocator, trimmed) catch |err| {
                writeStderr(io, "error: invalid otpauth URI: {s}\n", .{@errorName(err)});
                return 1;
            };
        }

        if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon_idx| {
            const iss = trimmed[0..colon_idx];
            const sec = trimmed[colon_idx + 1 ..];
            break :blk loaded.store.addIssuerSecret(allocator, iss, sec) catch |err| {
                writeStderr(io, "error: invalid issuer:secret entry: {s}\n", .{@errorName(err)});
                return 1;
            };
        }

        if (trimmed.len == 0 and is_tty) {
            const iss_line = (try term.readLine(allocator, io, "Issuer: ")) orelse {
                writeStderr(io, "error: aborted\n", .{});
                return 1;
            };
            defer allocator.free(iss_line);

            const sec_line = (try term.readLine(allocator, io, "Secret: ")) orelse {
                writeStderr(io, "error: aborted\n", .{});
                return 1;
            };
            defer {
                std.crypto.secureZero(u8, sec_line);
                allocator.free(sec_line);
            }

            break :blk loaded.store.addIssuerSecret(allocator, iss_line, sec_line) catch |err| {
                writeStderr(io, "error: invalid account entry: {s}\n", .{@errorName(err)});
                return 1;
            };
        }

        writeStderr(io, "error: expected an 'otpauth://...' URI or 'issuer:secret'\n", .{});
        return 1;
    };

    const now_secs: i64 = Io.Clock.real.now(io).toSeconds();
    const codes = try totp.codesAtUnixTime(allocator, added.totpParams(), now_secs);
    const label = try added.displayLabel(allocator);
    defer allocator.free(label);

    accounts.saveAccountsFile(allocator, io, loaded.path, &loaded.store) catch |err| {
        writeStderr(io, "error: saving {s}: {s}\n", .{ loaded.path, @errorName(err) });
        return 1;
    };

    try writeStdout(io, "Current OTP for {s}: {s}\n", .{ label, codes.curr.slice() });
    return 0;
}

fn cmdRemove(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    if (args.len != 1) {
        writeStderr(io, "error: usage: zotp remove <query>\n", .{});
        return 1;
    }

    var loaded = (try loadStoreOrReport(allocator, io, environ_map, false)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const idx = (try resolveUniqueOrReport(allocator, io, loaded.store.accounts.items, args[0])) orelse return 1;
    const label = try loaded.store.accounts.items[idx].displayLabel(allocator);
    defer allocator.free(label);

    const prompt = try std.fmt.allocPrint(allocator, "Remove {s}? [y/N]: ", .{label});
    defer allocator.free(prompt);

    if (!try term.confirm(allocator, io, prompt)) {
        return 0;
    }

    loaded.store.removeAt(allocator, idx);
    accounts.saveAccountsFile(allocator, io, loaded.path, &loaded.store) catch |err| {
        writeStderr(io, "error: saving {s}: {s}\n", .{ loaded.path, @errorName(err) });
        return 1;
    };

    try writeStdout(io, "Removed {s}.\n", .{label});
    return 0;
}

fn writeExportedUri(allocator: Allocator, out: *Io.Writer, acc: *const accounts.Account) !void {
    const uri = try acc.exportUri(allocator);
    defer {
        std.crypto.secureZero(u8, uri);
        allocator.free(uri);
    }
    try out.writeAll(uri);
    try out.writeByte('\n');
}

fn cmdExport(allocator: Allocator, io: Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    if (args.len > 1) {
        writeStderr(io, "error: usage: zotp export [query]\n", .{});
        return 1;
    }

    var loaded = (try loadStoreOrReport(allocator, io, environ_map, false)) orelse return 1;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const items = loaded.store.accounts.items;

    if (args.len == 0) {
        var stdout_buf: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &stdout_buf);
        var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
        const out = &stdout_fw.interface;

        for (items) |*acc| {
            try writeExportedUri(allocator, out, acc);
        }
        try out.flush();
        return 0;
    }

    const matches = try accounts.findMatches(allocator, items, args[0]);
    defer allocator.free(matches);

    if (matches.len == 0) {
        writeStderr(io, "error: no account matching '{s}'\n", .{args[0]});
        return 1;
    }

    var stdout_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &stdout_buf);
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;

    for (matches) |idx| {
        try writeExportedUri(allocator, out, &items[idx]);
    }
    try out.flush();
    return 0;
}

fn resolveUniqueOrReport(
    allocator: Allocator,
    io: Io,
    items: []const accounts.Account,
    query: []const u8,
) !?usize {
    var match = try accounts.findUnique(allocator, items, query);
    defer match.deinit(allocator);

    switch (match) {
        .unique => |idx| return idx,
        .none => {
            writeStderr(io, "error: no account matching '{s}'\n", .{query});
            return null;
        },
        .ambiguous => |indices| {
            writeStderr(io, "error: query '{s}' matched multiple accounts:\n", .{query});
            for (indices) |idx| {
                const label = try items[idx].displayLabel(allocator);
                defer allocator.free(label);
                writeStderr(io, "  {s}\n", .{label});
            }
            return null;
        },
    }
}

pub fn remainingSeconds(now_secs: i64, period: u32) u32 {
    const p: u32 = if (period == 0) totp.default_period else period;
    if (now_secs < 0) return p;
    const elapsed: u32 = @intCast(@as(u64, @intCast(now_secs)) % @as(u64, p));
    return p - elapsed;
}

fn effectivePeriod(period: u32) u32 {
    return if (period == 0) totp.default_period else period;
}

/// Returns how long to wait for the next code, or null if the current one has at least
/// `threshold_secs` left. Periods no longer than the threshold never wait, since every
/// code would be considered about to expire.
fn waitDuration(now: Io.Timestamp, period: u32, threshold_secs: u32) ?Io.Duration {
    const p = effectivePeriod(period);
    if (p <= threshold_secs or now.nanoseconds < 0) return null;
    const period_ns = @as(i96, p) * std.time.ns_per_s;
    const left_ns = period_ns - @mod(now.nanoseconds, period_ns);
    if (left_ns >= @as(i96, threshold_secs) * std.time.ns_per_s) return null;
    return .fromNanoseconds(left_ns);
}

fn writeSpaces(w: *Io.Writer, count: usize) Io.Writer.Error!void {
    var i: usize = 0;
    while (i < count) : (i += 1) {
        try w.writeByte(' ');
    }
}

fn writePadded(w: *Io.Writer, text: []const u8, col_width: usize) Io.Writer.Error!void {
    try w.writeAll(text);
    if (col_width > text.len) {
        try writeSpaces(w, col_width - text.len);
    }
}

fn writeStdout(io: Io, comptime fmt: []const u8, args: anytype) !void {
    var buf: [512]u8 = undefined;
    var fw: Io.File.Writer = .init(.stdout(), io, &buf);
    try fw.interface.print(fmt, args);
    try fw.interface.flush();
}

fn writeStdoutAll(io: Io, bytes: []const u8) !void {
    try Io.File.stdout().writeStreamingAll(io, bytes);
}

fn writeStderr(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    var fw: Io.File.Writer = .init(.stderr(), io, &buf);
    fw.interface.print(fmt, args) catch return;
    fw.interface.flush() catch {};
}

test "remainingSeconds boundaries" {
    try std.testing.expectEqual(@as(u32, 30), remainingSeconds(0, 30));
    try std.testing.expectEqual(@as(u32, 15), remainingSeconds(15, 30));
    try std.testing.expectEqual(@as(u32, 1), remainingSeconds(29, 30));
    try std.testing.expectEqual(@as(u32, 30), remainingSeconds(30, 30));
    try std.testing.expectEqual(@as(u32, 75), remainingSeconds(15, 90));
}

test "waitDuration only waits below the threshold" {
    const T = Io.Timestamp;
    const s = std.time.ns_per_s;
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(0), 30, 2));
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(28 * s), 30, 2));
    try std.testing.expectEqual(@as(i96, 2 * s - 1), waitDuration(T.fromNanoseconds(28 * s + 1), 30, 2).?.nanoseconds);
    try std.testing.expectEqual(@as(i96, 1), waitDuration(T.fromNanoseconds(30 * s - 1), 30, 2).?.nanoseconds);
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(30 * s), 30, 2));
    // Zero falls back to the default period.
    try std.testing.expectEqual(@as(i96, s), waitDuration(T.fromNanoseconds(29 * s), 0, 2).?.nanoseconds);
    // Very short periods must not wait forever.
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(s), 1, 2));
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(s), 2, 2));
    // Custom thresholds, up to the longest one that still accepts a fresh code.
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(25 * s), 30, 5));
    try std.testing.expectEqual(@as(i96, 4 * s), waitDuration(T.fromNanoseconds(26 * s), 30, 5).?.nanoseconds);
    try std.testing.expectEqual(@as(?Io.Duration, null), waitDuration(T.fromNanoseconds(30 * s), 30, 29));
}

test "parseWaitFlag accepts only attached positive whole seconds" {
    const eq = std.testing.expectEqual;
    try eq(@as(?WaitFlag, .default), try parseWaitFlag("-w"));
    try eq(@as(?WaitFlag, .default), try parseWaitFlag("--wait"));
    try eq(@as(?WaitFlag, .{ .secs = 5 }), try parseWaitFlag("-w5"));
    try eq(@as(?WaitFlag, .{ .secs = 15 }), try parseWaitFlag("--wait=15"));
    for ([_][]const u8{ "github", "5", "-c", "--waiting", "--wait5" }) |arg| {
        try eq(@as(?WaitFlag, null), try parseWaitFlag(arg));
    }
    for ([_][]const u8{ "-w0", "-w=5", "-w-1", "-w+1", "-w1_0", "-w5s", "-w1.5", "-wc", "--wait=", "--wait=0", "-w4294967296" }) |arg| {
        try std.testing.expectError(error.InvalidWaitValue, parseWaitFlag(arg));
    }
}

test {
    _ = totp;
    _ = otpauth;
    _ = crypto;
    _ = accounts;
    _ = term;
    _ = clip;
}
