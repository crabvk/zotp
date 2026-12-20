const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const crypto = @import("crypto.zig");

const windows = std.os.windows;
const ENABLE_ECHO_INPUT: windows.DWORD = 0x0004;
const GENERIC_READ: windows.DWORD = 0x80000000;
const GENERIC_WRITE: windows.DWORD = 0x40000000;
const FILE_SHARE_READ: windows.DWORD = 0x00000001;
const FILE_SHARE_WRITE: windows.DWORD = 0x00000002;
const OPEN_EXISTING: windows.DWORD = 3;

extern "kernel32" fn CreateFileW(
    lpFileName: [*:0]const u16,
    dwDesiredAccess: windows.DWORD,
    dwShareMode: windows.DWORD,
    lpSecurityAttributes: ?*anyopaque,
    dwCreationDisposition: windows.DWORD,
    dwFlagsAndAttributes: windows.DWORD,
    hTemplateFile: ?windows.HANDLE,
) callconv(.winapi) windows.HANDLE;

extern "kernel32" fn GetConsoleMode(
    hConsoleHandle: windows.HANDLE,
    lpMode: *windows.DWORD,
) callconv(.winapi) windows.BOOL;

extern "kernel32" fn SetConsoleMode(
    hConsoleHandle: windows.HANDLE,
    dwMode: windows.DWORD,
) callconv(.winapi) windows.BOOL;

pub fn isStdinTty(io: Io) bool {
    return Io.File.stdin().isTty(io) catch false;
}

pub fn isStderrTty(io: Io) bool {
    return Io.File.stderr().isTty(io) catch false;
}

/// Writes `prompt` to stderr (if provided) and reads a single line from `file` without
/// over-reading past the newline. Returns `null` on immediate EOF with zero bytes read.
/// Uses `ZeroingAllocator` so dynamic buffer growth leaves no plaintext residue.
pub fn readLineFromFile(allocator: Allocator, io: Io, file: Io.File, prompt: ?[]const u8) !?[]u8 {
    if (prompt) |p| {
        try Io.File.stderr().writeStreamingAll(io, p);
    }

    var zeroing = crypto.ZeroingAllocator.init(allocator);
    const zalloc = zeroing.allocator();

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(zalloc);

    var byte: [1]u8 = undefined;
    defer std.crypto.secureZero(u8, &byte);

    var read_any = false;
    while (true) {
        const n = file.readStreaming(io, &.{&byte}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) continue;
        read_any = true;
        if (byte[0] == '\n') break;
        try buf.append(zalloc, byte[0]);
    }

    if (!read_any) {
        buf.deinit(zalloc);
        return null;
    }

    // Strip trailing '\r' for CRLF line endings.
    if (buf.items.len > 0 and buf.items[buf.items.len - 1] == '\r') {
        buf.items[buf.items.len - 1] = 0;
        buf.items.len -= 1;
    }

    return try buf.toOwnedSlice(zalloc);
}

/// Writes `prompt` to stderr (if provided) and reads a single line from stdin.
pub fn readLine(allocator: Allocator, io: Io, prompt: ?[]const u8) !?[]u8 {
    return readLineFromFile(allocator, io, Io.File.stdin(), prompt);
}

const PosixSignalState = if (builtin.os.tag == .windows) struct {} else struct {
    var active: std.atomic.Value(bool) = .init(false);
    var fd: std.posix.fd_t = undefined;
    var orig_termios: std.posix.termios = undefined;

    fn handleSignal(sig: std.posix.SIG) callconv(.c) void {
        if (active.swap(false, .acq_rel)) {
            std.posix.tcsetattr(fd, .FLUSH, orig_termios) catch {};
        }
        const dfl: std.posix.Sigaction = .{
            .handler = .{ .handler = std.posix.SIG.DFL },
            .mask = std.posix.sigemptyset(),
            .flags = 0,
        };
        std.posix.sigaction(sig, &dfl, null);
        std.posix.raise(sig) catch {};
    }
};

const EchoGuard = if (builtin.os.tag == .windows) struct {
    handle: windows.HANDLE,
    orig_mode: windows.DWORD = 0,
    active: bool = false,

    fn disable(handle: windows.HANDLE, is_tty: bool) @This() {
        var guard: @This() = .{ .handle = handle };
        if (is_tty and GetConsoleMode(handle, &guard.orig_mode) != .FALSE and
            SetConsoleMode(handle, guard.orig_mode & ~ENABLE_ECHO_INPUT) != .FALSE)
        {
            guard.active = true;
        }
        return guard;
    }

    fn restore(self: @This()) void {
        if (self.active) {
            _ = SetConsoleMode(self.handle, self.orig_mode);
        }
    }
} else struct {
    handle: std.posix.fd_t,
    orig_termios: std.posix.termios = undefined,
    prev_int: std.posix.Sigaction = undefined,
    prev_term: std.posix.Sigaction = undefined,
    prev_hup: std.posix.Sigaction = undefined,
    active: bool = false,

    fn disable(handle: std.posix.fd_t, is_tty: bool) @This() {
        var guard: @This() = .{ .handle = handle };
        if (is_tty) {
            if (std.posix.tcgetattr(handle)) |t| {
                guard.orig_termios = t;
                var no_echo = t;
                no_echo.lflag.ECHO = false;
                if (std.posix.tcsetattr(handle, .FLUSH, no_echo)) |_| {
                    PosixSignalState.fd = handle;
                    PosixSignalState.orig_termios = t;
                    PosixSignalState.active.store(true, .release);

                    const act: std.posix.Sigaction = .{
                        .handler = .{ .handler = PosixSignalState.handleSignal },
                        .mask = std.posix.sigfillset(),
                        .flags = 0,
                    };
                    std.posix.sigaction(.INT, &act, &guard.prev_int);
                    std.posix.sigaction(.TERM, &act, &guard.prev_term);
                    std.posix.sigaction(.HUP, &act, &guard.prev_hup);

                    guard.active = true;
                } else |_| {}
            } else |_| {}
        }
        return guard;
    }

    fn restore(self: @This()) void {
        if (self.active) {
            std.posix.tcsetattr(self.handle, .FLUSH, self.orig_termios) catch {};
            PosixSignalState.active.store(false, .release);
            std.posix.sigaction(.INT, &self.prev_int, null);
            std.posix.sigaction(.TERM, &self.prev_term, null);
            std.posix.sigaction(.HUP, &self.prev_hup, null);
        }
    }
};

/// Opens the controlling terminal (`/dev/tty` on POSIX, Win32 `CreateFileW("CONIN$")` on Windows)
/// when stdin is piped so commands like `wl-paste | zotp add` prompt on the TTY instead of
/// consuming piped input as the encryption password. Falls back to `stdin` when no TTY is attached.
fn openPasswordInput(io: Io) struct { file: Io.File, owned: bool, is_tty: bool } {
    const stdin = Io.File.stdin();
    if (stdin.isTty(io) catch false) {
        return .{ .file = stdin, .owned = false, .is_tty = true };
    }

    const tty_file_opt: ?Io.File = if (builtin.os.tag == .windows) blk: {
        const handle = CreateFileW(
            std.unicode.utf8ToUtf16LeStringLiteral("CONIN$"),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null,
            OPEN_EXISTING,
            0,
            null,
        );
        if (handle == windows.INVALID_HANDLE_VALUE) break :blk null;
        const file: Io.File = .{ .handle = handle, .flags = .{ .nonblocking = false } };
        if (!(file.isTty(io) catch false)) {
            file.close(io);
            break :blk null;
        }
        break :blk file;
    } else blk: {
        const file = Io.Dir.openFileAbsolute(io, "/dev/tty", .{ .mode = .read_only }) catch break :blk null;
        if (!(file.isTty(io) catch false)) {
            file.close(io);
            break :blk null;
        }
        break :blk file;
    };

    if (tty_file_opt) |tty| {
        return .{ .file = tty, .owned = true, .is_tty = true };
    }

    return .{ .file = stdin, .owned = false, .is_tty = false };
}

/// Prompts on stderr and reads a passphrase with terminal echo disabled when a TTY is
/// available. Caller owns the returned slice and must wipe it with `std.crypto.secureZero`.
pub fn readPassword(allocator: Allocator, io: Io, prompt: []const u8) ![]u8 {
    const input = openPasswordInput(io);
    defer if (input.owned) input.file.close(io);

    const guard = EchoGuard.disable(input.file.handle, input.is_tty);
    defer guard.restore();

    defer if (input.is_tty) {
        Io.File.stderr().writeStreamingAll(io, "\n") catch {};
    };

    const line = try readLineFromFile(allocator, io, input.file, prompt);
    return line orelse error.EndOfStream;
}

/// Prompts `[y/N]` on stderr and returns true only if the user answers `y` or `yes`.
pub fn confirm(allocator: Allocator, io: Io, prompt: []const u8) !bool {
    const line = (try readLine(allocator, io, prompt)) orelse return false;
    defer allocator.free(line);
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    return std.ascii.eqlIgnoreCase(trimmed, "y") or std.ascii.eqlIgnoreCase(trimmed, "yes");
}

test "readLineFromFile handles EOF without trailing newline and immediate EOF" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Non-newline-terminated line (e.g. `printf 'GitHub:ABCDEFGH' | zotp add`)
    {
        var f = try tmp.dir.createFile(io, "no_nl.txt", .{ .read = true });
        defer f.close(io);
        try f.writeStreamingAll(io, "GitHub:ABCDEFGH");
    }
    {
        var f = try tmp.dir.openFile(io, "no_nl.txt", .{ .mode = .read_only });
        defer f.close(io);
        const line = (try readLineFromFile(allocator, io, f, null)).?;
        defer allocator.free(line);
        try std.testing.expectEqualStrings("GitHub:ABCDEFGH", line);
        try std.testing.expectEqual(@as(?[]u8, null), try readLineFromFile(allocator, io, f, null));
    }

    // Immediate EOF (empty file / Ctrl-D)
    {
        var f = try tmp.dir.createFile(io, "empty.txt", .{ .read = true });
        defer f.close(io);
        try std.testing.expectEqual(@as(?[]u8, null), try readLineFromFile(allocator, io, f, null));
    }
}
