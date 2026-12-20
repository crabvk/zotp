const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const CopyError = error{
    NoClipboardTool,
    ClipboardCommandFailed,
};

fn hasNonEmptyEnv(environ_map: *const std.process.Environ.Map, key: []const u8) bool {
    const val = environ_map.get(key) orelse return false;
    return val.len > 0;
}

/// Copies `data` to the system clipboard using `$ZOTP_CLIP_COPY` or the platform's
/// standard clipboard utility (`wl-copy`, `xclip`, `xsel`, `pbcopy`, `clip.exe`).
pub fn copy(io: Io, environ_map: *const std.process.Environ.Map, data: []const u8) CopyError!void {
    if (environ_map.get("ZOTP_CLIP_COPY")) |custom| {
        if (custom.len > 0) {
            const argv: []const []const u8 = if (builtin.os.tag == .windows)
                &.{ "cmd.exe", "/c", custom }
            else
                &.{ "sh", "-c", custom };
            return tryRun(io, argv, data) catch |err| switch (err) {
                error.FileNotFound => return error.NoClipboardTool,
                error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
            };
        }
    }

    if (builtin.os.tag == .macos) {
        return tryRun(io, &.{"pbcopy"}, data) catch |err| switch (err) {
            error.FileNotFound => return error.NoClipboardTool,
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        };
    }

    if (builtin.os.tag == .windows) {
        return tryRun(io, &.{"clip.exe"}, data) catch |err| switch (err) {
            error.FileNotFound => return error.NoClipboardTool,
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        };
    }

    // POSIX (Linux / BSD / WSL)
    if (hasNonEmptyEnv(environ_map, "WAYLAND_DISPLAY")) {
        if (tryRun(io, &.{"wl-copy"}, data)) |_| {
            return;
        } else |err| switch (err) {
            error.FileNotFound => {},
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        }
    }

    if (hasNonEmptyEnv(environ_map, "DISPLAY")) {
        if (tryRun(io, &.{ "xclip", "-selection", "clipboard" }, data)) |_| {
            return;
        } else |err| switch (err) {
            error.FileNotFound => {},
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        }

        if (tryRun(io, &.{ "xsel", "--clipboard", "--input" }, data)) |_| {
            return;
        } else |err| switch (err) {
            error.FileNotFound => {},
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        }
    }

    if (hasNonEmptyEnv(environ_map, "WSL_DISTRO_NAME") or hasNonEmptyEnv(environ_map, "WSL_INTEROP")) {
        if (tryRun(io, &.{"clip.exe"}, data)) |_| {
            return;
        } else |err| switch (err) {
            error.FileNotFound => {},
            error.ClipboardCommandFailed => return error.ClipboardCommandFailed,
        }
    }

    return error.NoClipboardTool;
}

fn tryRun(io: Io, argv: []const []const u8, data: []const u8) error{ FileNotFound, ClipboardCommandFailed }!void {
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.FileNotFound,
        else => return error.ClipboardCommandFailed,
    };

    var write_failed = false;
    if (child.stdin) |stdin_file| {
        stdin_file.writeStreamingAll(io, data) catch {
            write_failed = true;
        };
        stdin_file.close(io);
        child.stdin = null;
    }

    const term = child.wait(io) catch return error.ClipboardCommandFailed;
    if (write_failed or !term.success()) {
        return error.ClipboardCommandFailed;
    }
}

test "copy uses ZOTP_CLIP_COPY override and propagates failures" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const out_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(out_path);
    const dest = try std.fs.path.join(allocator, &.{ out_path, "clipped.txt" });
    defer allocator.free(dest);

    const cmd = try std.fmt.allocPrint(allocator, "cat > '{s}'", .{dest});
    defer allocator.free(cmd);

    var env: std.process.Environ.Map = .init(allocator);
    defer env.deinit();
    try env.put("ZOTP_CLIP_COPY", cmd);

    try copy(io, &env, "477615");

    const written = try Io.Dir.cwd().readFileAlloc(io, dest, allocator, .limited(64));
    defer allocator.free(written);
    try std.testing.expectEqualStrings("477615", written);

    // Non-zero exit from clipboard command returns ClipboardCommandFailed.
    try env.put("ZOTP_CLIP_COPY", "exit 1");
    try std.testing.expectError(error.ClipboardCommandFailed, copy(io, &env, "477615"));

    // Empty env with no display returns NoClipboardTool.
    _ = env.swapRemove("ZOTP_CLIP_COPY");
    try std.testing.expectError(error.NoClipboardTool, copy(io, &env, "477615"));
}
