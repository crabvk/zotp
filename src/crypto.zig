const std = @import("std");
const Allocator = std.mem.Allocator;
const Aes128 = std.crypto.core.aes.Aes128;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const salted_prefix = "Salted__";
pub const block_size: usize = 16;
pub const salt_size: usize = 8;
pub const header_size: usize = salted_prefix.len + salt_size; // 16 bytes

pub const CryptoError = error{
    InvalidHeader,
    InvalidCiphertextLength,
    InvalidPasswordOrPadding,
    OutOfMemory,
};

/// Allocator wrapper that wipes memory with `std.crypto.secureZero` before freeing
/// and forces relocations/shrinks through alloc+copy+free so stale buffers never
/// retain plaintext secrets.
pub const ZeroingAllocator = struct {
    child: Allocator,

    pub fn init(child: Allocator) ZeroingAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *ZeroingAllocator) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len < memory.len) return false;
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        _ = ctx;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        return null;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        std.crypto.secureZero(u8, memory);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

/// Returns true if `data` begins with OpenSSL's `"Salted__"` header.
pub fn isEncrypted(data: []const u8) bool {
    return std.mem.startsWith(u8, data, salted_prefix);
}

const KeyIv = struct {
    key: [block_size]u8,
    iv: [block_size]u8,

    fn zeroize(self: *KeyIv) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
    }
};

/// OpenSSL single-pass EVP_BytesToKey with SHA-256 (matching `openssl enc -aes-128-cbc -md sha256`
/// and `~/src/gauth/gauth/gauth.go`):
///   digest = SHA256(passphrase || salt)
///   key = digest[0..16], iv = digest[16..32]
fn deriveKeyAndIv(passphrase: []const u8, salt: *const [salt_size]u8) KeyIv {
    var hasher = Sha256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    hasher.update(passphrase);
    hasher.update(salt);
    var digest: [Sha256.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    hasher.final(&digest);

    return .{
        .key = digest[0..block_size].*,
        .iv = digest[block_size .. block_size * 2].*,
    };
}

/// Encrypts `plaintext` with AES-128-CBC + PKCS#7 padding in OpenSSL's `Salted__` format.
/// Uses the caller-provided random 8-byte `salt`.
pub fn encrypt(
    allocator: Allocator,
    salt: *const [salt_size]u8,
    passphrase: []const u8,
    plaintext: []const u8,
) Allocator.Error![]u8 {
    var key_iv = deriveKeyAndIv(passphrase, salt);
    defer key_iv.zeroize();

    var ctx = Aes128.initEnc(key_iv.key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));

    const pad_len: usize = block_size - (plaintext.len % block_size);
    const padded_len: usize = plaintext.len + pad_len;

    const out = try allocator.alloc(u8, header_size + padded_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }

    @memcpy(out[0..salted_prefix.len], salted_prefix);
    @memcpy(out[salted_prefix.len..header_size], salt);

    var prev: [block_size]u8 = key_iv.iv;
    defer std.crypto.secureZero(u8, &prev);

    var block_in: [block_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &block_in);

    var offset: usize = 0;
    while (offset < padded_len) : (offset += block_size) {
        for (0..block_size) |i| {
            const pt_byte: u8 = if (offset + i < plaintext.len)
                plaintext[offset + i]
            else
                @intCast(pad_len);
            block_in[i] = pt_byte ^ prev[i];
        }
        const dst: *[block_size]u8 = out[header_size + offset ..][0..block_size];
        ctx.encrypt(dst, &block_in);
        prev = dst.*;
    }

    return out;
}

/// Decrypts OpenSSL `Salted__` AES-128-CBC + PKCS#7 ciphertext.
/// Caller owns the returned plaintext slice and must wipe it with `std.crypto.secureZero`.
pub fn decrypt(allocator: Allocator, passphrase: []const u8, data: []const u8) CryptoError![]u8 {
    if (data.len < header_size or !isEncrypted(data)) {
        return error.InvalidHeader;
    }

    const ciphertext = data[header_size..];
    if (ciphertext.len == 0 or (ciphertext.len % block_size) != 0) {
        return error.InvalidCiphertextLength;
    }

    const salt: *const [salt_size]u8 = data[salted_prefix.len..header_size][0..salt_size];
    var key_iv = deriveKeyAndIv(passphrase, salt);
    defer key_iv.zeroize();

    var ctx = Aes128.initDec(key_iv.key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));

    const plain = try allocator.alloc(u8, ciphertext.len);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }

    var prev: [block_size]u8 = key_iv.iv;
    defer std.crypto.secureZero(u8, &prev);

    var dec_block: [block_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &dec_block);

    var offset: usize = 0;
    while (offset < ciphertext.len) : (offset += block_size) {
        const ct_block: *const [block_size]u8 = ciphertext[offset..][0..block_size];
        ctx.decrypt(&dec_block, ct_block);
        for (0..block_size) |i| {
            plain[offset + i] = dec_block[i] ^ prev[i];
        }
        prev = ct_block.*;
    }

    // Validate PKCS#7 padding (constant-time over the last block).
    const pad_byte = plain[plain.len - 1];
    if (pad_byte == 0 or pad_byte > block_size) {
        return error.InvalidPasswordOrPadding;
    }

    const pad_len: usize = pad_byte;
    var diff: u8 = 0;
    const pad_start = plain.len - pad_len;
    for (plain[pad_start..]) |b| {
        diff |= (b ^ pad_byte);
    }
    if (diff != 0) {
        return error.InvalidPasswordOrPadding;
    }

    // Copy exact unpadded plaintext out; `defer` wipes and frees `plain`.
    return try allocator.dupe(u8, plain[0..pad_start]);
}

test "decrypt OpenSSL-generated testdata/accounts.json.enc" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const expected = try std.Io.Dir.cwd().readFileAlloc(io, "testdata/accounts.json", allocator, .limited(1024 * 1024));
    defer allocator.free(expected);

    const encrypted = try std.Io.Dir.cwd().readFileAlloc(io, "testdata/accounts.json.enc", allocator, .limited(1024 * 1024));
    defer allocator.free(encrypted);

    try std.testing.expect(isEncrypted(encrypted));
    try std.testing.expect(!isEncrypted(expected));

    const decrypted = try decrypt(allocator, "x", encrypted);
    defer {
        std.crypto.secureZero(u8, decrypted);
        allocator.free(decrypted);
    }

    try std.testing.expectEqualSlices(u8, expected, decrypted);
}

test "encrypt and decrypt round-trip across block boundaries" {
    const allocator = std.testing.allocator;
    const salt: [salt_size]u8 = "12345678".*;
    const cases = [_][]const u8{
        "",
        "a",
        "0123456789abcdef", // exact 16-byte block
        "0123456789abcdefg", // 17 bytes
        "[\n  \"otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example\"\n]\n",
    };

    for (cases) |plain| {
        const ct = try encrypt(allocator, &salt, "my-secret-pass", plain);
        defer allocator.free(ct);

        try std.testing.expect(isEncrypted(ct));
        const dec = try decrypt(allocator, "my-secret-pass", ct);
        defer {
            std.crypto.secureZero(u8, dec);
            allocator.free(dec);
        }
        try std.testing.expectEqualSlices(u8, plain, dec);
    }
}

test "decrypt rejects wrong password, truncated, and non-block-aligned data" {
    const allocator = std.testing.allocator;
    const salt: [salt_size]u8 = "abcdefgh".*;

    const ct = try encrypt(allocator, &salt, "correct-pass", "hello world");
    defer allocator.free(ct);

    try std.testing.expectError(error.InvalidPasswordOrPadding, decrypt(allocator, "wrong-pass", ct));
    try std.testing.expectError(error.InvalidHeader, decrypt(allocator, "correct-pass", "short"));
    try std.testing.expectError(error.InvalidHeader, decrypt(allocator, "correct-pass", "NotSalt_123456780123456789abcdef"));
    try std.testing.expectError(error.InvalidCiphertextLength, decrypt(allocator, "correct-pass", ct[0 .. ct.len - 1]));
    try std.testing.expectError(error.InvalidCiphertextLength, decrypt(allocator, "correct-pass", "Salted__12345678"));
}
