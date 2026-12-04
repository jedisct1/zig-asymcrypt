const std = @import("std");
const crypto = @import("crypto.zig");
const format = @import("format.zig");
const terminal = @import("terminal.zig");

pub const DEFAULT_MEM_KIB: u32 = 256 * 1024;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 1;

pub const ResolveError = error{
    Argon2MemTooSmall,
    Argon2MemTooLarge,
    Argon2ItersTooSmall,
    Argon2ItersTooLarge,
    Argon2LanesTooSmall,
    Argon2LanesTooLarge,
};

pub fn resolveArgon2Params(
    mem_kib: ?u32,
    iterations: ?u32,
    parallelism: ?u32,
) ResolveError!struct { u32, u32, u32 } {
    const m = mem_kib orelse DEFAULT_MEM_KIB;
    const t = iterations orelse DEFAULT_ITERATIONS;
    const p = parallelism orelse DEFAULT_PARALLELISM;
    if (p == 0) return error.Argon2LanesTooSmall;
    if (p > format.MAX_ARGON2_LANES) return error.Argon2LanesTooLarge;
    if (m < p * format.MIN_ARGON2_MEM_KIB_PER_LANE) return error.Argon2MemTooSmall;
    if (m > format.MAX_ARGON2_MEM_KIB) return error.Argon2MemTooLarge;
    if (t == 0) return error.Argon2ItersTooSmall;
    if (t > format.MAX_ARGON2_ITERATIONS) return error.Argon2ItersTooLarge;
    return .{ m, t, p };
}

pub fn deriveKeyFromPassword(
    gpa: std.mem.Allocator,
    io: std.Io,
    password: []const u8,
    meta: *const format.Argon2Meta,
) !crypto.SharedSecret {
    var out: crypto.SharedSecret = undefined;
    const params: std.crypto.pwhash.argon2.Params = .{
        .t = meta.iterations,
        .m = meta.mem_kib,
        .p = @intCast(meta.parallelism),
    };
    try std.crypto.pwhash.argon2.kdf(
        gpa,
        &out,
        password,
        &meta.salt,
        params,
        .argon2id,
        io,
    );
    return out;
}

pub fn randomSalt(io: std.Io) ![16]u8 {
    var s: [16]u8 = undefined;
    try io.randomSecure(&s);
    return s;
}

pub const PasswordSource = enum { stdin, terminal };

pub fn readPassword(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: std.process.Environ,
    prompt: []const u8,
    confirm: bool,
    source: PasswordSource,
) ![]u8 {
    if (comptime std.process.Environ.Block == std.process.Environ.PosixBlock) {
        if (environ.getPosix("ASYMCRYPT_PASSWORD")) |value| {
            if (value.len == 0) return error.EmptyPassword;
            return gpa.dupe(u8, value);
        }
    } else {
        if (environ.getAlloc(gpa, "ASYMCRYPT_PASSWORD")) |value| {
            if (value.len == 0) {
                gpa.free(value);
                return error.EmptyPassword;
            }
            return value;
        } else |err| switch (err) {
            error.EnvironmentVariableMissing => {},
            else => |e| return e,
        }
    }

    const input = switch (source) {
        .stdin => std.Io.File.stdin(),
        .terminal => std.Io.Dir.openFileAbsolute(io, "/dev/tty", .{}) catch return error.NoTerminalForPassword,
    };
    defer if (source == .terminal) input.close(io);

    const input_hidden = terminal.hideInput(input);
    defer if (input_hidden) terminal.showInput();

    const stderr = std.Io.File.stderr();
    try stderr.writeStreamingAll(io, prompt);

    var line_buffer: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &line_buffer);

    const first_line = try readLine(io, input, &line_buffer);
    if (first_line.len == 0) return error.EmptyPassword;
    const first = try gpa.dupe(u8, first_line);
    errdefer {
        std.crypto.secureZero(u8, first);
        gpa.free(first);
    }

    if (confirm) {
        try stderr.writeStreamingAll(io, "Confirm password: ");
        const second_line = try readLine(io, input, &line_buffer);
        if (!std.mem.eql(u8, first, second_line)) return error.PasswordsDoNotMatch;
    }
    return first;
}

/// Doesn't read past the end of the line, so that other commands can read what comes next.
fn readLine(io: std.Io, file: std.Io.File, buffer: []u8) ![]const u8 {
    var len: usize = 0;
    while (len < buffer.len) {
        const n = file.readStreaming(io, &.{buffer[len..][0..1]}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => |e| return e,
        };
        if (n == 0) continue;
        if (buffer[len] == '\n') break;
        len += 1;
    } else return error.PasswordTooLong;
    return std.mem.trimEnd(u8, buffer[0..len], "\r");
}

test "resolveArgon2Params defaults" {
    const r = try resolveArgon2Params(null, null, null);
    try std.testing.expectEqual(DEFAULT_MEM_KIB, r[0]);
    try std.testing.expectEqual(DEFAULT_ITERATIONS, r[1]);
    try std.testing.expectEqual(DEFAULT_PARALLELISM, r[2]);
}

test "resolveArgon2Params rejects zero" {
    try std.testing.expectError(error.Argon2MemTooSmall, resolveArgon2Params(0, null, null));
    try std.testing.expectError(error.Argon2ItersTooSmall, resolveArgon2Params(null, 0, null));
    try std.testing.expectError(error.Argon2LanesTooSmall, resolveArgon2Params(null, null, 0));
}

test "resolveArgon2Params rejects settings that can't work" {
    try std.testing.expectError(error.Argon2MemTooSmall, resolveArgon2Params(null, null, 40000));
    try std.testing.expectError(error.Argon2MemTooLarge, resolveArgon2Params(format.MAX_ARGON2_MEM_KIB + 1, null, null));
    try std.testing.expectError(error.Argon2ItersTooLarge, resolveArgon2Params(null, format.MAX_ARGON2_ITERATIONS + 1, null));
    try std.testing.expectError(error.Argon2LanesTooLarge, resolveArgon2Params(null, null, format.MAX_ARGON2_LANES + 1));
    _ = try resolveArgon2Params(format.MAX_ARGON2_MEM_KIB, format.MAX_ARGON2_ITERATIONS, format.MAX_ARGON2_LANES);
}

test "readLine leaves the next line unread" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "answers", .data = "one\r\ntwo" });
    const file = try tmp.dir.openFile(io, "answers", .{});
    defer file.close(io);

    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualStrings("one", try readLine(io, file, &buffer));
    try std.testing.expectEqualStrings("two", try readLine(io, file, &buffer));
}
