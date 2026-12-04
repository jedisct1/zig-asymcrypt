//! Password input, and key derivation from passwords.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Environ = std.process.Environ;
const Io = std.Io;
const argon2 = std.crypto.pwhash.argon2;
const secureZero = std.crypto.secureZero;
const testing = std.testing;
const crypto = @import("crypto.zig");
const terminal = @import("terminal.zig");
const Argon2Meta = @import("format.zig").Argon2Meta;

const environ_key = "ASYMCRYPT_PASSWORD";

pub const default_params: argon2.Params = .moderate_2id;

pub const ResolveError = error{
    Argon2MemTooSmall,
    Argon2MemTooLarge,
    Argon2ItersTooSmall,
    Argon2ItersTooLarge,
    Argon2LanesTooSmall,
    Argon2LanesTooLarge,
};

/// Parameters that are `null` get their default value.
pub fn resolveParams(
    mem_kib: ?u32,
    iterations: ?u32,
    parallelism: ?u32,
) ResolveError!argon2.Params {
    const m = mem_kib orelse default_params.m;
    const t = iterations orelse default_params.t;
    const p = parallelism orelse default_params.p;
    if (p == 0) return error.Argon2LanesTooSmall;
    if (p > Argon2Meta.max_parallelism) return error.Argon2LanesTooLarge;
    if (m < p * Argon2Meta.min_mem_kib_per_lane) return error.Argon2MemTooSmall;
    if (m > Argon2Meta.max_mem_kib) return error.Argon2MemTooLarge;
    if (t == 0) return error.Argon2ItersTooSmall;
    if (t > Argon2Meta.max_iterations) return error.Argon2ItersTooLarge;
    return .{ .t = t, .m = m, .p = @intCast(p) };
}

pub fn deriveKey(
    gpa: Allocator,
    io: Io,
    password: []const u8,
    meta: *const Argon2Meta,
) !crypto.SharedSecret {
    const params: argon2.Params = .{
        .t = meta.iterations,
        .m = meta.mem_kib,
        .p = @intCast(meta.parallelism),
    };
    var key: crypto.SharedSecret = undefined;
    try argon2.kdf(gpa, &key, password, &meta.salt, params, .argon2id, io);
    return key;
}

pub const Source = enum { stdin, terminal };

pub const ReadOptions = struct {
    /// Ask for the password twice.
    confirm: bool = false,
    source: Source = .stdin,
};

/// Uses the `ASYMCRYPT_PASSWORD` environment variable instead of asking, if there is one.
/// Caller owns the returned memory.
pub fn read(gpa: Allocator, io: Io, environ: Environ, options: ReadOptions) ![]u8 {
    if (comptime Environ.Block == Environ.PosixBlock) {
        if (environ.getPosix(environ_key)) |value| {
            if (value.len == 0) return error.EmptyPassword;
            return gpa.dupe(u8, value);
        }
    } else {
        if (environ.getAlloc(gpa, environ_key)) |value| {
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

    const input: Io.File = switch (options.source) {
        .stdin => .stdin(),
        .terminal => Io.Dir.openFileAbsolute(io, "/dev/tty", .{}) catch
            return error.NoTerminalForPassword,
    };
    defer if (options.source == .terminal) input.close(io);

    const input_hidden = terminal.hideInput(input);
    defer if (input_hidden) terminal.showInput();

    const stderr: Io.File = .stderr();
    try stderr.writeStreamingAll(io, "Password: ");

    var line_buffer: [4096]u8 = undefined;
    defer secureZero(u8, &line_buffer);

    const line = try readLine(io, input, &line_buffer);
    if (line.len == 0) return error.EmptyPassword;
    const password = try gpa.dupe(u8, line);
    errdefer {
        secureZero(u8, password);
        gpa.free(password);
    }

    if (options.confirm) {
        try stderr.writeStreamingAll(io, "Confirm password: ");
        const confirmation = try readLine(io, input, &line_buffer);
        if (!std.mem.eql(u8, password, confirmation)) return error.PasswordsDoNotMatch;
    }
    return password;
}

/// Doesn't read past the end of the line, so that other commands can read what comes next.
fn readLine(io: Io, file: Io.File, buffer: []u8) ![]const u8 {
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

test "resolveParams defaults" {
    const expected: argon2.Params = .{ .t = 3, .m = 256 * 1024, .p = 1 };
    try testing.expectEqual(expected, try resolveParams(null, null, null));
}

test "resolveParams rejects zero" {
    try testing.expectError(error.Argon2MemTooSmall, resolveParams(0, null, null));
    try testing.expectError(error.Argon2ItersTooSmall, resolveParams(null, 0, null));
    try testing.expectError(error.Argon2LanesTooSmall, resolveParams(null, null, 0));
}

test "resolveParams rejects settings that can't work" {
    const max_m = Argon2Meta.max_mem_kib;
    const max_t = Argon2Meta.max_iterations;
    const max_p = Argon2Meta.max_parallelism;
    try testing.expectError(error.Argon2MemTooSmall, resolveParams(null, null, 40000));
    try testing.expectError(error.Argon2MemTooLarge, resolveParams(max_m + 1, null, null));
    try testing.expectError(error.Argon2ItersTooLarge, resolveParams(null, max_t + 1, null));
    try testing.expectError(error.Argon2LanesTooLarge, resolveParams(null, null, max_p + 1));
    _ = try resolveParams(max_m, max_t, max_p);
}

test "readLine leaves the next line unread" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "answers", .data = "one\r\ntwo" });
    const file = try tmp.dir.openFile(io, "answers", .{});
    defer file.close(io);

    var buffer: [8]u8 = undefined;
    try testing.expectEqualStrings("one", try readLine(io, file, &buffer));
    try testing.expectEqualStrings("two", try readLine(io, file, &buffer));
}
