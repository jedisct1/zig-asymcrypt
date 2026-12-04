//! Key files, stored either as raw bytes or as hex.

const std = @import("std");
const Io = std.Io;
const secureZero = std.crypto.secureZero;
const testing = std.testing;
const commitAtomic = @import("io.zig").commitAtomic;
const crypto = @import("crypto.zig");
const format = @import("format.zig");

/// The first byte of a key file.
pub const Type = enum(u8) {
    encapsulation_key = 1,
    composite = 2,
    decapsulation_seed = 3,
};

pub const Encoding = enum { raw, hex };

pub const ek_file_length = 1 + crypto.encapsulation_key_length;
pub const dk_seed_file_length = 1 + crypto.decapsulation_seed_length;
pub const composite_file_length = ek_file_length + format.PasswordBlob.encoded_length;

const max_raw_length = composite_file_length;
const max_hex_length = max_raw_length * 2;

/// Enough for any encoded key, including the line feed at the end of hex files.
pub const max_encoded_length = max_hex_length + 1;

const max_file_length = 64 * 1024;

pub const Parsed = union(Type) {
    encapsulation_key: struct {
        ek: crypto.EncapsulationKey,
        encoding: Encoding,
    },
    composite: struct {
        ek: crypto.EncapsulationKey,
        password_blob: [format.PasswordBlob.encoded_length]u8,
        encoding: Encoding,
    },
    decapsulation_seed: struct {
        seed: crypto.DecapsulationSeed,
        encoding: Encoding,
    },

    pub fn isPublic(self: Parsed) bool {
        return self == .encapsulation_key;
    }
};

pub const ParseError = error{
    UnrecognizedKeyFile,
    BodyLengthMismatch,
};

pub fn parse(bytes: []const u8) ParseError!Parsed {
    if (try parseRaw(bytes, .raw)) |parsed| return parsed;

    var trimmed_buf: [max_hex_length]u8 = undefined;
    defer secureZero(u8, &trimmed_buf);
    var trimmed_len: usize = 0;
    for (bytes) |b| {
        if (std.ascii.isWhitespace(b)) continue;
        if (trimmed_len == trimmed_buf.len) return error.UnrecognizedKeyFile;
        trimmed_buf[trimmed_len] = b;
        trimmed_len += 1;
    }

    var decoded_buf: [max_raw_length]u8 = undefined;
    defer secureZero(u8, &decoded_buf);
    const decoded = std.fmt.hexToBytes(&decoded_buf, trimmed_buf[0..trimmed_len]) catch
        return error.UnrecognizedKeyFile;
    return (try parseRaw(decoded, .hex)) orelse error.UnrecognizedKeyFile;
}

fn parseRaw(bytes: []const u8, encoding: Encoding) error{BodyLengthMismatch}!?Parsed {
    if (bytes.len == 0) return null;
    const key_type = std.enums.fromInt(Type, bytes[0]) orelse return null;
    const body = bytes[1..];
    switch (key_type) {
        .encapsulation_key => {
            if (bytes.len != ek_file_length) return error.BodyLengthMismatch;
            return .{ .encapsulation_key = .{
                .ek = body[0..crypto.encapsulation_key_length].*,
                .encoding = encoding,
            } };
        },
        .composite => {
            if (bytes.len != composite_file_length) return error.BodyLengthMismatch;
            return .{ .composite = .{
                .ek = body[0..crypto.encapsulation_key_length].*,
                .password_blob = bytes[ek_file_length..composite_file_length].*,
                .encoding = encoding,
            } };
        },
        .decapsulation_seed => {
            if (bytes.len != dk_seed_file_length) return error.BodyLengthMismatch;
            return .{ .decapsulation_seed = .{
                .seed = body[0..crypto.decapsulation_seed_length].*,
                .encoding = encoding,
            } };
        },
    }
}

pub fn encodeEncapsulationKey(
    buffer: *[max_encoded_length]u8,
    ek: *const crypto.EncapsulationKey,
    encoding: Encoding,
) []u8 {
    const raw = [_]u8{@backingInt(Type.encapsulation_key)} ++ ek.*;
    return encode(buffer, &raw, encoding);
}

pub fn encodeDecapsulationSeed(
    buffer: *[max_encoded_length]u8,
    seed: *const crypto.DecapsulationSeed,
    encoding: Encoding,
) []u8 {
    var raw = [_]u8{@backingInt(Type.decapsulation_seed)} ++ seed.*;
    defer secureZero(u8, &raw);
    return encode(buffer, &raw, encoding);
}

pub fn encodeComposite(
    buffer: *[max_encoded_length]u8,
    ek: *const crypto.EncapsulationKey,
    password_blob: *const [format.PasswordBlob.encoded_length]u8,
    encoding: Encoding,
) []u8 {
    var raw = [_]u8{@backingInt(Type.composite)} ++ ek.* ++ password_blob.*;
    defer secureZero(u8, &raw);
    return encode(buffer, &raw, encoding);
}

fn encode(buffer: *[max_encoded_length]u8, raw: []const u8, encoding: Encoding) []u8 {
    switch (encoding) {
        .raw => {
            @memcpy(buffer[0..raw.len], raw);
            return buffer[0..raw.len];
        },
        .hex => return std.fmt.bufPrint(buffer, "{x}\n", .{raw}) catch unreachable,
    }
}

pub fn parentOrCwd(path: []const u8) []const u8 {
    return Io.Dir.path.dirname(path) orelse ".";
}

pub const PermissionsError = error{InsecureKeyFilePermissions};

pub fn checkPermissions(mode: u32, allow_insecure: bool) PermissionsError!void {
    if (!allow_insecure and mode & 0o077 != 0) return error.InsecureKeyFilePermissions;
}

pub const File = struct {
    key: Parsed,
    /// Always 0 on systems without POSIX permissions.
    mode: u32,
};

pub fn readFile(io: Io, path: []const u8) !File {
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    const mode = fileMode(try file.stat(io));

    var contents: [max_file_length + 1]u8 = undefined;
    defer secureZero(u8, &contents);
    var reader = file.reader(io, &.{});
    const len = reader.interface.readSliceShort(&contents) catch |err| switch (err) {
        error.ReadFailed => return reader.err orelse error.ReadFailed,
    };
    if (len > max_file_length) return error.UnrecognizedKeyFile;

    return .{ .key = try parse(contents[0..len]), .mode = mode };
}

fn fileMode(stat: Io.File.Stat) u32 {
    if (comptime !@hasDecl(Io.File.Permissions, "toMode")) return 0;
    return @intCast(stat.permissions.toMode() & 0o777);
}

/// The file only appears once it's complete.
pub fn writeFile(io: Io, path: []const u8, bytes: []const u8, mode: u32, replace: bool) !void {
    const dir = try Io.Dir.cwd().openDir(io, parentOrCwd(path), .{});
    defer dir.close(io);

    const permissions: Io.File.Permissions = if (comptime @hasDecl(Io.File.Permissions, "fromMode"))
        .fromMode(@intCast(mode))
    else
        .default_file;

    var atomic = try dir.createFileAtomic(io, Io.Dir.path.basename(path), .{
        .permissions = permissions,
        .replace = replace,
    });
    defer atomic.deinit(io);

    var buffer: [8192]u8 = undefined;
    defer secureZero(u8, &buffer);
    var file_writer = atomic.file.writer(io, &buffer);
    try file_writer.interface.writeAll(bytes);
    try file_writer.interface.flush();
    try commitAtomic(io, &atomic, replace);
}

test "parse raw EK" {
    const ek: crypto.EncapsulationKey = @splat(7);
    var buffer: [max_encoded_length]u8 = undefined;
    const encoded = encodeEncapsulationKey(&buffer, &ek, .raw);
    try testing.expectEqual(ek_file_length, encoded.len);
    try testing.expectEqual(@backingInt(Type.encapsulation_key), encoded[0]);
    const parsed = try parse(encoded);
    try testing.expectEqualSlices(u8, &ek, &parsed.encapsulation_key.ek);
    try testing.expectEqual(.raw, parsed.encapsulation_key.encoding);
}

test "parse raw DK seed" {
    const seed: crypto.DecapsulationSeed = @splat(0x5a);
    var buffer: [max_encoded_length]u8 = undefined;
    const encoded = encodeDecapsulationSeed(&buffer, &seed, .raw);
    try testing.expectEqual(dk_seed_file_length, encoded.len);
    try testing.expectEqual(@backingInt(Type.decapsulation_seed), encoded[0]);
    const parsed = try parse(encoded);
    try testing.expectEqualSlices(u8, &seed, &parsed.decapsulation_seed.seed);
    try testing.expectEqual(.raw, parsed.decapsulation_seed.encoding);
}

test "parse raw composite" {
    const ek: crypto.EncapsulationKey = @splat(0xa5);
    const blob: [format.PasswordBlob.encoded_length]u8 = @splat(0x33);
    var buffer: [max_encoded_length]u8 = undefined;
    const encoded = encodeComposite(&buffer, &ek, &blob, .raw);
    try testing.expectEqual(composite_file_length, encoded.len);
    try testing.expectEqual(@backingInt(Type.composite), encoded[0]);
    const parsed = try parse(encoded);
    try testing.expectEqualSlices(u8, &ek, &parsed.composite.ek);
    try testing.expectEqualSlices(u8, &blob, &parsed.composite.password_blob);
    try testing.expectEqual(.raw, parsed.composite.encoding);
}

test "parse hex EK" {
    const ek: crypto.EncapsulationKey = @splat(0x11);
    var buffer: [max_encoded_length]u8 = undefined;
    const parsed = try parse(encodeEncapsulationKey(&buffer, &ek, .hex));
    try testing.expectEqualSlices(u8, &ek, &parsed.encapsulation_key.ek);
    try testing.expectEqual(.hex, parsed.encapsulation_key.encoding);
}

test "parse hex DK seed" {
    const seed: crypto.DecapsulationSeed = @splat(0x99);
    var buffer: [max_encoded_length]u8 = undefined;
    const encoded = encodeDecapsulationSeed(&buffer, &seed, .hex);
    for (encoded) |b| try testing.expect(std.ascii.isHex(b) or b == '\n');
    const parsed = try parse(encoded);
    try testing.expectEqualSlices(u8, &seed, &parsed.decapsulation_seed.seed);
    try testing.expectEqual(.hex, parsed.decapsulation_seed.encoding);
}

test "parse hex composite with surrounding whitespace" {
    const gpa = testing.allocator;
    const ek: crypto.EncapsulationKey = @splat(0x22);
    const blob: [format.PasswordBlob.encoded_length]u8 = @splat(0x44);
    var buffer: [max_encoded_length]u8 = undefined;
    const encoded = encodeComposite(&buffer, &ek, &blob, .hex);
    const padded = try std.mem.concat(gpa, u8, &.{ "   ", encoded, "\n  \n" });
    defer gpa.free(padded);
    const parsed = try parse(padded);
    try testing.expectEqualSlices(u8, &ek, &parsed.composite.ek);
    try testing.expectEqualSlices(u8, &blob, &parsed.composite.password_blob);
    try testing.expectEqual(.hex, parsed.composite.encoding);
}

test "rejects short input" {
    try testing.expectError(error.UnrecognizedKeyFile, parse(""));
    try testing.expectError(
        error.BodyLengthMismatch,
        parse(&.{ @backingInt(Type.decapsulation_seed), 1, 2, 3 }),
    );
}

test "rejects DK seed wrong length" {
    var bytes: [dk_seed_file_length + 1]u8 = @splat(0);
    bytes[0] = @backingInt(Type.decapsulation_seed);
    try testing.expectError(error.BodyLengthMismatch, parse(bytes[0 .. dk_seed_file_length - 1]));
    try testing.expectError(error.BodyLengthMismatch, parse(&bytes));
}

test "rejects unknown type" {
    var bytes: [ek_file_length]u8 = @splat(0);
    bytes[0] = 0xff;
    try testing.expectError(error.UnrecognizedKeyFile, parse(&bytes));
}

test "EK is public" {
    const ek: crypto.EncapsulationKey = @splat(0);
    var buffer: [max_encoded_length]u8 = undefined;
    const parsed = try parse(encodeEncapsulationKey(&buffer, &ek, .raw));
    try testing.expect(parsed.isPublic());
}

test "DK seed is not public" {
    const seed: crypto.DecapsulationSeed = @splat(0);
    var buffer: [max_encoded_length]u8 = undefined;
    const parsed = try parse(encodeDecapsulationSeed(&buffer, &seed, .raw));
    try testing.expect(!parsed.isPublic());
}

test "composite is not public" {
    const ek: crypto.EncapsulationKey = @splat(0);
    const blob: [format.PasswordBlob.encoded_length]u8 = @splat(0);
    var buffer: [max_encoded_length]u8 = undefined;
    const parsed = try parse(encodeComposite(&buffer, &ek, &blob, .raw));
    try testing.expect(!parsed.isPublic());
}
