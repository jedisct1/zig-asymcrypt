//! The encrypted file format: a header, followed by authenticated chunks.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;
const crypto = @import("crypto.zig");

pub const magic = "ASYMCRY\x00";
pub const version: u8 = 1;
pub const alg_aegis_128x2: u8 = 1;
pub const kdf_argon2id: u8 = 1;
pub const password_blob_flag: u8 = 1;
pub const final_chunk_flag: u8 = 1;

pub const default_chunk_size = 1024 * 1024;
pub const max_chunk_size = 64 * 1024 * 1024;

pub const Argon2Meta = struct {
    salt: [salt_length]u8,
    mem_kib: u32,
    iterations: u32,
    parallelism: u32,

    pub const salt_length = 16;
    pub const encoded_length = 1 + salt_length + 4 + 4 + 4;

    pub const max_mem_kib = 2 * 1024 * 1024;
    pub const max_iterations = 64;
    pub const min_mem_kib_per_lane = 8;
    pub const max_parallelism = max_mem_kib / min_mem_kib_per_lane;

    pub fn toBytes(self: Argon2Meta) [encoded_length]u8 {
        var out: [encoded_length]u8 = undefined;
        out[0] = kdf_argon2id;
        out[1..17].* = self.salt;
        mem.writeInt(u32, out[17..21], self.mem_kib, .little);
        mem.writeInt(u32, out[21..25], self.iterations, .little);
        mem.writeInt(u32, out[25..29], self.parallelism, .little);
        return out;
    }

    pub const DecodeError = error{
        UnknownKdfId,
        Argon2CostTooHigh,
    };

    pub fn fromBytes(buf: *const [encoded_length]u8) DecodeError!Argon2Meta {
        if (buf[0] != kdf_argon2id) return error.UnknownKdfId;
        const meta: Argon2Meta = .{
            .salt = buf[1..17].*,
            .mem_kib = mem.readInt(u32, buf[17..21], .little),
            .iterations = mem.readInt(u32, buf[21..25], .little),
            .parallelism = mem.readInt(u32, buf[25..29], .little),
        };
        if (meta.mem_kib > max_mem_kib or
            meta.iterations > max_iterations or
            meta.parallelism > max_parallelism) return error.Argon2CostTooHigh;
        return meta;
    }
};

/// A decapsulation seed encrypted with a password.
pub const PasswordBlob = struct {
    encrypted_seed: crypto.DecapsulationSeed,
    seed_tag: crypto.Tag,
    argon2: Argon2Meta,

    const seed_tag_offset = crypto.decapsulation_seed_length;
    const argon2_offset = seed_tag_offset + crypto.tag_length;

    pub const encoded_length = argon2_offset + Argon2Meta.encoded_length;

    pub fn toBytes(self: PasswordBlob) [encoded_length]u8 {
        return self.encrypted_seed ++ self.seed_tag ++ self.argon2.toBytes();
    }

    pub fn fromBytes(buf: *const [encoded_length]u8) Argon2Meta.DecodeError!PasswordBlob {
        return .{
            .encrypted_seed = buf[0..seed_tag_offset].*,
            .seed_tag = buf[seed_tag_offset..argon2_offset].*,
            .argon2 = try .fromBytes(buf[argon2_offset..]),
        };
    }
};

pub const Header = struct {
    chunk_size: u32,
    file_nonce: crypto.FileNonce,
    kem_ciphertext: crypto.KemCiphertext,
    password_blob: ?PasswordBlob,

    /// Length of a header without a password blob.
    pub const min_encoded_length =
        magic.len + 1 + 1 + 1 + 4 + crypto.file_nonce_length + 2 + crypto.kem_ciphertext_length;
    pub const max_encoded_length = min_encoded_length + PasswordBlob.encoded_length;

    pub fn encode(self: *const Header, buffer: *[max_encoded_length]u8) []u8 {
        const blob_len: u16 = if (self.password_blob != null) PasswordBlob.encoded_length else 0;
        buffer[0..8].* = magic.*;
        buffer[8] = version;
        buffer[9] = alg_aegis_128x2;
        buffer[10] = if (self.password_blob != null) password_blob_flag else 0;
        mem.writeInt(u32, buffer[11..15], self.chunk_size, .little);
        buffer[15..31].* = self.file_nonce;
        mem.writeInt(u16, buffer[31..33], blob_len, .little);
        buffer[33..min_encoded_length].* = self.kem_ciphertext;
        if (self.password_blob) |blob| buffer[min_encoded_length..].* = blob.toBytes();
        return buffer[0 .. min_encoded_length + blob_len];
    }

    pub const Parsed = struct {
        header: Header,
        /// The encoded header, as a slice of the buffer given to `read`.
        raw_bytes: []u8,
    };

    pub fn read(reader: *Io.Reader, buffer: *[max_encoded_length]u8) !Parsed {
        const fixed = buffer[0..min_encoded_length];
        try reader.readSliceAll(fixed);
        if (!mem.eql(u8, fixed[0..8], magic)) return error.BadMagic;
        if (fixed[8] != version) return error.UnsupportedVersion;
        if (fixed[9] != alg_aegis_128x2) return error.UnsupportedAlgorithm;
        const flags = fixed[10];
        if (flags & ~password_blob_flag != 0) return error.UnknownHeaderFlags;
        const chunk_size = mem.readInt(u32, fixed[11..15], .little);
        if (chunk_size == 0 or chunk_size > max_chunk_size) return error.InvalidChunkSize;
        const blob_len = mem.readInt(u16, fixed[31..33], .little);
        if (blob_len > PasswordBlob.encoded_length) return error.UnknownHeaderFlags;

        const blob_bytes = buffer[min_encoded_length..];
        if (blob_len > 0) try reader.readSliceAll(blob_bytes[0..blob_len]);

        var password_blob: ?PasswordBlob = null;
        if (flags & password_blob_flag != 0) {
            if (blob_len != PasswordBlob.encoded_length) return error.BadPasswordBlobLength;
            password_blob = try .fromBytes(blob_bytes);
        } else if (blob_len != 0) {
            return error.MetadataPresentWithoutBlobFlag;
        }

        return .{
            .header = .{
                .chunk_size = chunk_size,
                .file_nonce = fixed[15..31].*,
                .kem_ciphertext = fixed[33..].*,
                .password_blob = password_blob,
            },
            .raw_bytes = buffer[0 .. min_encoded_length + blob_len],
        };
    }
};

/// Comes before the ciphertext of every chunk.
pub const ChunkFraming = struct {
    plain_len: u32,
    is_final: bool,

    pub const encoded_length = 4 + 1;

    pub fn toBytes(self: ChunkFraming) [encoded_length]u8 {
        var out: [encoded_length]u8 = undefined;
        mem.writeInt(u32, out[0..4], self.plain_len, .little);
        out[4] = if (self.is_final) final_chunk_flag else 0;
        return out;
    }

    pub fn fromBytes(buf: *const [encoded_length]u8) error{UnknownChunkFlags}!ChunkFraming {
        const flags = buf[4];
        if (flags & ~final_chunk_flag != 0) return error.UnknownChunkFlags;
        return .{
            .plain_len = mem.readInt(u32, buf[0..4], .little),
            .is_final = flags & final_chunk_flag != 0,
        };
    }
};

/// The associated data of a chunk is the encoded header, followed by this trailer.
pub const chunk_ad_trailer_length = 8 + ChunkFraming.encoded_length;
pub const max_chunk_ad_length = Header.max_encoded_length + chunk_ad_trailer_length;

pub fn writeChunkAdTrailer(
    out: *[chunk_ad_trailer_length]u8,
    chunk_index: u64,
    framing: ChunkFraming,
) void {
    mem.writeInt(u64, out[0..8], chunk_index, .little);
    out[8..].* = framing.toBytes();
}

fn testHeaderRoundTrip(header: Header) !void {
    var encoded_buf: [Header.max_encoded_length]u8 = undefined;
    const encoded = header.encode(&encoded_buf);

    var reader: Io.Reader = .fixed(encoded);
    var read_buf: [Header.max_encoded_length]u8 = undefined;
    const parsed = try Header.read(&reader, &read_buf);
    try testing.expectEqual(header, parsed.header);
    try testing.expectEqualSlices(u8, encoded, parsed.raw_bytes);
}

test "header round-trip without password blob" {
    try testHeaderRoundTrip(.{
        .chunk_size = 64 * 1024,
        .file_nonce = @splat(0xa5),
        .kem_ciphertext = @splat(0x33),
        .password_blob = null,
    });
}

test "header round-trip with password blob" {
    try testHeaderRoundTrip(.{
        .chunk_size = default_chunk_size,
        .file_nonce = @splat(0x11),
        .kem_ciphertext = @splat(0x55),
        .password_blob = .{
            .encrypted_seed = @splat(0xaa),
            .seed_tag = @splat(0xbb),
            .argon2 = .{
                .salt = @splat(0x33),
                .mem_kib = 65536,
                .iterations = 3,
                .parallelism = 4,
            },
        },
    });
}

const test_header: Header = .{
    .chunk_size = 1024,
    .file_nonce = @splat(0),
    .kem_ciphertext = @splat(0),
    .password_blob = null,
};

test "header rejects bad magic" {
    var encoded_buf: [Header.max_encoded_length]u8 = undefined;
    const encoded = test_header.encode(&encoded_buf);
    encoded[0] = 'X';
    var reader: Io.Reader = .fixed(encoded);
    var read_buf: [Header.max_encoded_length]u8 = undefined;
    try testing.expectError(error.BadMagic, Header.read(&reader, &read_buf));
}

test "header rejects zero chunk size" {
    var encoded_buf: [Header.max_encoded_length]u8 = undefined;
    const encoded = test_header.encode(&encoded_buf);
    mem.writeInt(u32, encoded[11..15], 0, .little);
    var reader: Io.Reader = .fixed(encoded);
    var read_buf: [Header.max_encoded_length]u8 = undefined;
    try testing.expectError(error.InvalidChunkSize, Header.read(&reader, &read_buf));
}

test "header rejects oversized chunk size" {
    var encoded_buf: [Header.max_encoded_length]u8 = undefined;
    const encoded = test_header.encode(&encoded_buf);
    mem.writeInt(u32, encoded[11..15], max_chunk_size + 1, .little);
    var reader: Io.Reader = .fixed(encoded);
    var read_buf: [Header.max_encoded_length]u8 = undefined;
    try testing.expectError(error.InvalidChunkSize, Header.read(&reader, &read_buf));
}

test "password blob round-trip" {
    const blob: PasswordBlob = .{
        .encrypted_seed = @splat(0x11),
        .seed_tag = @splat(0x22),
        .argon2 = .{
            .salt = @splat(0x44),
            .mem_kib = 32768,
            .iterations = 2,
            .parallelism = 1,
        },
    };
    try testing.expectEqual(blob, try PasswordBlob.fromBytes(&blob.toBytes()));
}

test "chunk framing round-trip" {
    const encoded = [_][ChunkFraming.encoded_length]u8{
        .{ 0x39, 0x30, 0, 0, 0 },
        .{ 0x39, 0x30, 0, 0, 1 },
    };
    for (encoded, [_]bool{ false, true }) |bytes, is_final| {
        const framing: ChunkFraming = .{ .plain_len = 12345, .is_final = is_final };
        try testing.expectEqual(bytes, framing.toBytes());
        try testing.expectEqual(framing, try ChunkFraming.fromBytes(&bytes));
    }
    try testing.expectError(
        error.UnknownChunkFlags,
        ChunkFraming.fromBytes(&.{ 0, 0, 0, 0, 0x80 }),
    );
}

test "argon2 metadata rejects excessive costs" {
    const max: Argon2Meta = .{
        .salt = @splat(0x22),
        .mem_kib = Argon2Meta.max_mem_kib,
        .iterations = Argon2Meta.max_iterations,
        .parallelism = Argon2Meta.max_parallelism,
    };
    _ = try Argon2Meta.fromBytes(&max.toBytes());

    inline for (.{ "mem_kib", "iterations", "parallelism" }) |field| {
        var meta = max;
        @field(meta, field) += 1;
        try testing.expectError(error.Argon2CostTooHigh, Argon2Meta.fromBytes(&meta.toBytes()));
    }
}
