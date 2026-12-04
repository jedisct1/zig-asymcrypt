//! The `init`, `encrypt` and `decrypt` commands.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Environ = std.process.Environ;
const Io = std.Io;
const secureZero = std.crypto.secureZero;
const cli = @import("cli.zig");
const crypto = @import("crypto.zig");
const format = @import("format.zig");
const key = @import("key.zig");
const password = @import("password.zig");
const Input = @import("io.zig").Input;
const Output = @import("io.zig").Output;

pub fn runInit(gpa: Allocator, io: Io, environ: Environ, args: cli.InitArgs) !void {
    if (args.password and args.recovery_out != null) return error.RecoveryOutWithPassword;
    if (!args.password and args.recovery_out == null) return error.RecoveryOutRequired;
    if (!args.password and
        (args.argon2_mem != null or args.argon2_iters != null or args.argon2_lanes != null))
        return error.Argon2FlagsRequirePassword;

    const encoding: key.Encoding = if (args.hex) .hex else .raw;

    try checkParentDir(io, args.out);
    if (args.recovery_out) |recovery_out| {
        try checkParentDir(io, recovery_out);
        if (try pathsEqual(args.out, recovery_out)) return error.SamePathForCurrentAndRecovery;
    }

    const key_pair: crypto.Kem.KeyPair = try .generate(io);
    const ek = key_pair.public_key.toBytes();
    var seed = key_pair.secret_key.toBytes();
    defer secureZero(u8, &seed);

    var device_buf: [key.max_encoded_length]u8 = undefined;
    if (args.password) {
        defer secureZero(u8, &device_buf);
        const params = try password.resolveParams(
            args.argon2_mem,
            args.argon2_iters,
            args.argon2_lanes,
        );
        var meta: format.Argon2Meta = .{
            .salt = undefined,
            .mem_kib = params.m,
            .iterations = params.t,
            .parallelism = params.p,
        };
        try io.randomSecure(&meta.salt);

        const pw = try password.read(gpa, io, environ, .{ .confirm = true });
        defer {
            secureZero(u8, pw);
            gpa.free(pw);
        }
        var argon2_key = try password.deriveKey(gpa, io, pw, &meta);
        defer secureZero(u8, &argon2_key);

        const wrapped = crypto.wrapSeed(&argon2_key, &seed);
        const blob: format.PasswordBlob = .{
            .encrypted_seed = wrapped.encrypted_seed,
            .seed_tag = wrapped.tag,
            .argon2 = meta,
        };
        const device_bytes = key.encodeComposite(&device_buf, &ek, &blob.toBytes(), encoding);
        try key.writeFile(io, args.out, device_bytes, 0o600, false);
    } else {
        const recovery_out = args.recovery_out.?;
        var recovery_buf: [key.max_encoded_length]u8 = undefined;
        defer secureZero(u8, &recovery_buf);
        const recovery_bytes = key.encodeDecapsulationSeed(&recovery_buf, &seed, encoding);
        try key.writeFile(io, recovery_out, recovery_bytes, 0o600, false);
        errdefer Io.Dir.cwd().deleteFile(io, recovery_out) catch {};

        const device_bytes = key.encodeEncapsulationKey(&device_buf, &ek, encoding);
        try key.writeFile(io, args.out, device_bytes, 0o644, false);
    }
}

fn checkParentDir(io: Io, path: []const u8) !void {
    const dir = try Io.Dir.cwd().openDir(io, key.parentOrCwd(path), .{});
    dir.close(io);
}

fn pathsEqual(a: []const u8, b: []const u8) !bool {
    var a_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var b_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var a_fba: std.heap.FixedBufferAllocator = .init(&a_buf);
    var b_fba: std.heap.FixedBufferAllocator = .init(&b_buf);
    const a_resolved = try Io.Dir.path.resolve(a_fba.allocator(), &.{a});
    const b_resolved = try Io.Dir.path.resolve(b_fba.allocator(), &.{b});
    return std.mem.eql(u8, a_resolved, b_resolved);
}

const ChunkCipher = struct {
    key: *const crypto.CipherKey,
    base_nonce: *const crypto.Nonce,
    /// Starts with the encoded header.
    ad_buf: *[format.max_chunk_ad_length]u8,
    header_len: usize,
    chunk_size: usize,

    fn updateAd(self: ChunkCipher, chunk_index: u64, framing: format.ChunkFraming) []const u8 {
        const trailer = self.ad_buf[self.header_len..][0..format.chunk_ad_trailer_length];
        format.writeChunkAdTrailer(trailer, chunk_index, framing);
        return self.ad_buf[0 .. self.header_len + format.chunk_ad_trailer_length];
    }
};

pub fn runEncrypt(gpa: Allocator, io: Io, args: cli.EncryptArgs) !void {
    try cli.validateChunkSize(args.chunk_size);

    const key_file = try key.readFile(io, args.key_file);

    var password_blob: ?format.PasswordBlob = null;
    const ek = switch (key_file.key) {
        .encapsulation_key => |parsed| parsed.ek,
        .composite => |parsed| ek: {
            try key.checkPermissions(key_file.mode, args.insecure_perms);
            password_blob = try .fromBytes(&parsed.password_blob);
            break :ek parsed.ek;
        },
        .decapsulation_seed => return error.KeyFileIsDkSeed,
    };

    var input: Input = try .open(gpa, io, args.input);
    defer input.deinit(gpa, io);
    var output: Output = try .open(gpa, io, args.output, args.force);
    defer output.deinit(gpa, io);

    const public_key: crypto.Kem.PublicKey = .fromBytes(&ek);
    var encapsulated = try public_key.encaps(io);
    defer secureZero(u8, &encapsulated.shared_secret);

    var file_nonce: crypto.FileNonce = undefined;
    try io.randomSecure(&file_nonce);

    const header: format.Header = .{
        .chunk_size = args.chunk_size,
        .file_nonce = file_nonce,
        .kem_ciphertext = encapsulated.ciphertext,
        .password_blob = password_blob,
    };

    var ad_buf: [format.max_chunk_ad_length]u8 = undefined;
    const header_bytes = header.encode(ad_buf[0..format.Header.max_encoded_length]);
    try output.writer().writeAll(header_bytes);

    var secrets = crypto.deriveFileSecrets(&encapsulated.shared_secret, &file_nonce);
    defer secureZero(u8, std.mem.asBytes(&secrets));

    const cipher: ChunkCipher = .{
        .key = &secrets.key,
        .base_nonce = &secrets.base_nonce,
        .ad_buf = &ad_buf,
        .header_len = header_bytes.len,
        .chunk_size = args.chunk_size,
    };
    try encryptChunks(gpa, cipher, input.reader(), output.writer());

    try output.commit(io);
}

fn encryptChunks(
    gpa: Allocator,
    cipher: ChunkCipher,
    reader: *Io.Reader,
    writer: *Io.Writer,
) !void {
    const buf = try gpa.alloc(u8, cipher.chunk_size);
    defer gpa.free(buf);

    var chunk_index: u64 = 0;
    while (true) {
        const len = try reader.readSliceShort(buf);
        const is_final = len < buf.len or at_end: {
            _ = reader.peekByte() catch |err| switch (err) {
                error.EndOfStream => break :at_end true,
                else => |e| return e,
            };
            break :at_end false;
        };
        try writeChunk(cipher, writer, chunk_index, buf[0..len], is_final);
        if (is_final) return;
        chunk_index = std.math.add(u64, chunk_index, 1) catch return error.ChunkIndexOverflow;
    }
}

fn writeChunk(
    cipher: ChunkCipher,
    writer: *Io.Writer,
    chunk_index: u64,
    buf: []u8,
    is_final: bool,
) !void {
    const framing: format.ChunkFraming = .{
        .plain_len = std.math.cast(u32, buf.len) orelse return error.ChunkPlainLenTooLarge,
        .is_final = is_final,
    };
    const framing_bytes = framing.toBytes();
    const ad = cipher.updateAd(chunk_index, framing);
    const nonce = crypto.deriveChunkNonce(cipher.base_nonce, chunk_index);
    const tag = crypto.encryptChunkInPlace(cipher.key, &nonce, buf, ad);
    var data: [3][]const u8 = .{ &framing_bytes, buf, &tag };
    try writer.writeVecAll(&data);
}

pub fn runDecrypt(gpa: Allocator, io: Io, environ: Environ, args: cli.DecryptArgs) !void {
    var recovery_seed: ?crypto.DecapsulationSeed = null;
    defer if (recovery_seed) |*seed| secureZero(u8, seed);

    if (args.password) {
        if (args.key_file != null) return error.KeyFilePasswordConflict;
    } else {
        const path = args.key_file orelse return error.NoKeyOrPassword;
        const key_file = try key.readFile(io, path);
        switch (key_file.key) {
            .decapsulation_seed => |parsed| {
                try key.checkPermissions(key_file.mode, args.insecure_perms);
                recovery_seed = parsed.seed;
            },
            .encapsulation_key => return error.KeyFileIsEk,
            .composite => return error.KeyFileIsComposite,
        }
    }

    var input: Input = try .open(gpa, io, args.input);
    defer input.deinit(gpa, io);

    var ad_buf: [format.max_chunk_ad_length]u8 = undefined;
    const parsed_header = try format.Header.read(
        input.reader(),
        ad_buf[0..format.Header.max_encoded_length],
    );
    const header = parsed_header.header;

    var shared_secret: crypto.SharedSecret = undefined;
    defer secureZero(u8, &shared_secret);

    if (recovery_seed) |seed| {
        const secret_key: crypto.Kem.SecretKey = .fromBytes(&seed);
        shared_secret = try secret_key.decaps(&header.kem_ciphertext);
    } else {
        const blob = header.password_blob orelse return error.NotPasswordMode;
        const pw = try password.read(gpa, io, environ, .{
            .source = if (input.is_stdin) .terminal else .stdin,
        });
        defer {
            secureZero(u8, pw);
            gpa.free(pw);
        }
        var argon2_key = try password.deriveKey(gpa, io, pw, &blob.argon2);
        defer secureZero(u8, &argon2_key);

        var seed = crypto.unwrapSeed(&argon2_key, &blob.encrypted_seed, &blob.seed_tag) catch
            return error.WrongPassword;
        defer secureZero(u8, &seed);

        const secret_key: crypto.Kem.SecretKey = .fromBytes(&seed);
        shared_secret = try secret_key.decaps(&header.kem_ciphertext);
    }

    var secrets = crypto.deriveFileSecrets(&shared_secret, &header.file_nonce);
    defer secureZero(u8, std.mem.asBytes(&secrets));

    var output: Output = try .open(gpa, io, args.output, args.force);
    defer output.deinit(gpa, io);

    const cipher: ChunkCipher = .{
        .key = &secrets.key,
        .base_nonce = &secrets.base_nonce,
        .ad_buf = &ad_buf,
        .header_len = parsed_header.raw_bytes.len,
        .chunk_size = header.chunk_size,
    };
    try decryptChunks(gpa, cipher, input.reader(), output.writer());

    try output.commit(io);
}

fn decryptChunks(
    gpa: Allocator,
    cipher: ChunkCipher,
    reader: *Io.Reader,
    writer: *Io.Writer,
) !void {
    const buf = try gpa.alloc(u8, cipher.chunk_size);
    defer gpa.free(buf);

    var chunk_index: u64 = 0;
    while (true) {
        var framing_bytes: [format.ChunkFraming.encoded_length]u8 = undefined;
        try reader.readSliceAll(&framing_bytes);
        const framing: format.ChunkFraming = try .fromBytes(&framing_bytes);
        if (framing.plain_len > buf.len) return error.ChunkPlainLenExceedsChunkSize;
        if (!framing.is_final and framing.plain_len != buf.len) return error.NonFinalChunkBadLength;

        const chunk = buf[0..framing.plain_len];
        try reader.readSliceAll(chunk);
        var tag: crypto.Tag = undefined;
        try reader.readSliceAll(&tag);

        const nonce = crypto.deriveChunkNonce(cipher.base_nonce, chunk_index);
        const ad = cipher.updateAd(chunk_index, framing);
        try crypto.decryptChunkInPlace(cipher.key, &nonce, chunk, &tag, ad);
        try writer.writeAll(chunk);

        if (framing.is_final) {
            var probe: [1]u8 = undefined;
            if (try reader.readSliceShort(&probe) != 0) return error.TrailingBytesAfterFinal;
            return;
        }
        chunk_index = std.math.add(u64, chunk_index, 1) catch return error.ChunkIndexOverflow;
    }
}
