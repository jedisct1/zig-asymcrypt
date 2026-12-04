const builtin = @import("builtin");

const std = @import("std");
const Allocator = std.mem.Allocator;
const Environ = std.process.Environ;
const Io = std.Io;
const testing = std.testing;
const io = testing.io;

const asymcrypt = @import("asymcrypt");
const cli = asymcrypt.cli;
const crypto = asymcrypt.crypto;
const key = asymcrypt.key;
const pipeline = asymcrypt.pipeline;

const TmpFixture = struct {
    tmp: testing.TmpDir,
    base: []u8,

    pub fn init(gpa: Allocator) !TmpFixture {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const base = try Io.Dir.path.join(gpa, &.{ ".zig-cache", "tmp", &tmp.sub_path });
        return .{ .tmp = tmp, .base = base };
    }

    pub fn deinit(self: *TmpFixture, gpa: Allocator) void {
        gpa.free(self.base);
        self.tmp.cleanup();
    }

    pub fn path(self: *const TmpFixture, gpa: Allocator, name: []const u8) ![]u8 {
        return Io.Dir.path.join(gpa, &.{ self.base, name });
    }

    pub fn writeFile(self: *const TmpFixture, name: []const u8, data: []const u8) !void {
        try self.tmp.dir.writeFile(io, .{ .sub_path = name, .data = data });
    }

    pub fn readFile(self: *const TmpFixture, gpa: Allocator, name: []const u8) ![]u8 {
        return self.tmp.dir.readFileAlloc(io, name, gpa, .unlimited);
    }

    pub fn exists(self: *const TmpFixture, name: []const u8) bool {
        self.tmp.dir.access(io, name, .{}) catch return false;
        return true;
    }
};

fn passwordEnviron(comptime password: [:0]const u8) Environ {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) {
        @compileError("password env override not implemented for this platform in tests");
    }
    const Static = struct {
        const entry: [:0]const u8 = "ASYMCRYPT_PASSWORD=" ++ password;
        var slice = [_:null]?[*:0]const u8{entry.ptr};
    };
    return .{ .block = .{ .slice = &Static.slice } };
}

fn randomInit(out: []const u8, recovery_out: []const u8) cli.InitArgs {
    return .{ .out = out, .recovery_out = recovery_out };
}

fn randomInitHex(out: []const u8, recovery_out: []const u8) cli.InitArgs {
    var a = randomInit(out, recovery_out);
    a.hex = true;
    return a;
}

fn passwordInit(out: []const u8) cli.InitArgs {
    return .{
        .out = out,
        .password = true,
        .argon2_mem = 8 * 1024,
        .argon2_iters = 1,
        .argon2_lanes = 1,
    };
}

fn passwordInitHex(out: []const u8) cli.InitArgs {
    var a = passwordInit(out);
    a.hex = true;
    return a;
}

fn encryptArgs(key_file: []const u8, input: []const u8, output: []const u8) cli.EncryptArgs {
    return .{
        .key_file = key_file,
        .input = input,
        .output = output,
        .chunk_size = 1024,
    };
}

fn decryptKeyFileArgs(
    key_file: []const u8,
    input: []const u8,
    output: []const u8,
) cli.DecryptArgs {
    return .{
        .key_file = key_file,
        .input = input,
        .output = output,
        .force = true,
    };
}

fn decryptPasswordArgs(input: []const u8, output: []const u8) cli.DecryptArgs {
    return .{
        .password = true,
        .input = input,
        .output = output,
        .force = true,
    };
}

const empty_env: Environ = .empty;

test "init random mode writes EK and DK seed files" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "recovery.key");
    defer gpa.free(rec);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const dev_bytes = try fix.readFile(gpa, "device.key");
    defer gpa.free(dev_bytes);
    const rec_bytes = try fix.readFile(gpa, "recovery.key");
    defer gpa.free(rec_bytes);

    try testing.expectEqual(key.ek_file_length, dev_bytes.len);
    try testing.expectEqual(key.dk_seed_file_length, rec_bytes.len);
    try testing.expectEqual(@backingInt(key.Type.encapsulation_key), dev_bytes[0]);
    try testing.expectEqual(@backingInt(key.Type.decapsulation_seed), rec_bytes[0]);

    const dev_parsed = try key.parse(dev_bytes);
    const rec_parsed = try key.parse(rec_bytes);
    try testing.expect(dev_parsed.isPublic());
    try testing.expect(!rec_parsed.isPublic());
}

test "init random mode hex" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "recovery.key");
    defer gpa.free(rec);

    try pipeline.runInit(gpa, io, empty_env, randomInitHex(dev, rec));

    inline for (.{ "device.key", "recovery.key" }) |name| {
        const bytes = try fix.readFile(gpa, name);
        defer gpa.free(bytes);
        for (bytes) |b| try testing.expect(std.ascii.isHex(b) or std.ascii.isWhitespace(b));
    }
}

test "init random mode files are mode 0600/0644" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "recovery.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    if (@hasDecl(Io.File.Permissions, "toMode")) {
        const rec_stat = try fix.tmp.dir.statFile(io, "recovery.key", .{});
        try testing.expectEqual(0o600, rec_stat.permissions.toMode() & 0o777);
        const dev_stat = try fix.tmp.dir.statFile(io, "device.key", .{});
        try testing.expectEqual(0o644, dev_stat.permissions.toMode() & 0o777);
    }
}

test "password mode writes composite key" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);

    try pipeline.runInit(gpa, io, passwordEnviron("hunter2"), passwordInit(dev));
    const bytes = try fix.readFile(gpa, "device.key");
    defer gpa.free(bytes);
    try testing.expectEqual(key.composite_file_length, bytes.len);
    try testing.expectEqual(@backingInt(key.Type.composite), bytes[0]);
    const parsed = try key.parse(bytes);
    try testing.expect(!parsed.isPublic());
    try testing.expect(parsed == .composite);
}

test "init paths must differ" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const same = try fix.path(gpa, "k.key");
    defer gpa.free(same);
    try testing.expectError(
        error.SamePathForCurrentAndRecovery,
        pipeline.runInit(gpa, io, empty_env, randomInit(same, same)),
    );
    try testing.expect(!fix.exists("k.key"));
}

test "random mode requires recovery_out" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const args: cli.InitArgs = .{ .out = dev };
    try testing.expectError(error.RecoveryOutRequired, pipeline.runInit(gpa, io, empty_env, args));
    try testing.expect(!fix.exists("device.key"));
}

test "password mode rejects recovery_out" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "recovery.key");
    defer gpa.free(rec);

    var args = passwordInit(dev);
    args.recovery_out = rec;
    try testing.expectError(
        error.RecoveryOutWithPassword,
        pipeline.runInit(gpa, io, passwordEnviron("hunter2"), args),
    );
    try testing.expect(!fix.exists("device.key"));
    try testing.expect(!fix.exists("recovery.key"));
}

test "argon2 zero iters rejected" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);
    const k = try fix.path(gpa, "k.key");
    defer gpa.free(k);
    var a = passwordInit(k);
    a.argon2_iters = 0;
    try testing.expectError(
        error.Argon2ItersTooSmall,
        pipeline.runInit(gpa, io, passwordEnviron("hunter2"), a),
    );
    try testing.expect(!fix.exists("k.key"));
}

test "argon2 flag without password rejected" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);
    const dev = try fix.path(gpa, "k.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "r.key");
    defer gpa.free(rec);
    var a = randomInit(dev, rec);
    a.argon2_mem = 65536;
    try testing.expectError(
        error.Argon2FlagsRequirePassword,
        pipeline.runInit(gpa, io, empty_env, a),
    );
    try testing.expect(!fix.exists("k.key"));
    try testing.expect(!fix.exists("r.key"));
}

test "round trip recovers with offline key" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "device.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "recovery.key");
    defer gpa.free(rec);
    const plain = try fix.path(gpa, "plain.txt");
    defer gpa.free(plain);
    const cipher = try fix.path(gpa, "plain.asym");
    defer gpa.free(cipher);
    const out = try fix.path(gpa, "plain.out");
    defer gpa.free(out);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));
    try fix.writeFile("plain.txt", "hello two-file init");
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, cipher));
    try pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, cipher, out));

    const got = try fix.readFile(gpa, "plain.out");
    defer gpa.free(got);
    try testing.expectEqualStrings("hello two-file init", got);
}

test "empty round trip" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    const plain = try fix.path(gpa, "p");
    defer gpa.free(plain);
    const cipher = try fix.path(gpa, "p.enc");
    defer gpa.free(cipher);
    const out = try fix.path(gpa, "p.out");
    defer gpa.free(out);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));
    try fix.writeFile("p", "");
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, cipher));
    try pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, cipher, out));
    const got = try fix.readFile(gpa, "p.out");
    defer gpa.free(got);
    try testing.expectEqual(0, got.len);
}

test "multi-chunk round trip" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    const plain = try fix.path(gpa, "big.plain");
    defer gpa.free(plain);
    const cipher = try fix.path(gpa, "big.enc");
    defer gpa.free(cipher);
    const out = try fix.path(gpa, "big.out");
    defer gpa.free(out);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const data = try gpa.alloc(u8, 250_000);
    defer gpa.free(data);
    for (data, 0..) |*b, i| b.* = @intCast(i % 251);
    try fix.writeFile("big.plain", data);

    var args = encryptArgs(dev, plain, cipher);
    args.chunk_size = 32 * 1024;
    try pipeline.runEncrypt(gpa, io, args);
    try pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, cipher, out));

    const got = try fix.readFile(gpa, "big.out");
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, data, got);
}

test "exact chunk boundary" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    const plain = try fix.path(gpa, "b.plain");
    defer gpa.free(plain);
    const cipher = try fix.path(gpa, "b.enc");
    defer gpa.free(cipher);
    const out = try fix.path(gpa, "b.out");
    defer gpa.free(out);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));
    const chunk: u32 = 4096;
    const data = try gpa.alloc(u8, chunk * 3);
    defer gpa.free(data);
    @memset(data, 0xa5);
    try fix.writeFile("b.plain", data);

    var args = encryptArgs(dev, plain, cipher);
    args.chunk_size = chunk;
    try pipeline.runEncrypt(gpa, io, args);
    try pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, cipher, out));

    const got = try fix.readFile(gpa, "b.out");
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, data, got);
}

test "multiple independent encryptions" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);

    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    for (0..6) |i| {
        const plain_name = try std.fmt.allocPrint(gpa, "p{d}.txt", .{i});
        defer gpa.free(plain_name);
        const ct_name = try std.fmt.allocPrint(gpa, "ct{d}.bin", .{i});
        defer gpa.free(ct_name);
        const out_name = try std.fmt.allocPrint(gpa, "out{d}.bin", .{i});
        defer gpa.free(out_name);

        const plain_path = try fix.path(gpa, plain_name);
        defer gpa.free(plain_path);
        const ct_path = try fix.path(gpa, ct_name);
        defer gpa.free(ct_path);
        const out_path = try fix.path(gpa, out_name);
        defer gpa.free(out_path);

        const payload = try std.fmt.allocPrint(gpa, "payload {d}", .{i});
        defer gpa.free(payload);
        try fix.writeFile(plain_name, payload);
        try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain_path, ct_path));
        try pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, ct_path, out_path));
        const got = try fix.readFile(gpa, out_name);
        defer gpa.free(got);
        try testing.expectEqualStrings(payload, got);
    }
}

test "encrypt rejects DK seed key" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const plain = try fix.path(gpa, "p.txt");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try fix.writeFile("p.txt", "should not encrypt");

    try testing.expectError(
        error.KeyFileIsDkSeed,
        pipeline.runEncrypt(gpa, io, encryptArgs(rec, plain, ct)),
    );
    try testing.expect(!fix.exists("p.enc"));
}

test "decrypt rejects EK key" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const plain = try fix.path(gpa, "p.txt");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    const out = try fix.path(gpa, "out.bin");
    defer gpa.free(out);

    try fix.writeFile("p.txt", "hi");
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    try testing.expectError(
        error.KeyFileIsEk,
        pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(dev, ct, out)),
    );
    try testing.expect(!fix.exists("out.bin"));
}

test "wrong recovery key fails" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const plain = try fix.path(gpa, "p.txt");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try fix.writeFile("p.txt", "hello");
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    const other_dev = try fix.path(gpa, "other.dev");
    defer gpa.free(other_dev);
    const other_rec = try fix.path(gpa, "other.rec");
    defer gpa.free(other_rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(other_dev, other_rec));

    const out = try fix.path(gpa, "oops.out");
    defer gpa.free(out);
    try testing.expectError(
        error.AuthenticationFailed,
        pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(other_rec, ct, out)),
    );
}

test "tampered chunk fails authentication" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const data = try gpa.alloc(u8, 300_000);
    defer gpa.free(data);
    @memset(data, 0x42);
    try fix.writeFile("t.plain", data);

    const plain = try fix.path(gpa, "t.plain");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "t.enc");
    defer gpa.free(ct);
    var args = encryptArgs(dev, plain, ct);
    args.chunk_size = 64 * 1024;
    try pipeline.runEncrypt(gpa, io, args);

    var ct_bytes = try fix.readFile(gpa, "t.enc");
    defer gpa.free(ct_bytes);
    ct_bytes[ct_bytes.len - 30] ^= 0xff;
    try fix.writeFile("t.enc", ct_bytes);

    const out = try fix.path(gpa, "out.bin");
    defer gpa.free(out);
    try testing.expectError(
        error.AuthenticationFailed,
        pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(rec, ct, out)),
    );
    try testing.expect(!fix.exists("out.bin"));
}

test "refuse overwrite without force" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    try fix.writeFile("o.plain", "x");
    try fix.writeFile("o.enc", "existing");
    const plain = try fix.path(gpa, "o.plain");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "o.enc");
    defer gpa.free(ct);
    try testing.expectError(
        error.OutputExists,
        pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct)),
    );

    const after = try fix.readFile(gpa, "o.enc");
    defer gpa.free(after);
    try testing.expectEqualStrings("existing", after);
}

test "device key unchanged after encryption" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    const before = try fix.readFile(gpa, "dev.key");
    defer gpa.free(before);

    try fix.writeFile("p.txt", "some plaintext");
    const plain = try fix.path(gpa, "p.txt");
    defer gpa.free(plain);
    const ctp = try fix.path(gpa, "p.enc");
    defer gpa.free(ctp);
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ctp));

    const after = try fix.readFile(gpa, "dev.key");
    defer gpa.free(after);
    try testing.expectEqualSlices(u8, before, after);
}

test "password round trip" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "k.key");
    defer gpa.free(dev);
    const env = passwordEnviron("correct horse battery staple");
    try pipeline.runInit(gpa, io, env, passwordInit(dev));

    try fix.writeFile("p", "top secret backup");
    const plain = try fix.path(gpa, "p");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    const out = try fix.path(gpa, "p.dec");
    defer gpa.free(out);
    try pipeline.runDecrypt(gpa, io, env, decryptPasswordArgs(ct, out));

    const got = try fix.readFile(gpa, "p.dec");
    defer gpa.free(got);
    try testing.expectEqualStrings("top secret backup", got);
}

test "wrong password fails" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "k.key");
    defer gpa.free(dev);
    try pipeline.runInit(gpa, io, passwordEnviron("right one"), passwordInit(dev));

    try fix.writeFile("p", "x");
    const plain = try fix.path(gpa, "p");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    const out = try fix.path(gpa, "oops.out");
    defer gpa.free(out);
    try testing.expectError(
        error.WrongPassword,
        pipeline.runDecrypt(gpa, io, passwordEnviron("wrong one"), decryptPasswordArgs(ct, out)),
    );
}

test "password hex round trip" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "k.key");
    defer gpa.free(dev);
    const env = passwordEnviron("hex test pw");
    try pipeline.runInit(gpa, io, env, passwordInitHex(dev));

    const dev_bytes = try fix.readFile(gpa, "k.key");
    defer gpa.free(dev_bytes);
    for (dev_bytes) |b| try testing.expect(std.ascii.isHex(b) or std.ascii.isWhitespace(b));

    try fix.writeFile("p", "hex mode data");
    const plain = try fix.path(gpa, "p");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    const out = try fix.path(gpa, "p.dec");
    defer gpa.free(out);
    try pipeline.runDecrypt(gpa, io, env, decryptPasswordArgs(ct, out));

    const got = try fix.readFile(gpa, "p.dec");
    defer gpa.free(got);
    try testing.expectEqualStrings("hex mode data", got);
}

test "device key cannot decrypt" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const dev = try fix.path(gpa, "dev.key");
    defer gpa.free(dev);
    const rec = try fix.path(gpa, "rec.key");
    defer gpa.free(rec);
    try pipeline.runInit(gpa, io, empty_env, randomInit(dev, rec));

    try fix.writeFile("p", "secret");
    const plain = try fix.path(gpa, "p");
    defer gpa.free(plain);
    const ct = try fix.path(gpa, "p.enc");
    defer gpa.free(ct);
    try pipeline.runEncrypt(gpa, io, encryptArgs(dev, plain, ct));

    const out = try fix.path(gpa, "oops.out");
    defer gpa.free(out);
    try testing.expectError(
        error.KeyFileIsEk,
        pipeline.runDecrypt(gpa, io, empty_env, decryptKeyFileArgs(dev, ct, out)),
    );
}

test "decrypt rejects conflicting key_file and password" {
    const args: cli.DecryptArgs = .{ .key_file = "rec.key", .password = true };
    try testing.expectError(
        error.KeyFilePasswordConflict,
        pipeline.runDecrypt(testing.allocator, io, empty_env, args),
    );
}

test "oversized key file is rejected" {
    const gpa = testing.allocator;
    var fix = try TmpFixture.init(gpa);
    defer fix.deinit(gpa);

    const seed: crypto.DecapsulationSeed = @splat(7);
    var buffer: [key.max_encoded_length]u8 = undefined;
    const encoded = key.encodeDecapsulationSeed(&buffer, &seed, .hex);
    const padding: [64 * 1024]u8 = @splat(' ');
    const data = try std.mem.concat(gpa, u8, &.{ encoded, &padding });
    defer gpa.free(data);
    try fix.writeFile("huge.key", data);

    const path = try fix.path(gpa, "huge.key");
    defer gpa.free(path);
    try testing.expectError(error.UnrecognizedKeyFile, key.readFile(io, path));
}
