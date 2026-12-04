//! Key encapsulation, key derivation and chunk encryption.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;
const secureZero = std.crypto.secureZero;
const Aead = std.crypto.aead.aegis.Aegis128X2_256;
const AuthenticationError = std.crypto.errors.AuthenticationError;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const Kem = std.crypto.kem.hybrid.MlKem768X25519;

pub const file_nonce_length = 16;
pub const tag_length = Aead.tag_length;
pub const encapsulation_key_length = Kem.PublicKey.encoded_length;
pub const decapsulation_seed_length = Kem.SecretKey.encoded_length;
pub const kem_ciphertext_length = Kem.EncapsulatedSecret.ciphertext_length;

pub const CipherKey = [Aead.key_length]u8;
pub const Nonce = [Aead.nonce_length]u8;
pub const FileNonce = [file_nonce_length]u8;
pub const Tag = [tag_length]u8;
pub const SharedSecret = [Kem.EncapsulatedSecret.shared_length]u8;
pub const EncapsulationKey = [encapsulation_key_length]u8;
pub const DecapsulationSeed = [decapsulation_seed_length]u8;
pub const KemCiphertext = [kem_ciphertext_length]u8;

const file_derivation_label = "asymcrypt file derivation v1";
const dk_wrap_nonce_label = "asymcrypt dk wrap nonce v1";

fn hmacParts(key: []const u8, parts: []const []const u8) [HmacSha256.mac_length]u8 {
    var ctx = HmacSha256.init(key);
    for (parts) |part| ctx.update(part);
    var out: [HmacSha256.mac_length]u8 = undefined;
    ctx.final(&out);
    return out;
}

pub fn deriveFileSecrets(
    shared_secret: *const SharedSecret,
    file_nonce: *const FileNonce,
) struct { key: CipherKey, base_nonce: Nonce } {
    var full = hmacParts(shared_secret, &.{ file_derivation_label, file_nonce });
    defer secureZero(u8, &full);
    return .{
        .key = full[0..Aead.key_length].*,
        .base_nonce = full[Aead.key_length..][0..Aead.nonce_length].*,
    };
}

pub fn deriveChunkNonce(base_nonce: *const Nonce, chunk_index: u64) Nonce {
    var nonce = base_nonce.*;
    var index_bytes: [8]u8 = undefined;
    mem.writeInt(u64, &index_bytes, chunk_index, .little);
    for (nonce[0..8], index_bytes) |*n, i| n.* ^= i;
    return nonce;
}

fn deriveWrapSecrets(argon2_key: *const SharedSecret) struct { key: CipherKey, nonce: Nonce } {
    var full = hmacParts(argon2_key, &.{dk_wrap_nonce_label});
    defer secureZero(u8, &full);
    return .{
        .key = argon2_key[0..Aead.key_length].*,
        .nonce = full[0..Aead.nonce_length].*,
    };
}

/// Encrypts a decapsulation seed with a key derived from a password.
pub fn wrapSeed(
    argon2_key: *const SharedSecret,
    seed: *const DecapsulationSeed,
) struct { encrypted_seed: DecapsulationSeed, tag: Tag } {
    var secrets = deriveWrapSecrets(argon2_key);
    defer secureZero(u8, mem.asBytes(&secrets));
    var encrypted_seed = seed.*;
    var tag: Tag = undefined;
    Aead.encrypt(&encrypted_seed, &tag, &encrypted_seed, "", secrets.nonce, secrets.key);
    return .{ .encrypted_seed = encrypted_seed, .tag = tag };
}

pub fn unwrapSeed(
    argon2_key: *const SharedSecret,
    encrypted_seed: *const DecapsulationSeed,
    tag: *const Tag,
) AuthenticationError!DecapsulationSeed {
    var secrets = deriveWrapSecrets(argon2_key);
    defer secureZero(u8, mem.asBytes(&secrets));
    var seed = encrypted_seed.*;
    try Aead.decrypt(&seed, &seed, tag.*, "", secrets.nonce, secrets.key);
    return seed;
}

pub fn encryptChunkInPlace(
    key: *const CipherKey,
    nonce: *const Nonce,
    buf: []u8,
    ad: []const u8,
) Tag {
    var tag: Tag = undefined;
    Aead.encrypt(buf, &tag, buf, ad, nonce.*, key.*);
    return tag;
}

/// Contents of `buf` are undefined if an error is returned.
pub fn decryptChunkInPlace(
    key: *const CipherKey,
    nonce: *const Nonce,
    buf: []u8,
    tag: *const Tag,
    ad: []const u8,
) AuthenticationError!void {
    try Aead.decrypt(buf, buf, tag.*, ad, nonce.*, key.*);
}

test "deriveFileSecrets is deterministic" {
    const shared_secret: SharedSecret = @splat(0x42);
    const file_nonce: FileNonce = @splat(0x9e);
    const a = deriveFileSecrets(&shared_secret, &file_nonce);
    const b = deriveFileSecrets(&shared_secret, &file_nonce);
    try testing.expectEqual(a, b);
}

test "deriveFileSecrets depends on each input" {
    const shared_secret1: SharedSecret = @splat(1);
    const shared_secret2: SharedSecret = @splat(2);
    const file_nonce1: FileNonce = @splat(0x55);
    const file_nonce2: FileNonce = @splat(0xaa);
    const a = deriveFileSecrets(&shared_secret1, &file_nonce1);
    const b = deriveFileSecrets(&shared_secret2, &file_nonce1);
    const c = deriveFileSecrets(&shared_secret1, &file_nonce2);
    try testing.expect(!mem.eql(u8, &a.key, &b.key));
    try testing.expect(!mem.eql(u8, &a.base_nonce, &b.base_nonce));
    try testing.expect(!mem.eql(u8, &a.key, &c.key));
    try testing.expect(!mem.eql(u8, &a.base_nonce, &c.base_nonce));
}

test "deriveFileSecrets halves differ" {
    const shared_secret: SharedSecret = @splat(0);
    const file_nonce: FileNonce = @splat(0);
    const secrets = deriveFileSecrets(&shared_secret, &file_nonce);
    try testing.expect(!mem.eql(u8, &secrets.key, &secrets.base_nonce));
}

test "deriveFileSecrets known vector" {
    const shared_secret: SharedSecret = @splat(0);
    const file_nonce: FileNonce = @splat(0);
    const secrets = deriveFileSecrets(&shared_secret, &file_nonce);
    const expected = hmacParts(&shared_secret, &.{ file_derivation_label, &file_nonce });
    try testing.expectEqualSlices(u8, expected[0..16], &secrets.key);
    try testing.expectEqualSlices(u8, expected[16..32], &secrets.base_nonce);
}

test "chunk nonce XOR counter" {
    const base: Nonce = .{
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x00,
    };
    for ([_]u64{ 0, 1, 0xff, 0x12345678, std.math.maxInt(u64) }) |chunk_index| {
        var expected = base;
        const counter = mem.readInt(u64, base[0..8], .little) ^ chunk_index;
        mem.writeInt(u64, expected[0..8], counter, .little);
        try testing.expectEqualSlices(u8, &expected, &deriveChunkNonce(&base, chunk_index));
    }
}

test "chunk nonce high half is invariant" {
    const base: Nonce = @splat(0x77);
    for ([_]u64{ 0, 1, 0x100, std.math.maxInt(u64) }) |chunk_index| {
        const nonce = deriveChunkNonce(&base, chunk_index);
        try testing.expectEqualSlices(u8, base[8..], nonce[8..]);
    }
}

test "KEM round trip" {
    const key_pair: Kem.KeyPair = try .generateDeterministic(@splat(0x42));
    const encapsulated = try key_pair.public_key.encapsDeterministic(&@splat(0x99));
    const shared_secret = try key_pair.secret_key.decaps(&encapsulated.ciphertext);
    try testing.expectEqualSlices(u8, &encapsulated.shared_secret, &shared_secret);
}

test "KEM wrong seed produces different shared secret" {
    const key_pair: Kem.KeyPair = try .generateDeterministic(@splat(0x42));
    const other_key_pair: Kem.KeyPair = try .generateDeterministic(@splat(0x99));
    const encapsulated = try key_pair.public_key.encapsDeterministic(&@splat(0xaa));
    const shared_secret = try other_key_pair.secret_key.decaps(&encapsulated.ciphertext);
    try testing.expect(!mem.eql(u8, &encapsulated.shared_secret, &shared_secret));
}

test "wrap/unwrap seed round trip" {
    const key: SharedSecret = @splat(0xab);
    const seed: DecapsulationSeed = @splat(0x42);
    const wrapped = wrapSeed(&key, &seed);
    const unwrapped = try unwrapSeed(&key, &wrapped.encrypted_seed, &wrapped.tag);
    try testing.expectEqualSlices(u8, &seed, &unwrapped);
}

test "unwrap seed wrong key fails" {
    const key: SharedSecret = @splat(0xab);
    const wrong_key: SharedSecret = @splat(0xcd);
    const seed: DecapsulationSeed = @splat(0x42);
    const wrapped = wrapSeed(&key, &seed);
    try testing.expectError(
        error.AuthenticationFailed,
        unwrapSeed(&wrong_key, &wrapped.encrypted_seed, &wrapped.tag),
    );
}

test "AEGIS round trip and tamper" {
    const key: CipherKey = @splat(9);
    const nonce: Nonce = @splat(3);
    const m = "the quick brown fox jumps over the lazy dog";
    const ad = "AD";
    var buf = m.*;
    const tag = encryptChunkInPlace(&key, &nonce, &buf, ad);
    try testing.expect(!mem.eql(u8, &buf, m));
    try decryptChunkInPlace(&key, &nonce, &buf, &tag, ad);
    try testing.expectEqualStrings(m, &buf);

    var bad_tag = tag;
    bad_tag[0] ^= 1;
    _ = encryptChunkInPlace(&key, &nonce, &buf, ad);
    try testing.expectError(
        error.AuthenticationFailed,
        decryptChunkInPlace(&key, &nonce, &buf, &bad_tag, ad),
    );
}
