//! Error messages shown to users.

const std = @import("std");
const comptimePrint = std.fmt.comptimePrint;
const format = @import("format.zig");
const Argon2Meta = format.Argon2Meta;

pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.NoSubcommand, error.UnknownSubcommand => "Use one of these commands: init, encrypt or decrypt.",
        error.MissingRequiredArgument => "A required option is missing.",
        error.InvalidArgument => "Unknown option.",
        error.MissingValue => "An option is missing its value.",
        error.DoesntTakeValue => "An option was given a value, but it doesn't take any.",
        error.InvalidCharacter, error.Overflow => "An option that expects a number has an invalid value.",
        error.InvalidChunkSize => comptimePrint("Invalid chunk size. It must be between 1 and {d} bytes.", .{format.max_chunk_size}),

        error.RecoveryOutRequired => "Use -r to say where to save the recovery key, or --password to use a password instead.",
        error.RecoveryOutWithPassword => "With --password, there is no recovery key to save. Remove -r.",
        error.SamePathForCurrentAndRecovery => "The device key and the recovery key need different file names.",
        error.PathAlreadyExists => "There is already a file with that name. Choose another one, so that no key gets overwritten.",

        error.Argon2FlagsRequirePassword => "The --argon2 options only work with --password.",
        error.Argon2MemTooSmall => comptimePrint("--argon2-mem is too low. Use at least {d} KiB per lane.", .{Argon2Meta.min_mem_kib_per_lane}),
        error.Argon2MemTooLarge => comptimePrint("--argon2-mem is too high. The maximum is {d} KiB.", .{Argon2Meta.max_mem_kib}),
        error.Argon2ItersTooSmall => "--argon2-iters must be at least 1.",
        error.Argon2ItersTooLarge => comptimePrint("--argon2-iters is too high. The maximum is {d}.", .{Argon2Meta.max_iterations}),
        error.Argon2LanesTooSmall => "--argon2-lanes must be at least 1.",
        error.Argon2LanesTooLarge => comptimePrint("--argon2-lanes is too high. The maximum is {d}.", .{Argon2Meta.max_parallelism}),
        error.Argon2CostTooHigh => "Unlocking this with a password would take too much memory or time. The file may be damaged or malicious.",
        error.WeakParameters => "The password settings stored in this file are invalid. The file is damaged.",

        error.EmptyPassword => "The password is empty.",
        error.PasswordTooLong => "The password is too long.",
        error.PasswordsDoNotMatch => "The passwords don't match.",
        error.WrongPassword => "Wrong password, or the file is damaged.",
        error.NoTerminalForPassword => "There is no terminal to ask for the password. Use -i to read the encrypted data from a file, or set ASYMCRYPT_PASSWORD.",

        error.NoKeyOrPassword => "Use -k with your recovery key, or --password.",
        error.KeyFilePasswordConflict => "Use either -k or --password, not both.",
        error.NotPasswordMode => "This file wasn't encrypted with a password. Use -k with your recovery key.",
        error.KeyFileIsEk => "This is a device key, and it can only encrypt. Use the recovery key to decrypt.",
        error.KeyFileIsComposite => "This is a device key, and it can only encrypt. Use --password to decrypt.",
        error.KeyFileIsDkSeed => "This is a recovery key. Use the device key to encrypt, and keep this one offline.",
        error.UnrecognizedKeyFile, error.BodyLengthMismatch => "This is not a valid key file, or it's damaged.",
        error.InsecureKeyFilePermissions => "Other users can access this key file. Run chmod 600 on it, or use --insecure-perms to use it anyway.",

        error.BadMagic => "This file wasn't encrypted with asymcrypt.",
        error.UnsupportedVersion, error.UnsupportedAlgorithm, error.UnknownKdfId => "This file needs a more recent version of asymcrypt, or it's damaged.",
        error.EndOfStream => "The encrypted data is incomplete.",
        error.AuthenticationFailed => "Can't decrypt. This is the wrong key, or the file is damaged.",
        error.TrailingBytesAfterFinal => "There is extra data after the end of the encrypted data.",
        error.UnknownHeaderFlags,
        error.MetadataPresentWithoutBlobFlag,
        error.UnknownChunkFlags,
        error.ChunkPlainLenExceedsChunkSize,
        error.NonFinalChunkBadLength,
        => "The encrypted data is damaged.",

        error.OutputExists => "The output file already exists. Use --force to overwrite it.",
        error.FileNotFound => "File or folder not found. Check the paths.",
        error.AccessDenied, error.PermissionDenied => "You don't have permission to use one of these files.",
        error.IsDir => "One of these paths is a folder, but it should be a file.",
        error.ReadFailed => "Can't read the input.",
        error.WriteFailed => "Can't write the output.",
        error.OutOfMemory => "Not enough memory.",
        else => @errorName(err),
    };
}
