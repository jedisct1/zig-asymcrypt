const std = @import("std");
const asymcrypt = @import("asymcrypt");

pub fn main(init: std.process.Init) u8 {
    return realMain(init) catch |err| {
        std.debug.print("asymcrypt: {s}\n", .{asymcrypt.errors.describe(err)});
        return 1;
    };
}

fn realMain(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const environ = init.minimal.environ;

    var iter = try init.minimal.args.iterateAllocator(gpa);
    defer iter.deinit();
    _ = iter.next();

    const command = asymcrypt.cli.parseFromIterator(gpa, &iter) catch |err| {
        std.debug.print(
            \\asymcrypt: {s}
            \\
            \\Usage:
            \\  asymcrypt init -o DEVICE [-r RECOVERY] [--password] [--hex] [--argon2-mem N] [--argon2-iters N] [--argon2-lanes N]
            \\  asymcrypt encrypt -k KEY [-i IN] [-o OUT] [--chunk-size N] [--force] [--insecure-perms]
            \\  asymcrypt decrypt (-k RECOVERY | --password) [-i IN] [-o OUT] [--force] [--insecure-perms]
            \\
        , .{asymcrypt.errors.describe(err)});
        return 1;
    };

    switch (command) {
        .init => |args| try asymcrypt.pipeline.runInit(gpa, io, environ, args),
        .encrypt => |args| try asymcrypt.pipeline.runEncrypt(gpa, io, args),
        .decrypt => |args| try asymcrypt.pipeline.runDecrypt(gpa, io, environ, args),
    }
    return 0;
}
