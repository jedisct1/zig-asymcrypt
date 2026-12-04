//! Where data is read from and written to: files, or the standard streams.

const builtin = @import("builtin");

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const stdio_path = "-";

const buffer_size = 64 * 1024;

fn isStdio(path: ?[]const u8) bool {
    return path == null or std.mem.eql(u8, path.?, stdio_path);
}

/// Gives a finished file its final name, and makes sure that it survives a power loss.
pub fn commitAtomic(io: Io, atomic: *Io.File.Atomic, replace: bool) !void {
    try atomic.file.sync(io);
    if (replace) try atomic.replace(io) else try atomic.link(io);
    syncDir(io, atomic.dir);
}

/// Not all filesystems support this, so errors are ignored.
fn syncDir(io: Io, dir: Io.Dir) void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    const file = dir.openFile(io, ".", .{}) catch return;
    defer file.close(io);
    _ = std.posix.system.fsync(file.handle);
}

pub const Input = struct {
    is_stdin: bool,
    file_reader: Io.File.Reader,

    pub fn open(gpa: Allocator, io: Io, path: ?[]const u8) !Input {
        const buffer = try gpa.alloc(u8, buffer_size);
        errdefer gpa.free(buffer);

        if (isStdio(path)) return .{
            .is_stdin = true,
            .file_reader = Io.File.stdin().readerStreaming(io, buffer),
        };
        const file = try Io.Dir.cwd().openFile(io, path.?, .{});
        return .{
            .is_stdin = false,
            .file_reader = file.reader(io, buffer),
        };
    }

    pub fn deinit(self: *Input, gpa: Allocator, io: Io) void {
        if (!self.is_stdin) self.file_reader.file.close(io);
        gpa.free(self.file_reader.interface.buffer);
        self.* = undefined;
    }

    pub fn reader(self: *Input) *Io.Reader {
        return &self.file_reader.interface;
    }
};

pub const Output = struct {
    target: Target,
    file_writer: Io.File.Writer,

    const Target = union(enum) {
        stdout,
        file: struct {
            atomic: Io.File.Atomic,
            dir: Io.Dir,
            force: bool,
        },
    };

    /// Files only get their final name after a call to `commit`.
    pub fn open(gpa: Allocator, io: Io, path: ?[]const u8, force: bool) !Output {
        const buffer = try gpa.alloc(u8, buffer_size);
        errdefer gpa.free(buffer);

        if (isStdio(path)) return .{
            .target = .stdout,
            .file_writer = Io.File.stdout().writerStreaming(io, buffer),
        };

        const dir = try Io.Dir.cwd().openDir(io, Io.Dir.path.dirname(path.?) orelse ".", .{});
        errdefer dir.close(io);

        const basename = Io.Dir.path.basename(path.?);
        const atomic = try dir.createFileAtomic(io, basename, .{ .replace = force });
        return .{
            .target = .{ .file = .{ .atomic = atomic, .dir = dir, .force = force } },
            .file_writer = atomic.file.writer(io, buffer),
        };
    }

    pub fn deinit(self: *Output, gpa: Allocator, io: Io) void {
        switch (self.target) {
            .stdout => {},
            .file => |*file| {
                file.atomic.deinit(io);
                file.dir.close(io);
            },
        }
        gpa.free(self.file_writer.interface.buffer);
        self.* = undefined;
    }

    pub fn writer(self: *Output) *Io.Writer {
        return &self.file_writer.interface;
    }

    pub fn commit(self: *Output, io: Io) !void {
        try self.file_writer.interface.flush();
        switch (self.target) {
            .stdout => {},
            .file => |*file| commitAtomic(io, &file.atomic, file.force) catch |err| switch (err) {
                error.PathAlreadyExists => return error.OutputExists,
                else => |e| return e,
            },
        }
    }
};
