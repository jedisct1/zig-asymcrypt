//! Hides passwords while they are being typed.

const builtin = @import("builtin");

const std = @import("std");
const posix = std.posix;

const can_hide_input = builtin.os.tag != .windows and builtin.os.tag != .wasi;
const fatal_signals = [_]posix.SIG{ .HUP, .INT, .QUIT, .TERM };

var saved_handle: posix.fd_t = undefined;
var saved_settings: posix.termios = undefined;
var saved_actions: [fatal_signals.len]posix.Sigaction = undefined;

/// Hides what is being typed.
/// Returns false if the input is not a terminal.
pub fn hideInput(file: std.Io.File) bool {
    if (comptime !can_hide_input) return false;

    saved_settings = posix.tcgetattr(file.handle) catch return false;
    saved_handle = file.handle;

    for (fatal_signals, &saved_actions) |sig, *saved| {
        posix.sigaction(sig, null, saved);
        if (saved.handler.handler == posix.SIG.IGN) continue;
        posix.sigaction(sig, &.{
            .handler = .{ .handler = showInputAndExit },
            .mask = posix.sigemptyset(),
            .flags = posix.SA.RESETHAND,
        }, null);
    }

    var settings = saved_settings;
    settings.lflag.ECHO = false;
    settings.lflag.ECHONL = true;
    posix.tcsetattr(file.handle, .NOW, settings) catch {};
    return true;
}

pub fn showInput() void {
    if (comptime !can_hide_input) return;

    posix.tcsetattr(saved_handle, .NOW, saved_settings) catch {};
    for (fatal_signals, &saved_actions) |sig, *saved| posix.sigaction(sig, saved, null);
}

fn showInputAndExit(sig: posix.SIG) callconv(.c) void {
    posix.tcsetattr(saved_handle, .NOW, saved_settings) catch {};
    posix.raise(sig) catch {};
}
