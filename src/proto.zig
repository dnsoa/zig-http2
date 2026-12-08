//! Shared HTTP/2 wire primitives (RFC 9113): the connection preface, frame
//! types/flags, error codes, SETTINGS identifiers, and 9-byte frame-header
//! encode/decode. Both the server (`server.zig`) and the client (`client.zig`)
//! build on these, so the framing stays defined once.

const std = @import("std");

pub const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    priority_update = 0x10,
    _,
};

pub const flag_ack: u8 = 0x1; // SETTINGS / PING
pub const flag_end_stream: u8 = 0x1; // DATA / HEADERS
pub const flag_end_headers: u8 = 0x4; // HEADERS / CONTINUATION
pub const flag_padded: u8 = 0x8; // DATA / HEADERS
pub const flag_priority: u8 = 0x20; // HEADERS

pub const ErrorCode = enum(u32) {
    no_error = 0x0,
    protocol_error = 0x1,
    internal_error = 0x2,
    flow_control_error = 0x3,
    stream_closed = 0x5,
    frame_size_error = 0x6,
    refused_stream = 0x7,
    cancel = 0x8,
    compression_error = 0x9,
    enhance_your_calm = 0xb,
    _,
};

// SETTINGS identifiers.
pub const set_header_table_size: u16 = 0x1;
pub const set_enable_push: u16 = 0x2;
pub const set_max_concurrent_streams: u16 = 0x3;
pub const set_initial_window_size: u16 = 0x4;
pub const set_max_frame_size: u16 = 0x5;
pub const set_max_header_list_size: u16 = 0x6;
pub const set_enable_connect_protocol: u16 = 0x8; // RFC 8441 §3
pub const set_no_rfc7540_priorities: u16 = 0x9; // RFC 9218 §5.1

// Common defaults / limits.
pub const our_max_frame_size: u32 = 16384;
pub const our_header_table_size: u32 = 4096;
pub const default_window: i64 = 65535;
/// Default hard cap (bytes) on a single compressed `HEADERS` + `CONTINUATION`
/// wire block (CVE-2024-27316 anti-DoS cap).
pub const default_max_header_block_bytes: u32 = 256 * 1024;
/// Minimum `CONTINUATION` frame-count cap per header block (guards against
/// zero-length `CONTINUATION` floods).
pub const min_continuation_frames: usize = 256;
/// Inbound `WINDOW_UPDATE` increments smaller than this threshold are counted
/// against `FloodGuard` to mitigate 1-byte silly-window amplification attacks.
pub const small_window_update_threshold: i64 = 1024;
/// Upper bound on unreplenished outbound `DATA` bytes carried over from closed
/// streams to excuse legitimate in-flight post-`END_STREAM` stream-level
/// `WINDOW_UPDATE` frames (RFC 9113 §5.1 / §6.9).
pub const max_closed_window_update_credit: i64 = 256 * 1024 * 1024;
/// Upper bound on banked one-shot post-close window-resize tokens across closed streams.
pub const max_closed_window_update_tokens: u32 = 256;
/// Default capacity ceiling retained in `RxRing` once fully drained (`len == 0`):
/// `64 KiB` (`4 × 16 KiB` default frames, `>= 2 × our_max_frame_size`) avoids
/// shrink/realloc churn across multi-frame bursts while still releasing large
/// megabyte-scale window bursts back to `gpa` on idle streams.
pub const rx_ring_retain_cap: usize = 64 * 1024;

/// Clamps a configured connection-level receive window to the RFC 9113 range
/// `[65535, 2^31-1]` (a connection window starts at 65535 and can only grow).
pub fn clampConnWindow(v: u32) i64 {
    return @intCast(@min(@max(v, 65535), 0x7fff_ffff));
}

/// Clamps a configured `SETTINGS_INITIAL_WINDOW_SIZE` to the RFC 9113 §6.5.2
/// range `[0, 2^31-1]` so misconfiguration never emits an illegal setting.
pub fn clampInitialWindow(v: u32) u32 {
    return @min(v, 0x7fff_ffff);
}

/// Clamps a configured `SETTINGS_MAX_FRAME_SIZE` to the RFC 9113 §6.5.2 range
/// `[16384, 16777215]` (`[2^14, 2^24-1]`).
pub fn clampMaxFrameSize(v: u32) u32 {
    return @min(@max(v, our_max_frame_size), 16777215);
}

/// Resolves a configured `max_header_block_bytes` cap (`0` falls back to
/// `default_max_header_block_bytes` so the CVE-2024-27316 CONTINUATION memory
/// ceiling is never silently disabled).
pub fn effectiveMaxHeaderBlockBytes(v: u32) usize {
    return if (v == 0) default_max_header_block_bytes else @intCast(v);
}

/// Computes the per-block `CONTINUATION` frame-count cap scaled to `max_block`
/// and `max_frame`, so raising `max_header_block_bytes` beyond 4 MiB over
/// default 16 KiB frames remains usable while still bounding frame-count floods.
pub fn effectiveMaxContinuationFrames(max_block: usize, max_frame: usize) usize {
    const frame = @max(max_frame, our_max_frame_size);
    const needed = (max_block / frame) +| 17;
    return @max(min_continuation_frames, needed);
}

const TimedOp = union(enum) { work: anyerror!void, timer: void };

fn timerThunkNs(io: std.Io, ns: i96) void {
    std.Io.sleep(io, .{ .nanoseconds = ns }, .awake) catch {};
}

/// Runs blocking `f(args...)` (must return `anyerror!void`) raced against a `ns`
/// nanosecond deadline; returns `error.Timeout` when the deadline wins. The
/// loser is canceled. `ns <= 0` disables the deadline and invokes `f` inline.
/// When `ns > 0` and `io` cannot spawn concurrent tasks, returns
/// `error.ConcurrencyUnavailable` rather than silently running `f` unbounded.
pub fn runTimedNs(io: std.Io, ns: i96, f: anytype, args: anytype) anyerror!void {
    if (ns <= 0) return @call(.auto, f, args);
    var buf: [2]TimedOp = undefined;
    var sel = std.Io.Select(TimedOp).init(io, &buf);
    // Always cancel & join spawned tasks before unwinding this stack frame
    // (e.g. if `sel.await()` returns `error.Canceled` under external cancel).
    errdefer while (sel.cancel()) |_| {};
    // Spawn the timer first so if only one concurrency slot is available and
    // `.work` fails to spawn, `.work` is never started or cancelled mid-flight
    // after consuming or emitting partial transport bytes.
    sel.concurrent(.timer, timerThunkNs, .{ io, ns }) catch |err| return err;
    sel.concurrent(.work, f, args) catch |err| {
        while (sel.cancel()) |_| {}
        return err;
    };
    const first = try sel.await();
    var ok = switch (first) {
        .work => |r| if (r) |_| true else |_| false,
        .timer => false,
    };
    var work_err: ?anyerror = switch (first) {
        .work => |r| if (r) |_| null else |e| e,
        .timer => null,
    };
    while (sel.cancel()) |leftover| switch (leftover) {
        .work => |r| if (r) |_| {
            ok = true;
        } else |e| {
            if (work_err == null) work_err = e;
        },
        .timer => {},
    };
    if (ok) return;
    return switch (first) {
        .timer => error.Timeout,
        .work => work_err.?,
    };
}

/// Runs blocking `f(args...)` (must return `anyerror!void`) raced against a `ms`
/// deadline; returns `error.Timeout` when the deadline wins. The loser is
/// canceled. `ms == 0` disables the deadline and invokes `f` inline.
/// When `ms > 0` and `io` cannot spawn concurrent tasks, returns
/// `error.ConcurrencyUnavailable` rather than silently running `f` unbounded.
pub fn runTimed(io: std.Io, ms: u64, f: anytype, args: anytype) anyerror!void {
    if (ms == 0) return @call(.auto, f, args);
    return runTimedNs(io, @as(i96, ms) * std.time.ns_per_ms, f, args);
}

/// Transport-managed read deadline hooks for readers whose blocking waits live
/// outside `std.Io` cancellation (for example, BoringSSL/OpenSSL C shims backed
/// by non-blocking sockets + `poll()`).
pub const ReadDeadline = struct {
    ctx: *anyopaque,
    /// Arms a relative monotonic read deadline (`duration_ns > 0`, clamped to
    /// `>= 1 ms` before invocation) or clears it (`duration_ns == 0`).
    /// Called exclusively from the connection reader thread.
    set_deadline_ns: *const fn (ctx: *anyopaque, duration_ns: u64) void,
    /// Returns `true` (and clears the latched flag) if the most recent
    /// `error.ReadFailed` was caused by deadline expiry or a `wake_read`
    /// interruption rather than a fatal transport error.
    take_timeout: *const fn (ctx: *anyopaque) bool,
    /// Optional thread-safe, non-blocking callback invoked outside connection
    /// locks to unblock an in-progress transport read immediately.
    wake_read: ?*const fn (ctx: *anyopaque) void = null,
    /// Maximum duration (ms) of a single transport read slice.
    /// When `0` (default):
    ///   - if `wake_read != null`: disables artificial periodic slicing and sleeps
    ///     directly until the next protocol deadline (`idle_timeout_ms`,
    ///     `keepalive_time_ms`, `head_timeout_ms`, `drain_timeout_ms`) or an
    ///     explicit `wake_read` signal (zero idle `poll()` wakeups at CDN scale);
    ///   - if `wake_read == null`: defaults to `200` ms so shutdown/cancel checks
    ///     still run promptly.
    /// Set a positive value (e.g. `200`) with `wake_read != null` only if you
    /// rely on bare signal-safe `Server.stop.store(true)` without `requestStop()`.
    poll_slice_ms: u64 = 0,

    pub inline fn effectivePollSliceNs(self: ReadDeadline) ?i96 {
        if (self.poll_slice_ms > 0) return @as(i96, self.poll_slice_ms) * std.time.ns_per_ms;
        if (self.wake_read != null) return null;
        return 200 * std.time.ns_per_ms;
    }

    pub inline fn setDeadlineNs(self: ReadDeadline, duration_ns: u64) void {
        const clamped = if (duration_ns == 0) 0 else @max(duration_ns, std.time.ns_per_ms);
        self.set_deadline_ns(self.ctx, clamped);
    }

    pub inline fn wakeRead(self: ReadDeadline) void {
        if (self.wake_read) |f| f(self.ctx);
    }
};

const threaded_vtable: *const std.Io.VTable = blk: {
    var dummy = std.Io.Threaded.init_single_threaded;
    break :blk dummy.io().vtable;
};

/// Returns `true` when `io` is backed by `std.Io.Threaded`, where raw OS
/// threads spawned via `std.Thread.spawn` can safely invoke `std.Io` methods.
/// Evented backends (`Uring`, `Dispatch`, `Kqueue`) bind `std.Io` calls to
/// per-thread fiber state and crash if invoked from foreign OS threads.
pub fn isThreadedIo(io: std.Io) bool {
    return io.vtable == threaded_vtable;
}

pub const read_some_max_zero_reads: usize = 32_768;

/// Reads at least 1 byte (up to `dst.len`) from `r` into `dst`.
///
/// Unlike a bare `r.readVec(&.{dst})`, this handles `.stream`-only `Io.Reader`
/// implementations (such as TLS adapters whose `defaultReadVec` fills `r.buffer`
/// and returns `0` whenever `dst.len < r.buffer.len - r.end`) as well as
/// `std.crypto.tls.Client` returning `0` on non-application records
/// (`NewSessionTicket`, `KeyUpdate`, `close_notify`) or partial ciphertext
/// records. Rebases empty drained buffers so `.stream`-only readers keep using
/// `r.buffer`, and bounds consecutive zero-progress reads at
/// `read_some_max_zero_reads` before returning `error.ReadFailed`. Real EOF
/// always surfaces as `error.EndOfStream`.
pub fn readSome(r: *std.Io.Reader, dst: []u8) std.Io.Reader.Error!usize {
    if (dst.len == 0) return 0;
    const avail = r.buffered();
    if (avail.len > 0) {
        const take = @min(avail.len, dst.len);
        @memcpy(dst[0..take], avail[0..take]);
        r.toss(take);
        return take;
    }
    var zero_reads: usize = 0;
    while (true) {
        if (r.end > 0 and r.buffer.len > 0 and r.seek == r.end) {
            try r.rebase(r.buffer.len);
        }
        var bufs = [_][]u8{dst};
        const n = try r.readVec(&bufs);
        if (n > 0) return n;
        const filled = r.buffered();
        if (filled.len > 0) {
            const take = @min(filled.len, dst.len);
            @memcpy(dst[0..take], filled[0..take]);
            r.toss(take);
            return take;
        }
        zero_reads += 1;
        if (zero_reads >= read_some_max_zero_reads) return error.ReadFailed;
    }
}

/// Bounded circular byte buffer for inbound HTTP/2 stream DATA (`O(window_size)`
/// across sustained streaming reads even when never drained completely to zero).
pub const RxRing = struct {
    buf: []u8 = &.{},
    head: usize = 0,
    len: usize = 0,

    pub fn deinit(self: *RxRing, gpa: std.mem.Allocator) void {
        if (self.buf.len > 0) gpa.free(self.buf);
        self.* = .{};
    }

    pub fn appendSlice(self: *RxRing, gpa: std.mem.Allocator, data: []const u8) !void {
        if (data.len == 0) return;
        const needed = try std.math.add(usize, self.len, data.len);
        if (needed > self.buf.len) {
            var new_cap: usize = if (self.buf.len == 0) 4096 else self.buf.len;
            while (new_cap < needed) {
                new_cap = std.math.mul(usize, new_cap, 2) catch needed;
            }
            const new_buf = try gpa.alloc(u8, new_cap);
            if (self.len > 0) {
                const first = @min(self.len, self.buf.len - self.head);
                @memcpy(new_buf[0..first], self.buf[self.head..][0..first]);
                if (first < self.len) {
                    @memcpy(new_buf[first..self.len], self.buf[0 .. self.len - first]);
                }
            }
            if (self.buf.len > 0) gpa.free(self.buf);
            self.buf = new_buf;
            self.head = 0;
        }
        const tail = (self.head + self.len) % self.buf.len;
        const first = @min(data.len, self.buf.len - tail);
        @memcpy(self.buf[tail..][0..first], data[0..first]);
        if (first < data.len) {
            @memcpy(self.buf[0 .. data.len - first], data[first..]);
        }
        self.len += data.len;
    }

    pub fn read(self: *RxRing, dst: []u8) usize {
        const n = @min(self.len, dst.len);
        if (n == 0) return 0;
        const first = @min(n, self.buf.len - self.head);
        @memcpy(dst[0..first], self.buf[self.head..][0..first]);
        if (first < n) {
            @memcpy(dst[first..n], self.buf[0 .. n - first]);
        }
        self.len -= n;
        if (self.len == 0) {
            self.head = 0;
        } else {
            self.head = (self.head + n) % self.buf.len;
        }
        return n;
    }

    /// Reads up to `dst.len` bytes and, if the ring becomes completely empty
    /// (`len == 0`) with a backing capacity above `retain_cap`, releases `buf`
    /// back to `gpa` so transient bursts do not stay pinned on idle streams.
    pub fn readWithShrink(self: *RxRing, dst: []u8, gpa: std.mem.Allocator, retain_cap: usize) usize {
        const n = self.read(dst);
        if (self.len == 0 and self.buf.len > retain_cap) {
            gpa.free(self.buf);
            self.buf = &.{};
        }
        return n;
    }
};

pub const ParsedHeader = struct { length: u32, ftype: FrameType, flags: u8, sid: u31 };

pub fn putHeader(buf: *[9]u8, length: usize, ftype: FrameType, flags: u8, sid: u31) void {
    std.debug.assert(length <= 0xff_ffff);
    buf[0] = @intCast((length >> 16) & 0xff);
    buf[1] = @intCast((length >> 8) & 0xff);
    buf[2] = @intCast(length & 0xff);
    buf[3] = @backingInt(ftype);
    buf[4] = flags;
    std.mem.writeInt(u32, buf[5..9], @as(u32, sid), .big);
}

pub fn parseHeader(b: *const [9]u8) ParsedHeader {
    return .{
        .length = (@as(u32, b[0]) << 16) | (@as(u32, b[1]) << 8) | b[2],
        .ftype = @fromBackingInt(@intCast(b[3])),
        .flags = b[4],
        .sid = @intCast(std.mem.readInt(u32, b[5..9], .big) & 0x7fff_ffff),
    };
}

pub fn putSetting(buf: *[6]u8, id: u16, value: u32) void {
    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u32, buf[2..6], value, .big);
}

/// Validates 9-byte frame-header invariants (stream id and payload length/flags)
/// BEFORE allocating scratch space or waiting for payload bytes.
pub fn validateInboundFrameHeader(fh: ParsedHeader) ?ErrorCode {
    switch (fh.ftype) {
        .settings => {
            if (fh.sid != 0) return .protocol_error;
            if (fh.flags & flag_ack != 0 and fh.length != 0) return .frame_size_error;
            if (fh.length % 6 != 0) return .frame_size_error;
        },
        .ping => {
            if (fh.sid != 0) return .protocol_error;
            if (fh.length != 8) return .frame_size_error;
        },
        .headers, .data, .continuation => {
            if (fh.sid == 0) return .protocol_error;
        },
        .rst_stream => {
            if (fh.sid == 0) return .protocol_error;
            if (fh.length != 4) return .frame_size_error; // RFC 7540 §6.4
        },
        .priority => {
            if (fh.sid == 0) return .protocol_error;
            if (fh.length != 5) return .frame_size_error; // RFC 7540 §6.3
        },
        .goaway => {
            if (fh.sid != 0) return .protocol_error;
            if (fh.length < 8) return .frame_size_error;
        },
        .window_update => {
            if (fh.length != 4) return .frame_size_error;
        },
        .push_promise => {
            if (fh.sid == 0) return .protocol_error; // RFC 9113 §6.6
            if (fh.length < 4) return .frame_size_error;
        },
        .priority_update => {
            if (fh.sid != 0) return .protocol_error; // RFC 9218 §7.1
            if (fh.length < 4) return .frame_size_error; // RFC 9218 §7.1
        },
        else => {},
    }
    return null;
}

/// Returns a connection-error code when `fh`/`payload` violate framing rules
/// (RFC 7540 §4/§6), or null when the frame is structurally acceptable. Shared
/// by the server read loop and the client reader thread — both must reject the
/// same mistakes, so the rules live once here.
pub fn validateInboundFrame(fh: ParsedHeader, payload: []const u8) ?ErrorCode {
    if (validateInboundFrameHeader(fh)) |code| return code;
    if (fh.ftype == .priority_update) {
        if (payload.len < 4) return .frame_size_error;
        const elem_id = std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff;
        if (elem_id == 0) return .protocol_error;
    }
    return null;
}

const char_flag_tchar: u8 = 1 << 0;
const char_flag_lower_tchar: u8 = 1 << 1;
const char_flag_field_val: u8 = 1 << 2;

const char_flags: [256]u8 = blk: {
    var tbl: [256]u8 = @splat(0);
    for (0..256) |i| {
        const ch: u8 = @intCast(i);
        const is_alnum = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9');
        const is_tchar = is_alnum or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        const is_upper = ch >= 'A' and ch <= 'Z';
        const is_fval = (ch >= 0x20 or ch == '\t') and ch != 0x7f;
        var f: u8 = 0;
        if (is_tchar) f |= char_flag_tchar;
        if (is_tchar and !is_upper) f |= char_flag_lower_tchar;
        if (is_fval) f |= char_flag_field_val;
        tbl[i] = f;
    }
    break :blk tbl;
};

/// RFC 9110 §5.6.2 `tchar`: allowed characters in an HTTP token / field name.
pub inline fn isTokenChar(ch: u8) bool {
    return (char_flags[ch] & char_flag_tchar) != 0;
}

/// RFC 9113 §8.2.1 & RFC 9110 §5.1 / §5.6.2: regular HTTP/2 field names MUST
/// be non-empty lowercase `tchar` sequences (rejects delimiters, CTLs,
/// uppercase ASCII, and `:`).
pub fn isValidFieldName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if ((char_flags[ch] & char_flag_lower_tchar) == 0) return false;
    }
    return true;
}

/// Validates an application-supplied outbound header field name before HPACK
/// encoding: must be a non-empty `tchar` sequence (uppercase ASCII is permitted
/// since our encoders fold names to lowercase; rejects `:pseudo`, whitespace,
/// delimiters, and CTLs).
pub fn isValidOutboundHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if ((char_flags[ch] & char_flag_tchar) == 0) return false;
    }
    return true;
}

/// RFC 9113 §8.2.1 & RFC 9110 §5.5: field values MUST NOT start or end with
/// SP (0x20) or HTAB (0x09), and MUST NOT contain NUL, CR, LF, or other CTLs
/// (0x00-0x08, 0x0a-0x1f, 0x7f).
pub fn isValidFieldValue(value: []const u8) bool {
    if (value.len == 0) return true;
    if (value[0] == ' ' or value[0] == '\t') return false;
    if (value[value.len - 1] == ' ' or value[value.len - 1] == '\t') return false;
    for (value) |ch| {
        if ((char_flags[ch] & char_flag_field_val) == 0) return false;
    }
    return true;
}

/// RFC 9113 §8.2.2: connection-specific header fields forbidden in HTTP/2.
pub fn isConnectionSpecificHeader(name: []const u8) bool {
    return switch (name.len) {
        7 => std.ascii.eqlIgnoreCase(name, "upgrade"),
        10 => std.ascii.eqlIgnoreCase(name, "connection") or std.ascii.eqlIgnoreCase(name, "keep-alive"),
        16 => std.ascii.eqlIgnoreCase(name, "proxy-connection"),
        17 => std.ascii.eqlIgnoreCase(name, "transfer-encoding"),
        else => false,
    };
}

/// RFC 9110 §5.6.2 token (`tchar+`): used to validate `:method`.
pub fn isValidToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        if (!isTokenChar(ch)) return false;
    }
    return true;
}

/// RFC 3986 §3.1 scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
pub fn isValidScheme(s: []const u8) bool {
    if (s.len == 0 or !std.ascii.isAlphabetic(s[0])) return false;
    for (s[1..]) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

fn isUnreservedOrSubDelim(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or switch (ch) {
        '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=' => true,
        else => false,
    };
}

fn isValidRegName(host: []const u8) bool {
    if (host.len == 0) return false;
    var i: usize = 0;
    while (i < host.len) {
        const ch = host[i];
        if (ch == '%') {
            if (i + 2 >= host.len or !std.ascii.isHex(host[i + 1]) or !std.ascii.isHex(host[i + 2])) {
                return false;
            }
            i += 3;
        } else if (isUnreservedOrSubDelim(ch)) {
            i += 1;
        } else {
            return false;
        }
    }
    return true;
}

fn isValidIpv4Address(s: []const u8) bool {
    var octets: usize = 0;
    var i: usize = 0;
    while (i <= s.len) {
        if (octets >= 4) return false;
        const start = i;
        while (i < s.len and s[i] != '.') : (i += 1) {}
        const part = s[start..i];
        if (part.len == 0 or part.len > 3) return false;
        if (part.len > 1 and part[0] == '0') return false;
        for (part) |ch| if (!std.ascii.isDigit(ch)) return false;
        _ = std.fmt.parseInt(u8, part, 10) catch return false;
        octets += 1;
        if (i == s.len) break;
        i += 1; // skip '.'
    }
    return octets == 4;
}

fn countIpv6Groups(part: []const u8, allow_ipv4_tail: bool) ?usize {
    if (part.len == 0) return 0;
    var groups: usize = 0;
    var i: usize = 0;
    while (true) {
        const start = i;
        while (i < part.len and part[i] != ':') : (i += 1) {}
        const seg = part[start..i];
        if (seg.len == 0) return null; // consecutive/leading/trailing ':'
        if (i == part.len and allow_ipv4_tail and std.mem.indexOfScalar(u8, seg, '.') != null) {
            if (!isValidIpv4Address(seg)) return null;
            groups += 2;
        } else {
            if (seg.len > 4) return null;
            for (seg) |ch| if (!std.ascii.isHex(ch)) return null;
            groups += 1;
        }
        if (i == part.len) break;
        i += 1; // skip ':'
    }
    return groups;
}

fn isValidIpv6Address(inner: []const u8) bool {
    if (inner.len < 2) return false;
    if (std.mem.indexOf(u8, inner, "::")) |dbl| {
        const left = inner[0..dbl];
        const right = inner[dbl + 2 ..];
        // A second "::" or leading/trailing ":" next to "::" fails in countIpv6Groups.
        const lg = countIpv6Groups(left, false) orelse return false;
        const rg = countIpv6Groups(right, true) orelse return false;
        return lg + rg <= 7;
    }
    const groups = countIpv6Groups(inner, true) orelse return false;
    return groups == 8;
}

fn isValidIpFuture(inner: []const u8) bool {
    // RFC 3986 §3.2.2: IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
    if (inner.len < 4 or (inner[0] != 'v' and inner[0] != 'V')) return false;
    var i: usize = 1;
    while (i < inner.len and std.ascii.isHex(inner[i])) : (i += 1) {}
    if (i == 1 or i >= inner.len or inner[i] != '.') return false;
    i += 1;
    if (i >= inner.len) return false;
    for (inner[i..]) |ch| {
        if (!(isUnreservedOrSubDelim(ch) or ch == ':')) return false;
    }
    return true;
}

fn parseAuthorityParts(s: []const u8) ?struct { port: ?[]const u8 } {
    if (s.len == 0) return null;
    var port_part: ?[]const u8 = null;
    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        if (close <= 1) return null;
        const inner = s[1..close];
        if (!isValidIpv6Address(inner) and !isValidIpFuture(inner)) return null;
        const rest = s[close + 1 ..];
        if (rest.len > 0) {
            if (rest[0] != ':') return null;
            port_part = rest[1..];
        }
    } else {
        const colon = std.mem.indexOfScalar(u8, s, ':');
        const host = if (colon) |c| s[0..c] else s;
        if (!isValidRegName(host)) return null;
        if (colon) |c| {
            port_part = s[c + 1 ..];
        }
    }
    if (port_part) |port| {
        if (port.len > 0) {
            if (port.len > 5) return null;
            for (port) |ch| {
                if (!std.ascii.isDigit(ch)) return null;
            }
            _ = std.fmt.parseInt(u16, port, 10) catch return null;
        }
    }
    return .{ .port = port_part };
}

/// Validates an HTTP/2 `:authority` or `host` header (`host [ ":" port ]`,
/// RFC 9113 §8.3.1 & RFC 3986 §3.2): rejects userinfo (`@`), path/query/fragment
/// delimiters (`/`, `?`, `#`, `\`), CTLs, whitespace, invalid percent-encoding,
/// malformed IPv6/IPvFuture brackets, and non-numeric / out-of-range ports (`> 65535`).
pub fn isValidAuthority(s: []const u8) bool {
    return parseAuthorityParts(s) != null;
}

/// Validates an RFC 9113 §8.5 / RFC 9110 §9.3.6 standard `CONNECT` `:authority`
/// (`authority-form = uri-host ":" port`): requires a valid authority AND a
/// non-empty numeric port (`1*DIGIT`, `<= 65535`).
pub fn isValidConnectAuthority(s: []const u8) bool {
    const parts = parseAuthorityParts(s) orelse return false;
    const port = parts.port orelse return false;
    return port.len > 0;
}

/// RFC 9110 §8.6 Content-Length (`1*DIGIT`; rejects empty, signs, and `_`).
pub fn parseContentLength(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    for (s) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    return std.fmt.parseInt(u64, s, 10) catch null;
}

/// Fixed 11-slot sliding time-window rate counter (10 full sub-buckets of
/// `window_ns / 10` plus the current partially-elapsed bucket, weighting the
/// oldest slot by its remaining overlap). Advances in `O(1)` time with zero
/// heap allocations.
pub const SlidingWindow = struct {
    pub const bucket_count: usize = 10;
    pub const slot_count: usize = bucket_count + 1;

    slot_start_ns: ?i96 = null,
    slots: [slot_count]u32 = @splat(0),
    slot_head: usize = 0,
    slot_total: u64 = 0,

    /// Records one event at `now_ns`. Returns `true` when `limit > 0` and the
    /// effective count within `window_ms` exceeds `limit` (`window_ms == 0`
    /// acts as a per-connection lifetime cap).
    pub fn record(self: *SlidingWindow, now_ns: i96, limit: u32, window_ms: u64) bool {
        if (limit == 0) return false;
        if (window_ms == 0) {
            self.slot_total +|= 1;
            return self.slot_total > limit;
        }
        const window_ns: i96 = @as(i96, window_ms) * std.time.ns_per_ms;
        const slot_ns: i96 = @max(@as(i96, 1), @divTrunc(window_ns, bucket_count));
        const start = self.slot_start_ns orelse blk: {
            self.slot_start_ns = now_ns;
            break :blk now_ns;
        };
        const elapsed = @max(@as(i96, 0), now_ns - start);
        const steps = @divTrunc(elapsed, slot_ns);
        if (steps >= slot_count) {
            self.slots = @splat(0);
            self.slot_head = 0;
            self.slot_total = 0;
            self.slot_start_ns = now_ns;
        } else if (steps > 0) {
            var s: usize = @intCast(steps);
            while (s > 0) : (s -= 1) {
                self.slot_head = (self.slot_head + 1) % slot_count;
                self.slot_total -= self.slots[self.slot_head];
                self.slots[self.slot_head] = 0;
            }
            self.slot_start_ns = start + steps * slot_ns;
        }
        if (self.slots[self.slot_head] < std.math.maxInt(u32)) {
            self.slots[self.slot_head] += 1;
            self.slot_total += 1;
        }

        const oldest = self.slots[(self.slot_head + 1) % slot_count];
        const sub_elapsed = @min(slot_ns, @max(@as(i96, 0), now_ns - self.slot_start_ns.?));
        const oldest_rem = slot_ns - sub_elapsed;
        const oldest_weighted: u64 = if (oldest == 0 or oldest_rem == 0)
            0
        else
            @intCast(@divTrunc(@as(i128, oldest) * oldest_rem + slot_ns - 1, slot_ns));
        const effective_total = (self.slot_total - oldest) + oldest_weighted;
        return effective_total > limit;
    }
};

/// Shared per-connection anti-flood accounting for control frames (`PING`,
/// post-preface `SETTINGS`, `PRIORITY`, `PRIORITY_UPDATE`, tiny `WINDOW_UPDATE`),
/// consecutive empty `DATA` frames (CVE-2019-9512 / 9515 / 9518), and stream
/// resets / overload refusals (CVE-2023-44487). Reader-thread-only.
pub const FloodGuard = struct {
    ctrl: SlidingWindow = .{},
    resets: SlidingWindow = .{},
    consecutive_empty_data: u32 = 0,

    pub fn recordControl(self: *FloodGuard, now_ns: i96, limit: u32, window_ms: u64) bool {
        return self.ctrl.record(now_ns, limit, window_ms);
    }

    pub fn recordEmptyData(
        self: *FloodGuard,
        now_ns: i96,
        max_empty_data: u32,
        ctrl_limit: u32,
        ctrl_window_ms: u64,
    ) bool {
        self.consecutive_empty_data +|= 1;
        if (max_empty_data > 0 and self.consecutive_empty_data > max_empty_data) {
            return true;
        }
        return self.ctrl.record(now_ns, ctrl_limit, ctrl_window_ms);
    }

    pub fn resetEmptyData(self: *FloodGuard) void {
        self.consecutive_empty_data = 0;
    }

    pub fn recordReset(self: *FloodGuard, now_ns: i96, limit: u32, window_ms: u64) bool {
        return self.resets.record(now_ns, limit, window_ms);
    }
};

/// RFC 9218 §4 Extensible Priority parameters.
/// `urgency`: `0` (highest priority) .. `7` (lowest/background), default `3`.
/// `incremental`: `true` when response bytes can be processed incrementally
/// (interleaved round-robin with peers of equal urgency), `false` (default)
/// when sequential completion is preferred.
pub const StreamPriority = struct {
    urgency: u3 = 3,
    incremental: bool = false,

    pub const default: StreamPriority = .{};
};

fn isSfKeyStart(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or ch == '*';
}

fn isSfKeyChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or std.ascii.isDigit(ch) or
        ch == '_' or ch == '-' or ch == '.' or ch == '*';
}

fn skipOws(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and (s[pos.*] == ' ' or s[pos.*] == '\t')) : (pos.* += 1) {}
}

fn skipSp(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and s[pos.*] == ' ') : (pos.* += 1) {}
}

/// Skips one RFC 8941 Structured Fields bare-item starting at `s[pos.*]`.
/// Returns `false` on syntax error.
fn skipSfBareItem(s: []const u8, pos: *usize) bool {
    if (pos.* >= s.len) return false;
    const ch = s[pos.*];
    if (ch == '"') {
        pos.* += 1;
        while (pos.* < s.len) {
            const c = s[pos.*];
            if (c == '\\') {
                pos.* += 1;
                if (pos.* >= s.len) return false;
                if (s[pos.*] != '"' and s[pos.*] != '\\') return false;
                pos.* += 1;
                continue;
            }
            if (c == '"') {
                pos.* += 1;
                return true;
            }
            if (c < 0x20 or c >= 0x7f) return false;
            pos.* += 1;
        }
        return false;
    }
    if (ch == ':') {
        pos.* += 1;
        const b64_start = pos.*;
        while (pos.* < s.len and s[pos.*] != ':') : (pos.* += 1) {}
        if (pos.* >= s.len) return false;
        const b64 = s[b64_start..pos.*];
        pos.* += 1; // skip closing ':'
        // RFC 8941 §4.2.7: byte sequence body must be valid standard base64
        // (length divisible by 4, `=` only as 1..2 trailing padding chars).
        if (b64.len == 0) return true;
        if (b64.len % 4 != 0) return false;
        var pad: usize = 0;
        if (b64[b64.len - 1] == '=') {
            pad = 1;
            if (b64[b64.len - 2] == '=') pad = 2;
        }
        for (b64[0 .. b64.len - pad]) |c| {
            if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '/')) return false;
        }
        return true;
    }
    if (ch == '?') {
        if (pos.* + 1 >= s.len) return false;
        const b = s[pos.* + 1];
        if (b != '0' and b != '1') return false;
        pos.* += 2;
        return true;
    }
    if (ch == '-' or std.ascii.isDigit(ch)) {
        if (ch == '-') pos.* += 1;
        const start_digits = pos.*;
        while (pos.* < s.len and std.ascii.isDigit(s[pos.*])) : (pos.* += 1) {}
        const int_digits = pos.* - start_digits;
        if (int_digits == 0) return false;
        if (pos.* < s.len and s[pos.*] == '.') {
            // RFC 8941 §4.2.4: SF decimals have at most 12 integer digits and 3 fractional digits.
            if (int_digits > 12) return false;
            pos.* += 1;
            const frac_start = pos.*;
            while (pos.* < s.len and std.ascii.isDigit(s[pos.*])) : (pos.* += 1) {}
            const frac_digits = pos.* - frac_start;
            if (frac_digits == 0 or frac_digits > 3) return false;
        } else {
            // RFC 8941 §4.2.4: SF integers have at most 15 digits.
            if (int_digits > 15) return false;
        }
        return true;
    }
    if (std.ascii.isAlphabetic(ch) or ch == '*') {
        pos.* += 1;
        while (pos.* < s.len) {
            const c = s[pos.*];
            if (isTokenChar(c) or c == ':' or c == '/') {
                pos.* += 1;
            } else break;
        }
        return true;
    }
    return false;
}

fn skipSfParams(s: []const u8, pos: *usize) bool {
    while (pos.* < s.len and s[pos.*] == ';') {
        pos.* += 1;
        skipSp(s, pos);
        if (pos.* >= s.len or !isSfKeyStart(s[pos.*])) return false;
        pos.* += 1;
        while (pos.* < s.len and isSfKeyChar(s[pos.*])) : (pos.* += 1) {}
        if (pos.* < s.len and s[pos.*] == '=') {
            pos.* += 1;
            if (!skipSfBareItem(s, pos)) return false;
        }
    }
    return true;
}

fn skipSfMemberValue(s: []const u8, pos: *usize) bool {
    if (pos.* >= s.len) return false;
    if (s[pos.*] == '(') {
        pos.* += 1;
        while (true) {
            skipSp(s, pos);
            if (pos.* >= s.len) return false;
            if (s[pos.*] == ')') {
                pos.* += 1;
                return skipSfParams(s, pos);
            }
            if (!skipSfBareItem(s, pos)) return false;
            if (!skipSfParams(s, pos)) return false;
            if (pos.* < s.len and s[pos.*] != ' ' and s[pos.*] != ')') return false;
        }
    }
    if (!skipSfBareItem(s, pos)) return false;
    return skipSfParams(s, pos);
}

/// Parses an RFC 9218 §4 `Priority` Structured Fields Dictionary value (or
/// `PRIORITY_UPDATE` payload string), returning `null` if `s` violates
/// Structured Fields dictionary syntax so callers like `PRIORITY_UPDATE`
/// (RFC 9218 §7.1) can ignore malformed frames without clobbering prior state.
pub fn tryParsePriorityField(s: []const u8) ?StreamPriority {
    return tryParsePriorityFieldIncremental(.{}, s);
}

/// Like `tryParsePriorityField`, folding onto `base`; returns `null` on SF syntax error.
/// Note: for multiple HTTP `Priority` header lines, RFC 8941 §4.2 requires joining
/// all lines with `", "` and parsing once with `parsePriorityField` so an error on
/// an earlier line invalidates the entire field value.
pub fn tryParsePriorityFieldIncremental(base: StreamPriority, s: []const u8) ?StreamPriority {
    var res = base;
    var pos: usize = 0;
    skipSp(s, &pos);
    if (pos == s.len) return res;

    while (pos < s.len) {
        if (!isSfKeyStart(s[pos])) return null;
        const key_start = pos;
        pos += 1;
        while (pos < s.len and isSfKeyChar(s[pos])) : (pos += 1) {}
        const key = s[key_start..pos];

        if (pos < s.len and s[pos] == '=') {
            pos += 1;
            const val_start = pos;
            if (!skipSfMemberValue(s, &pos)) return null;
            if (std.mem.eql(u8, key, "u")) {
                // RFC 8941 §4.2.2 + RFC 9218 §4: duplicate key overwrites prior entry;
                // invalid type or out-of-range urgency resets to default (`3`).
                res.urgency = StreamPriority.default.urgency;
                const raw_item_end = std.mem.indexOfScalarPos(u8, s[0..pos], val_start, ';') orelse pos;
                const item = s[val_start..raw_item_end];
                if (item.len >= 1 and std.mem.indexOfScalar(u8, item, '.') == null) {
                    const digits = if (item[0] == '-') item[1..] else item;
                    var ok_digits = digits.len >= 1 and digits.len <= 15;
                    for (digits) |d| if (!std.ascii.isDigit(d)) {
                        ok_digits = false;
                    };
                    if (ok_digits) {
                        // RFC 8941 §4.2.4: `-0` parses as integer `0` (valid urgency 0).
                        if (std.fmt.parseInt(i64, item, 10)) |u_val| {
                            if (u_val >= 0 and u_val <= 7) res.urgency = @intCast(u_val);
                        } else |_| {}
                    }
                }
            } else if (std.mem.eql(u8, key, "i")) {
                res.incremental = StreamPriority.default.incremental;
                const raw_item_end = std.mem.indexOfScalarPos(u8, s[0..pos], val_start, ';') orelse pos;
                const item = s[val_start..raw_item_end];
                if (std.mem.eql(u8, item, "?1")) {
                    res.incremental = true;
                } else if (std.mem.eql(u8, item, "?0")) {
                    res.incremental = false;
                }
            }
        } else {
            if (!skipSfParams(s, &pos)) return null;
            if (std.mem.eql(u8, key, "i")) {
                res.incremental = true;
            } else if (std.mem.eql(u8, key, "u")) {
                // Bare boolean `u` (`?1`) is not an integer -> overwrites prior `u` with default.
                res.urgency = StreamPriority.default.urgency;
            }
        }

        const ws_start = pos;
        skipOws(s, &pos);
        if (pos == s.len) {
            // RFC 8941 §4.2 step 2: trailing top-level whitespace may only be SP (not HTAB).
            for (s[ws_start..pos]) |ch| if (ch != ' ') return null;
            break;
        }
        if (s[pos] != ',') return null;
        pos += 1;
        skipOws(s, &pos);
        if (pos == s.len) return null; // trailing comma is invalid in SF
    }
    return res;
}

/// Parses an RFC 9218 §4 `Priority` header value; top-level SF syntax errors
/// fall back to `StreamPriority.default` (`u=3, i=false`) per RFC 9218 §4.2.
pub fn parsePriorityField(s: []const u8) StreamPriority {
    return tryParsePriorityField(s) orelse .default;
}

/// Folds a single additional `Priority` dictionary fragment onto `base`, falling
/// back to `StreamPriority.default` if `s` has invalid SF syntax.
/// Prefer joining multiple `Priority` header lines with `", "` and calling
/// `parsePriorityField` once for strict RFC 8941 §4.2 error semantics.
pub fn parsePriorityFieldIncremental(base: StreamPriority, s: []const u8) StreamPriority {
    return tryParsePriorityFieldIncremental(base, s) orelse .default;
}

/// Formats `StreamPriority` as a canonical RFC 9218 `Priority` field value.
pub fn formatPriorityField(p: StreamPriority, buf: *[16]u8) []const u8 {
    if (p.incremental) {
        return std.fmt.bufPrint(buf, "u={d}, i", .{p.urgency}) catch unreachable;
    }
    return std.fmt.bufPrint(buf, "u={d}", .{p.urgency}) catch unreachable;
}

test "proto field and token validators enforce RFC 9113 / RFC 9110 rules" {
    const testing = std.testing;
    try testing.expect(isValidFieldName("x-custom-1"));
    try testing.expect(isValidFieldName("!#$%&'*+-.^_`|~09az"));
    try testing.expect(!isValidFieldName(""));
    try testing.expect(!isValidFieldName("X-Upper"));
    try testing.expect(!isValidFieldName(":pseudo"));
    try testing.expect(!isValidFieldName("bad name"));
    // RFC 9110 §5.6.2: delimiters are not valid tchar in HTTP field names (#37).
    const bad_delims = [_][]const u8{
        "a,b", "a;b", "a=b", "a/b", "a\"b", "a(b",  "a)b",
        "a{b", "a}b", "a[b", "a]b", "a@b",  "a\\b", "a<b",
        "a>b", "a?b",
    };
    for (bad_delims) |name| {
        try testing.expect(!isValidFieldName(name));
    }

    try testing.expect(isValidFieldValue(""));
    try testing.expect(isValidFieldValue("a\tb c"));
    try testing.expect(!isValidFieldValue(" leading"));
    try testing.expect(!isValidFieldValue("trailing\t"));
    try testing.expect(!isValidFieldValue("ctl\x07val"));
    try testing.expect(!isValidFieldValue("del\x7fval"));

    try testing.expect(isValidToken("GET"));
    try testing.expect(!isValidToken("GET /"));
    try testing.expect(isValidScheme("https"));
    try testing.expect(isValidScheme("coap+tcp"));
    try testing.expect(!isValidScheme("1http"));
    try testing.expect(!isValidScheme("ht_tp"));

    try testing.expectEqual(@as(?u64, 42), parseContentLength("42"));
    try testing.expectEqual(@as(?u64, null), parseContentLength("+42"));
    try testing.expectEqual(@as(?u64, null), parseContentLength("4_2"));

    // Window clamping helpers (#38, #39).
    try testing.expectEqual(@as(i64, 65535), clampConnWindow(0));
    try testing.expectEqual(@as(i64, 65535), clampConnWindow(100));
    try testing.expectEqual(@as(i64, 1 << 20), clampConnWindow(1 << 20));
    try testing.expectEqual(@as(i64, 0x7fff_ffff), clampConnWindow(0xffff_ffff));

    try testing.expectEqual(@as(u32, 0), clampInitialWindow(0));
    try testing.expectEqual(@as(u32, 131072), clampInitialWindow(131072));
    try testing.expectEqual(@as(u32, 0x7fff_ffff), clampInitialWindow(0x8000_0000));
    try testing.expectEqual(@as(u32, 0x7fff_ffff), clampInitialWindow(0xffff_ffff));

    try testing.expectEqual(@as(u32, 16384), clampMaxFrameSize(0));
    try testing.expectEqual(@as(u32, 16384), clampMaxFrameSize(4096));
    try testing.expectEqual(@as(u32, 65536), clampMaxFrameSize(65536));
    try testing.expectEqual(@as(u32, 16777215), clampMaxFrameSize(32 * 1024 * 1024));
}

test "RFC 9218 Priority parser, formatter, PRIORITY_UPDATE validator, and SlidingWindow" {
    const testing = std.testing;

    // Default & basic forms.
    try testing.expectEqual(StreamPriority{ .urgency = 3, .incremental = false }, parsePriorityField(""));
    try testing.expectEqual(StreamPriority{ .urgency = 0, .incremental = true }, parsePriorityField("u=0, i"));
    try testing.expectEqual(StreamPriority{ .urgency = 7, .incremental = false }, parsePriorityField("u=7, i=?0"));
    try testing.expectEqual(StreamPriority{ .urgency = 1, .incremental = true }, parsePriorityField("i=?1, u=1;foo=bar"));

    // Out-of-range urgency or non-integer u is ignored while preserving other valid members.
    try testing.expectEqual(StreamPriority{ .urgency = 3, .incremental = true }, parsePriorityField("u=9, i"));
    try testing.expectEqual(StreamPriority{ .urgency = 3, .incremental = true }, parsePriorityField("u=-1, i"));
    try testing.expectEqual(StreamPriority{ .urgency = 3, .incremental = true }, parsePriorityField("u=2.5, i"));
    // Quoted commas in unknown keys do not confuse member splitting.
    try testing.expectEqual(StreamPriority{ .urgency = 5, .incremental = false }, parsePriorityField("ext=\"a, u=0, i\", u=5"));
    // Malformed top-level SF syntax falls back to default in `parsePriorityField`,
    // while `tryParsePriorityField` returns `null` so `PRIORITY_UPDATE` can ignore it.
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("u=0, \"unclosed"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("u=0, "));
    try testing.expectEqual(@as(?StreamPriority, StreamPriority.default), tryParsePriorityField(""));
    try testing.expectEqual(@as(?StreamPriority, StreamPriority.default), tryParsePriorityField("u=3"));
    try testing.expectEqual(StreamPriority.default, parsePriorityField("u=0, \"unclosed"));
    try testing.expectEqual(StreamPriority.default, parsePriorityField("u=0, "));

    var fbuf: [16]u8 = undefined;
    try testing.expectEqualStrings("u=0, i", formatPriorityField(.{ .urgency = 0, .incremental = true }, &fbuf));
    try testing.expectEqualStrings("u=4", formatPriorityField(.{ .urgency = 4, .incremental = false }, &fbuf));

    // PRIORITY_UPDATE frame framing rules (RFC 9218 §7.1).
    try testing.expectEqual(
        @as(?ErrorCode, .protocol_error),
        validateInboundFrame(.{ .length = 4, .ftype = .priority_update, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 0, 1 }),
    );
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 3, .ftype = .priority_update, .flags = 0, .sid = 0 }, &[_]u8{ 0, 0, 1 }),
    );
    try testing.expectEqual(
        @as(?ErrorCode, null),
        validateInboundFrame(.{ .length = 7, .ftype = .priority_update, .flags = 0, .sid = 0 }, &[_]u8{ 0, 0, 0, 1, 'u', '=', '0' }),
    );

    // SlidingWindow ages out old events cleanly across windows.
    var sw: SlidingWindow = .{};
    const t0: i96 = 1_000_000_000;
    try testing.expect(!sw.record(t0, 3, 1_000));
    try testing.expect(!sw.record(t0, 3, 1_000));
    try testing.expect(!sw.record(t0, 3, 1_000));
    try testing.expect(sw.record(t0, 3, 1_000)); // 4th in 1s exceeds limit=3
    const t_after: i96 = t0 + 2 * std.time.ns_per_s;
    try testing.expect(!sw.record(t_after, 3, 1_000)); // aged out

    // Outbound header name validator allows mixed-case tchar, rejects pseudo/delims/CTLs.
    try testing.expect(isValidOutboundHeaderName("X-Cache-Status"));
    try testing.expect(!isValidOutboundHeaderName(""));
    try testing.expect(!isValidOutboundHeaderName(":status"));
    try testing.expect(!isValidOutboundHeaderName("bad\r\nname"));

    // RxRing.readWithShrink retains <= retain_cap (including 2x..4x 16 KiB frame bursts
    // with zero reallocation churn) and frees oversized (> 64 KiB) bursts on empty.
    var ring: RxRing = .{};
    defer ring.deinit(testing.allocator);
    const two_frames: [32 * 1024]u8 = @splat('A');
    var drain_buf: [32 * 1024]u8 = undefined;
    try ring.appendSlice(testing.allocator, &two_frames);
    const warm_ptr = ring.buf.ptr;
    try testing.expectEqual(@as(usize, 32 * 1024), ring.readWithShrink(&drain_buf, testing.allocator, rx_ring_retain_cap));
    try testing.expect(ring.buf.len >= 32 * 1024 and ring.buf.len <= rx_ring_retain_cap);
    try ring.appendSlice(testing.allocator, &two_frames);
    try testing.expectEqual(warm_ptr, ring.buf.ptr); // reused with 0 realloc!
    try testing.expectEqual(@as(usize, 32 * 1024), ring.readWithShrink(&drain_buf, testing.allocator, rx_ring_retain_cap));

    const huge_burst: [96 * 1024]u8 = @splat('B');
    try ring.appendSlice(testing.allocator, &huge_burst);
    try testing.expect(ring.buf.len > rx_ring_retain_cap);
    try testing.expectEqual(@as(usize, 32 * 1024), ring.readWithShrink(&drain_buf, testing.allocator, rx_ring_retain_cap));
    try testing.expect(ring.buf.len > rx_ring_retain_cap); // still non-empty -> retained
    try testing.expectEqual(@as(usize, 32 * 1024), ring.readWithShrink(&drain_buf, testing.allocator, rx_ring_retain_cap));
    try testing.expectEqual(@as(usize, 32 * 1024), ring.readWithShrink(&drain_buf, testing.allocator, rx_ring_retain_cap));
    try testing.expectEqual(@as(usize, 0), ring.buf.len); // drained > 64 KiB -> shrunk back to 0!
}

test "proto.runTimed cancels and joins inner Select tasks on external caller cancellation" {
    const testing = std.testing;
    const State = struct {
        io: std.Io,
        entered: std.Io.Event = .unset,
        work_exited: std.atomic.Value(bool) = .init(false),
        fn slowWork(self: *@This()) anyerror!void {
            self.entered.set(self.io);
            defer self.work_exited.store(true, .release);
            std.Io.sleep(self.io, .{ .nanoseconds = 10 * std.time.ns_per_s }, .awake) catch |err| return err;
        }
        fn run(self: *@This()) anyerror!void {
            return runTimed(self.io, 10_000, slowWork, .{self});
        }
    };
    var st: State = .{ .io = testing.io };
    var fut = try testing.io.concurrent(State.run, .{&st});
    try st.entered.wait(testing.io);
    const res = fut.cancel(testing.io);
    try testing.expectError(error.Canceled, res);
    // Because `runTimed` drains `sel.cancel()` via `errdefer`, `slowWork` MUST
    // have fully exited before `runTimed` unwound its stack frame!
    try testing.expect(st.work_exited.load(.acquire));
}

test "Batch 2: isValidAuthority, SF priority duplicate-key/digit-limit rules, and PUSH_PROMISE/PRIORITY_UPDATE validation" {
    const testing = std.testing;

    // RFC 3986 §3.2 authority validation.
    try testing.expect(isValidAuthority("example.com"));
    try testing.expect(isValidAuthority("example.com:443"));
    try testing.expect(isValidAuthority("sub.host-1.test:65535"));
    try testing.expect(isValidAuthority("[::1]"));
    try testing.expect(isValidAuthority("[2001:db8::1]:8443"));
    try testing.expect(!isValidAuthority(""));
    try testing.expect(!isValidAuthority("user@example.com"));
    try testing.expect(!isValidAuthority("evil.com/path"));
    try testing.expect(!isValidAuthority("evil.com?q=1"));
    try testing.expect(!isValidAuthority("evil.com#frag"));
    try testing.expect(!isValidAuthority("evil.com\\x"));
    try testing.expect(!isValidAuthority("example.com:99999"));
    try testing.expect(!isValidAuthority("example.com:abc"));
    try testing.expect(!isValidAuthority("[]"));
    try testing.expect(!isValidAuthority("[::1"));
    try testing.expect(!isValidAuthority("[::1]80"));
    try testing.expect(!isValidAuthority(":443"));

    // PUSH_PROMISE and PRIORITY_UPDATE element-id 0 validation.
    try testing.expectEqual(
        @as(?ErrorCode, .protocol_error),
        validateInboundFrame(.{ .length = 4, .ftype = .push_promise, .flags = 0, .sid = 0 }, &[_]u8{ 0, 0, 0, 2 }),
    );
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 3, .ftype = .push_promise, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 2 }),
    );
    try testing.expectEqual(
        @as(?ErrorCode, .protocol_error),
        validateInboundFrame(.{ .length = 4, .ftype = .priority_update, .flags = 0, .sid = 0 }, &[_]u8{ 0, 0, 0, 0 }),
    );

    // RFC 8941 §4.2.2 duplicate key overwrite resets to defaults when later value is out-of-range / wrong type.
    const dup_u_oor = tryParsePriorityField("u=0, u=9").?;
    try testing.expectEqual(@as(u3, 3), dup_u_oor.urgency);
    const dup_u_bare = tryParsePriorityField("u=0, u").?;
    try testing.expectEqual(@as(u3, 3), dup_u_bare.urgency);
    const dup_i_wrong = tryParsePriorityField("i, i=42").?;
    try testing.expect(!dup_i_wrong.incremental);

    // RFC 8941 §4.2 step 2: only SP (0x20) is trimmed at outer boundaries, not HTAB.
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("\tu=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("u=0\t"));
    try testing.expectEqual(@as(u3, 0), tryParsePriorityField(" u=0 ").?.urgency);

    // RFC 8941 §4.2.4 numeric length bounds (<= 15 int digits; <= 12 int + 1..3 frac digits).
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=1234567890123456, u=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=1.1234, u=0"));
    try testing.expectEqual(@as(u3, 0), tryParsePriorityField("x=123456789012345, u=0").?.urgency);
    try testing.expectEqual(@as(u3, 0), tryParsePriorityField("x=1.123, u=0").?.urgency);

    // SlidingWindow preserves exact slot_total invariant even at u32 slot saturation.
    var sw: SlidingWindow = .{
        .slot_start_ns = 1_000_000_000,
        .slot_head = 0,
        .slot_total = std.math.maxInt(u32),
    };
    sw.slots[0] = std.math.maxInt(u32);
    try testing.expect(sw.record(1_000_000_000, 10, 1_000));
    try testing.expectEqual(@as(u64, std.math.maxInt(u32)), sw.slot_total);
    // Advancing past the window ages the saturated slot out cleanly to 1.
    try testing.expect(!sw.record(3_000_000_000, 10, 1_000));
    try testing.expectEqual(@as(u64, 1), sw.slot_total);
}

test "R2 Batch 2: strict RFC 3986 authority/CONNECT-port and RFC 8941 SF base64/-0 priority" {
    const testing = std.testing;

    // 1. Strict RFC 3986 §3.2.2 host (percent-encoding, IPv6, IPvFuture) and port.
    try testing.expect(isValidAuthority("ex%20ample.com:80"));
    try testing.expect(isValidAuthority("[::1]"));
    try testing.expect(isValidAuthority("[::ffff:192.0.2.1]:443"));
    try testing.expect(isValidAuthority("[2001:db8:0:0:1:2:3:4]"));
    try testing.expect(isValidAuthority("[v1.fe80:a]:8080"));
    try testing.expect(isValidAuthority("sub_host~1.test:0"));

    try testing.expect(!isValidAuthority("ex%2g.com"));
    try testing.expect(!isValidAuthority("ex%2"));
    try testing.expect(!isValidAuthority("ex%ZZ.com"));
    try testing.expect(!isValidAuthority("ex%.com"));
    try testing.expect(!isValidAuthority("[not-ipv6!]"));
    try testing.expect(!isValidAuthority("[:::1]"));
    try testing.expect(!isValidAuthority("[1:2:3:4:5:6:7:8:9]"));
    try testing.expect(!isValidAuthority("[::1::2]"));
    try testing.expect(!isValidAuthority("[::ffff:999.0.0.1]"));
    try testing.expect(!isValidAuthority("[fe80::1%25eth0]"));
    try testing.expect(!isValidAuthority("[v.abc]"));
    try testing.expect(isValidAuthority("host:"));
    try testing.expect(!isValidAuthority("host:65536"));
    try testing.expect(!isValidAuthority("host:000001"));

    // 2. RFC 9113 §8.5 plain CONNECT authority requires a valid non-empty port.
    try testing.expect(isValidConnectAuthority("proxy.example:443"));
    try testing.expect(isValidConnectAuthority("[::1]:8443"));
    try testing.expect(isValidConnectAuthority("127.0.0.1:80"));
    try testing.expect(!isValidConnectAuthority("proxy.example"));
    try testing.expect(!isValidConnectAuthority("[::1]"));
    try testing.expect(!isValidConnectAuthority("proxy.example:"));
    try testing.expect(!isValidConnectAuthority(":443"));
    try testing.expect(!isValidConnectAuthority("bad/host:443"));
    try testing.expect(!isValidConnectAuthority("proxy.example:70000"));

    // 3. RFC 8941 §4.2.7 byte-sequence base64 padding/length validation.
    try testing.expectEqual(@as(u3, 1), tryParsePriorityField("x=:Zm9v:, u=1").?.urgency);
    try testing.expectEqual(@as(u3, 2), tryParsePriorityField("x=:Zg==:, u=2").?.urgency);
    try testing.expectEqual(@as(u3, 5), tryParsePriorityField("x=:Zm8=:, u=5").?.urgency);
    try testing.expectEqual(@as(u3, 4), tryParsePriorityField("x=::, u=4").?.urgency);
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=:a:, u=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=:a=b:, u=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=:====:, u=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=:Zm9v=:, u=0"));
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("x=:===:, u=0"));

    // 4. RFC 8941 §4.2.4 signed zero (`u=-0` / `u=-000000000000000`) parses to urgency 0.
    try testing.expectEqual(@as(u3, 0), tryParsePriorityField("u=-0").?.urgency);
    try testing.expectEqual(@as(u3, 0), tryParsePriorityField("u=-000000000000000").?.urgency);
    try testing.expectEqual(@as(?StreamPriority, null), tryParsePriorityField("u=-0000000000000000"));
    const neg_one = tryParsePriorityField("u=-1, i").?;
    try testing.expectEqual(@as(u3, 3), neg_one.urgency);
    try testing.expect(neg_one.incremental);
}

test "readSome drains .stream-only buffered readers and fails fast on zero progress" {
    const testing = std.testing;

    // 1. `.stream`-only reader with a 4 KiB buffer: `defaultReadVec` fills
    //    `r.buffer` and returns 0 when `dst.len` (9B) < buffer free space.
    const ChunkedStreamReader = struct {
        data: []const u8,
        pos: usize = 0,
        interface: std.Io.Reader,

        fn streamImpl(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
            if (self.pos >= self.data.len) return error.EndOfStream;
            const dst = limit.slice(try io_w.writableSliceGreedy(1));
            const n = @min(dst.len, self.data.len - self.pos);
            @memcpy(dst[0..n], self.data[self.pos..][0..n]);
            self.pos += n;
            io_w.advance(n);
            return n;
        }
    };
    var rbuf: [4096]u8 = undefined;
    var cr = ChunkedStreamReader{
        .data = "hello-h2-header!",
        .interface = .{
            .vtable = &.{ .stream = ChunkedStreamReader.streamImpl },
            .buffer = &rbuf,
            .seek = 0,
            .end = 0,
        },
    };
    var hdr: [9]u8 = undefined;
    try testing.expectEqual(@as(usize, 9), try readSome(&cr.interface, &hdr));
    try testing.expectEqualStrings("hello-h2-", &hdr);
    var rest: [9]u8 = undefined;
    try testing.expectEqual(@as(usize, 7), try readSome(&cr.interface, &rest));
    try testing.expectEqualStrings("header!", rest[0..7]);
    try testing.expectError(error.EndOfStream, readSome(&cr.interface, &rest));

    // 2. Zero-progress `.stream` returning 0 without advancing buffer must
    //    return `error.ReadFailed` after `read_some_max_zero_reads` (bounded, never spin).
    const ZeroProgressReader = struct {
        calls: usize = 0,
        interface: std.Io.Reader,

        fn streamImpl(io_r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
            self.calls += 1;
            return 0;
        }
    };
    var zbuf: [4096]u8 = undefined;
    var zr = ZeroProgressReader{
        .interface = .{
            .vtable = &.{ .stream = ZeroProgressReader.streamImpl },
            .buffer = &zbuf,
            .seek = 0,
            .end = 0,
        },
    };
    try testing.expectError(error.ReadFailed, readSome(&zr.interface, &hdr));
    try testing.expectEqual(read_some_max_zero_reads, zr.calls);

    // 3. `readVec` returning 0 on transient TLS control records (`NewSessionTicket` /
    //    partial ciphertext) then decrypting application_data and `close_notify` -> `EndOfStream`.
    const TlsStyleReader = struct {
        step: usize = 0,
        eof: bool = false,
        interface: std.Io.Reader,

        fn streamImpl(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return error.EndOfStream;
        }
        fn readVecImpl(io_r: *std.Io.Reader, _: [][]u8) std.Io.Reader.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
            if (self.eof) return error.EndOfStream;
            self.step += 1;
            switch (self.step) {
                1, 2 => return 0, // e.g. partial TLS record + NewSessionTicket
                3 => {
                    const msg = "tls-data!";
                    @memcpy(io_r.buffer[io_r.end..][0..msg.len], msg);
                    io_r.end += msg.len;
                    return 0;
                },
                4 => {
                    self.eof = true; // close_notify returns 0 once, next call EndOfStream
                    return 0;
                },
                else => return error.EndOfStream,
            }
        }
    };
    var tbuf: [64]u8 = undefined;
    var tr = TlsStyleReader{
        .interface = .{
            .vtable = &.{ .stream = TlsStyleReader.streamImpl, .readVec = TlsStyleReader.readVecImpl },
            .buffer = &tbuf,
            .seek = 0,
            .end = 0,
        },
    };
    try testing.expectEqual(@as(usize, 9), try readSome(&tr.interface, &hdr));
    try testing.expectEqualStrings("tls-data!", &hdr);
    try testing.expectError(error.EndOfStream, readSome(&tr.interface, &hdr));

    // 4. `.stream`-only reader exceeding `r.buffer.len` rebases empty `seek == end`
    //    instead of bypassing `r.buffer` for small reads.
    const SmallBufStreamReader = struct {
        data: []const u8,
        pos: usize = 0,
        calls: usize = 0,
        interface: std.Io.Reader,

        fn streamImpl(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
            self.calls += 1;
            if (self.pos >= self.data.len) return error.EndOfStream;
            const dst = limit.slice(try io_w.writableSliceGreedy(1));
            const n = @min(dst.len, self.data.len - self.pos);
            @memcpy(dst[0..n], self.data[self.pos..][0..n]);
            self.pos += n;
            io_w.advance(n);
            return n;
        }
    };
    var sbuf: [32]u8 = undefined;
    const stream_data = "0123456789abcdef0123456789abcdef" ++ "ABCDEFGHIJKLMNOP";
    var sr = SmallBufStreamReader{
        .data = stream_data,
        .interface = .{
            .vtable = &.{ .stream = SmallBufStreamReader.streamImpl },
            .buffer = &sbuf,
            .seek = 0,
            .end = 0,
        },
    };
    var b32: [32]u8 = undefined;
    var total_read: usize = 0;
    while (total_read < 32) {
        total_read += try readSome(&sr.interface, b32[total_read..]);
    }
    try testing.expectEqualStrings(stream_data[0..32], &b32);
    // Now `r.seek == r.end == 32 == sbuf.len`: reading 4 bytes must rebase and fill `sbuf` (16B) in 1 call.
    var b4: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), try readSome(&sr.interface, &b4));
    try testing.expectEqualStrings("ABCD", &b4);
    try testing.expectEqual(@as(usize, 12), sr.interface.bufferedLen());
    try testing.expect(isThreadedIo(testing.io));
    try testing.expect(validateInboundFrameHeader(.{ .length = 100, .ftype = .ping, .flags = 0, .sid = 0 }) == .frame_size_error);
    // Fuzz-safety: `validateInboundFrame` must not panic when `fh.length >= 4` but `payload.len < 4`.
    const short_prio_hdr = parseHeader(&[_]u8{ 0x00, 0x00, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00 });
    try testing.expectEqual(@as(?ErrorCode, .frame_size_error), validateInboundFrame(short_prio_hdr, &.{}));
}

test "Issues #73 & #74: runTimed fails fast on ConcurrencyUnavailable and header block caps scale" {
    const testing = std.testing;
    var no_conc: std.Io.Threaded = .init(testing.allocator, .{
        .concurrent_limit = .nothing,
        .environ = .empty,
    });
    defer no_conc.deinit();
    const io = no_conc.io();

    const Probe = struct {
        called: bool = false,
        fn work(self: *@This()) anyerror!void {
            self.called = true;
        }
    };

    var p1: Probe = .{};
    try testing.expectError(error.ConcurrencyUnavailable, runTimed(io, 5_000, Probe.work, .{&p1}));
    try testing.expect(!p1.called);

    var p2_probe: Probe = .{};
    try testing.expectError(error.ConcurrencyUnavailable, runTimedNs(io, 5 * std.time.ns_per_ms, Probe.work, .{&p2_probe}));
    try testing.expect(!p2_probe.called);

    // Timeout == 0 disables timed select and runs inline even with concurrent_limit = .nothing.
    var p3: Probe = .{};
    try runTimed(io, 0, Probe.work, .{&p3});
    try testing.expect(p3.called);

    var p4: Probe = .{};
    try runTimedNs(io, 0, Probe.work, .{&p4});
    try testing.expect(p4.called);

    // Issue #74 helpers: `0` falls back to safe 256 KiB default; continuation frame cap scales.
    try testing.expectEqual(@as(usize, default_max_header_block_bytes), effectiveMaxHeaderBlockBytes(0));
    try testing.expectEqual(@as(usize, 512 * 1024), effectiveMaxHeaderBlockBytes(512 * 1024));
    try testing.expectEqual(@as(usize, 256), effectiveMaxContinuationFrames(default_max_header_block_bytes, our_max_frame_size));
    try testing.expect(effectiveMaxContinuationFrames(8 * 1024 * 1024, our_max_frame_size) > 512);
}
