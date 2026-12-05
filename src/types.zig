//! Protocol-agnostic HTTP types used by the HTTP/2 server driver. These have
//! **no transport dependency** (no TLS, no sockets), so the driver can run over
//! any `std.Io.Reader`/`Writer` pair.
//!
//! The model is streaming: a handler accumulates response headers, then writes
//! the body incrementally; framing (DATA frames + END_STREAM) is the driver's
//! concern. Trailers are supported for gRPC (`grpc-status`/`grpc-message`).

const std = @import("std");
const proto = @import("proto.zig");

pub const Header = struct { name: []const u8, value: []const u8 };
pub const StreamPriority = proto.StreamPriority;

pub const HeaderValueIterator = struct {
    headers: []const Header,
    name: []const u8,
    index: usize = 0,

    pub fn next(self: *HeaderValueIterator) ?[]const u8 {
        while (self.index < self.headers.len) {
            const h = self.headers[self.index];
            self.index += 1;
            if (std.ascii.eqlIgnoreCase(h.name, self.name)) return h.value;
        }
        return null;
    }
};

pub const Request = struct {
    method: []const u8 = "",
    target: []const u8 = "",
    /// HTTP minor version (0 or 1 for HTTP/1.0 / HTTP/1.1). For H2 this is left
    /// at 0; callers that care should look at the driver instead.
    minor_version: u8 = 0,
    headers: []const Header = &.{},
    content_length: ?u64 = null,
    keep_alive: bool = false,
    /// Wire `:scheme` pseudo-header (e.g. `"https"` / `"http"`), when provided by the driver.
    scheme: []const u8 = "",
    /// Wire `:authority` pseudo-header, when provided by the driver.
    authority: []const u8 = "",
    /// RFC 8441 Extended `CONNECT` `:protocol` pseudo-header (e.g. `"websocket"`),
    /// or `null` for standard HTTP requests.
    protocol: ?[]const u8 = null,
    /// RFC 9218 Extensible Priority parameters parsed from the `priority` header.
    priority: StreamPriority = .{},
    /// Validated request trailers populated once the request body reaches EOF.
    trailers: []const Header = &.{},

    pub fn get(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Returns a zero-allocation iterator yielding every header value matching
    /// `name` (case-insensitive) in wire order.
    pub fn getAll(self: *const Request, name: []const u8) HeaderValueIterator {
        return .{ .headers = self.headers, .name = name };
    }

    pub fn getTrailer(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.trailers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    pub fn path(self: *const Request) []const u8 {
        const q = std.mem.indexOfScalar(u8, self.target, '?') orelse return self.target;
        return self.target[0..q];
    }
};

/// Protocol-agnostic body/head emission backend behind `Response`. The HTTP/2
/// driver supplies a sink bound to a stream. Keeping this a vtable (not a tagged
/// union) means these shared types never import the driver, so there is no
/// module cycle.
pub const Sink = struct {
    ctx: *anyopaque,
    vtable: *const Vtable,

    pub const Vtable = struct {
        /// Emit the response head (status + headers). Called once, lazily, on the
        /// first body write or on finish.
        sendHead: *const fn (ctx: *anyopaque, res: *Response) anyerror!void,
        /// Emit one body chunk (already counted in `res.body_bytes`).
        writeBody: *const fn (ctx: *anyopaque, res: *Response, bytes: []const u8) anyerror!void,
        /// Flush/terminate the response (final chunk, END_STREAM, etc.).
        finish: *const fn (ctx: *anyopaque, res: *Response) anyerror!void,
        /// Optional coalesced fast path: emit the response head, complete body
        /// (may be empty), and END_STREAM together in as few flushes as possible.
        /// Falls back to `sendHead` + `writeBody` + `finish` when null.
        sendComplete: ?*const fn (ctx: *anyopaque, res: *Response, body: []const u8) anyerror!void = null,
        /// Optional `1xx` informational HEADERS emission (e.g. `103 Early Hints`,
        /// `100 Continue`) before the final response head is sent.
        sendInformational: ?*const fn (ctx: *anyopaque, status_code: u16, headers: []const Header) anyerror!void = null,
        /// Optional scatter-gather body emission (`slices` already counted in `res.body_bytes`),
        /// coalescing multi-chunk writes into a single lock + flush.
        writeBodyVec: ?*const fn (ctx: *anyopaque, res: *Response, slices: []const []const u8) anyerror!void = null,
        /// Optional transport flush hook invoked by `Response.flush()`.
        flush: ?*const fn (ctx: *anyopaque, res: *Response) anyerror!void = null,
    };
};

/// Default cork buffer watermark (16 KiB, matching one standard HTTP/2 frame)
/// before `Response.write` auto-flushes while corked.
pub const response_cork_watermark: usize = 16 * 1024;

/// Streaming response writer. Headers are accumulated, then flushed lazily on
/// the first body write (or on `finish`) via the `Sink`.
pub const Response = struct {
    arena: std.mem.Allocator,
    sink: Sink,
    status_code: u16 = 200,
    extra: std.ArrayList(Header) = .empty,
    /// Trailing header fields, sent after the body (HTTP/2 trailers). Used by
    /// gRPC for `grpc-status`/`grpc-message`.
    trailers: std.ArrayList(Header) = .empty,
    content_length: ?u64 = null,
    has_explicit_cl: bool = false,
    minor_version: u8 = 1,
    keep_alive: bool = true,

    head_sent: bool = false,
    /// Internal guard set only on header-only completion paths (`finish()` with
    /// empty body / `send()` when bodyless) so `H2Sink.sendHead` rejects
    /// pre-head body writes after `DeadlineExceeded` while permitting empty
    /// error-recovery heads (e.g. gRPC Trailers-Only `DEADLINE_EXCEEDED`).
    allow_post_deadline_head: bool = false,
    /// Guard set by `finish()` so the trailing END_STREAM (and any trailers) is
    /// emitted exactly once. The driver also calls `finish()` after the handler
    /// returns, so it must be idempotent — otherwise a handler that finishes
    /// itself (e.g. setting gRPC trailers) triggers a duplicate END_STREAM.
    finished: bool = false,
    /// Total body bytes written to the wire (for access logging / metrics).
    /// Remains 0 when the response suppresses body transmission (`HEAD`, `204`, `304`).
    body_bytes: u64 = 0,
    /// Set by the driver for requests whose responses MUST NOT carry a body
    /// (e.g. `HEAD`), so `body_bytes` and corking reflect actual wire output.
    suppress_body: bool = false,
    /// When `true`, small `write()` chunks accumulate in `cork_buf` up to
    /// `response_cork_watermark` (or `flush()` / `finish()`) to avoid emitting
    /// tiny DATA frames and per-chunk TLS/socket flushes.
    corked: bool = false,
    cork_buf: std.ArrayList(u8) = .empty,

    fn bodySuppressed(self: *const Response) bool {
        return self.suppress_body or self.status_code == 204 or self.status_code == 304;
    }

    pub fn status(self: *Response, code: u16) void {
        if (self.head_sent or self.finished) return;
        self.status_code = code;
    }

    /// Appends a response header field. Validates RFC 9113/9110 field syntax;
    /// unlike `trailer()` and `sendInformational()`, connection-specific headers
    /// (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
    /// `upgrade`, `te`) are accepted here for HTTP/1.1 proxy forwarding
    /// convenience and stripped during HTTP/2 HPACK encoding.
    pub fn header(self: *Response, name: []const u8, value: []const u8) !void {
        if (self.head_sent or self.finished) return error.HeadAlreadySent;
        if (!proto.isValidOutboundHeaderName(name) or !proto.isValidFieldValue(value)) {
            return error.InvalidHeader;
        }
        var parsed_cl: ?u64 = null;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const cl = proto.parseContentLength(value) orelse return error.InvalidHeader;
            if (self.content_length) |prev| {
                if (prev != cl) return error.InvalidHeader;
                if (self.has_explicit_cl) return;
            }
            parsed_cl = cl;
        }
        const nm = try self.arena.dupe(u8, name);
        errdefer self.arena.free(nm);
        const vl = try self.arena.dupe(u8, value);
        errdefer self.arena.free(vl);
        try self.extra.append(self.arena, .{
            .name = nm,
            .value = vl,
        });
        if (parsed_cl) |cl| {
            self.content_length = cl;
            self.has_explicit_cl = true;
        }
    }

    pub fn setContentLength(self: *Response, n: u64) void {
        if (self.head_sent or self.finished) return;
        self.content_length = n;
    }

    /// Adds a trailing header (emitted after the body as HTTP/2 trailers).
    pub fn trailer(self: *Response, name: []const u8, value: []const u8) !void {
        if (self.finished) return error.ResponseFinished;
        if (!proto.isValidOutboundHeaderName(name) or !proto.isValidFieldValue(value) or
            proto.isConnectionSpecificHeader(name) or std.ascii.eqlIgnoreCase(name, "te"))
        {
            return error.InvalidHeader;
        }
        const nm = try self.arena.dupe(u8, name);
        errdefer self.arena.free(nm);
        const vl = try self.arena.dupe(u8, value);
        errdefer self.arena.free(vl);
        try self.trailers.append(self.arena, .{
            .name = nm,
            .value = vl,
        });
    }

    fn ensureHead(self: *Response) !void {
        if (self.head_sent) return;
        try self.sink.vtable.sendHead(self.sink.ctx, self);
        self.head_sent = true;
    }

    /// Explicitly flushes the final response HEADERS (without `END_STREAM`)
    /// before any body bytes are written — e.g. to complete an RFC 8441 Extended
    /// `CONNECT` (`200`) handshake before waiting on full-duplex client frames.
    pub fn flushHead(self: *Response) !void {
        if (self.finished) return error.ResponseFinished;
        try self.ensureHead();
    }

    /// Emits an HTTP `1xx` informational response block (`100..199`, excluding
    /// `101` which RFC 9113 §8.3.2 forbids in HTTP/2) immediately without
    /// marking the final response head as sent.
    pub fn sendInformational(self: *Response, status_code: u16, headers: []const Header) !void {
        if (self.head_sent or self.finished) return error.HeadAlreadySent;
        if (status_code < 100 or status_code > 199 or status_code == 101) {
            return error.InvalidInformationalStatus;
        }
        for (headers) |h| {
            if (h.name.len == 0 or h.name[0] == ':') return error.InvalidInformationalHeader;
            for (h.name) |ch| {
                if (!proto.isTokenChar(ch)) return error.InvalidInformationalHeader;
            }
            if (!proto.isValidFieldValue(h.value)) return error.InvalidInformationalHeader;
            if (proto.isConnectionSpecificHeader(h.name) or
                std.ascii.eqlIgnoreCase(h.name, "te") or
                std.ascii.eqlIgnoreCase(h.name, "content-length"))
            {
                return error.InvalidInformationalHeader;
            }
        }
        if (self.sink.vtable.sendInformational) |send_info| {
            try send_info(self.sink.ctx, status_code, headers);
        }
    }

    /// Convenience helper for RFC 8297 `103 Early Hints` (e.g. `Link: <...>; rel=preload`).
    pub fn sendEarlyHints(self: *Response, headers: []const Header) !void {
        return self.sendInformational(103, headers);
    }

    fn flushCorkBuf(self: *Response) !void {
        if (self.cork_buf.items.len == 0) return;
        const pending = self.cork_buf.items;
        self.ensureHead() catch |err| {
            if (err == error.DeadlineExceeded) self.cork_buf.items.len = 0;
            return err;
        };
        // Clear already-committed/aborted corked bytes on `DeadlineExceeded` so
        // gRPC trailer recovery (`res.trailer("grpc-status", "4"); res.finish()`)
        // does not retry `writeBody` on an expired stream.
        self.sink.vtable.writeBody(self.sink.ctx, self, pending) catch |err| {
            if (err == error.DeadlineExceeded) self.cork_buf.items.len = 0;
            return err;
        };
        self.cork_buf.items.len = 0;
        if (!self.bodySuppressed()) self.body_bytes +|= @as(u64, pending.len);
    }

    /// Enables or disables response corking. Disabling corking immediately
    /// flushes any buffered body bytes to the underlying sink.
    pub fn setCork(self: *Response, enabled: bool) !void {
        if (self.finished) return error.ResponseFinished;
        if (!enabled) try self.flushCorkBuf();
        self.corked = enabled;
    }

    /// Flushes any corked body bytes (and the response head if pending) to the
    /// underlying transport.
    pub fn flush(self: *Response) !void {
        if (self.finished) return error.ResponseFinished;
        try self.flushCorkBuf();
        try self.ensureHead();
        if (self.sink.vtable.flush) |f| try f(self.sink.ctx, self);
    }

    /// Writes a body chunk, streaming it immediately (or coalescing into
    /// `cork_buf` up to `response_cork_watermark` when `corked == true`).
    pub fn write(self: *Response, bytes: []const u8) !void {
        if (self.finished) return error.ResponseFinished;
        if (bytes.len == 0) {
            if (!self.corked) {
                try self.flushCorkBuf();
                try self.ensureHead();
            }
            return;
        }
        if (self.corked and bytes.len < response_cork_watermark -| self.cork_buf.items.len) {
            try self.cork_buf.appendSlice(self.arena, bytes);
            return;
        }
        if (self.cork_buf.items.len > 0) {
            const one = [_][]const u8{bytes};
            return self.writeVec(&one);
        }
        try self.ensureHead();
        try self.sink.vtable.writeBody(self.sink.ctx, self, bytes);
        if (!self.bodySuppressed()) self.body_bytes +|= @as(u64, bytes.len);
    }

    /// Writes multiple body slices (e.g. CDN slab/page cache chunks) in a single
    /// sink batch without copying into a contiguous intermediate buffer.
    pub fn writeVec(self: *Response, slices: []const []const u8) !void {
        if (self.finished) return error.ResponseFinished;
        var total: usize = 0;
        for (slices) |s| {
            total = std.math.add(usize, total, s.len) catch return error.WriteFailed;
        }
        if (total == 0) {
            if (!self.corked) {
                try self.flushCorkBuf();
                try self.ensureHead();
            }
            return;
        }
        if (self.cork_buf.items.len > 0) {
            // Coalesce corked bytes + caller slices into a single `writeBodyVec`
            // batch when the stack vector fits, preserving `cork_buf` on error.
            if (self.sink.vtable.writeBodyVec) |wbv| {
                if (slices.len < 16) {
                    self.ensureHead() catch |err| {
                        if (err == error.DeadlineExceeded) self.cork_buf.items.len = 0;
                        return err;
                    };
                    var combined: [16][]const u8 = undefined;
                    combined[0] = self.cork_buf.items;
                    @memcpy(combined[1 .. 1 + slices.len], slices);
                    wbv(self.sink.ctx, self, combined[0 .. 1 + slices.len]) catch |err| {
                        if (err == error.DeadlineExceeded) self.cork_buf.items.len = 0;
                        return err;
                    };
                    const cork_len = self.cork_buf.items.len;
                    self.cork_buf.items.len = 0;
                    if (!self.bodySuppressed()) self.body_bytes +|= @as(u64, cork_len) +| @as(u64, total);
                    return;
                }
            }
            try self.flushCorkBuf();
        }
        try self.ensureHead();
        if (self.sink.vtable.writeBodyVec) |wbv| {
            try wbv(self.sink.ctx, self, slices);
            if (!self.bodySuppressed()) self.body_bytes +|= @as(u64, total);
            return;
        }
        for (slices) |s| {
            if (s.len > 0) {
                try self.sink.vtable.writeBody(self.sink.ctx, self, s);
                if (!self.bodySuppressed()) self.body_bytes +|= @as(u64, s.len);
            }
        }
    }

    pub fn print(self: *Response, comptime fmt: []const u8, args: anytype) !void {
        var stack_buf: [1024]u8 = undefined;
        if (std.fmt.bufPrint(&stack_buf, fmt, args)) |s| {
            return self.write(s);
        } else |err| switch (err) {
            error.NoSpaceLeft => {
                const s = try std.fmt.allocPrint(self.arena, fmt, args);
                defer self.arena.free(s);
                return self.write(s);
            },
        }
    }

    /// Convenience: send a complete response body with a known length.
    /// Uses the sink's coalesced `sendComplete` fast path when available so
    /// HEADERS + final DATA(END_STREAM) (or HEADERS(END_STREAM) when empty)
    /// are flushed together.
    pub fn send(self: *Response, code: u16, content_type: []const u8, body: []const u8) !void {
        if (self.finished) return error.ResponseFinished;
        if (self.head_sent) return error.HeadAlreadySent;
        // RFC 9110 §15 / RFC 9113 §8.1: final response status MUST be 200..599.
        if (code < 200 or code > 599) return error.InvalidHeader;
        if (!proto.isValidFieldValue(content_type)) return error.InvalidHeader;

        // Snapshot mutable head metadata so pre-head sink failures (e.g.
        // `DeadlineExceeded` before HEADERS are emitted) roll back cleanly and
        // never leave a stale `content-length` or duplicate `content-type` for
        // subsequent gRPC Trailers-Only / 504 error recovery.
        const prev_status = self.status_code;
        const prev_extra_len = self.extra.items.len;
        const prev_cl = self.content_length;
        const prev_explicit_cl = self.has_explicit_cl;
        errdefer if (!self.head_sent) {
            self.status_code = prev_status;
            self.extra.items.len = prev_extra_len;
            self.content_length = prev_cl;
            self.has_explicit_cl = prev_explicit_cl;
        };

        self.status(code);
        // RFC 9110 §8.6: MUST NOT emit `content-length` on 204 responses.
        const total_len: u64 = @as(u64, self.cork_buf.items.len) +| @as(u64, body.len);
        const suppressed = self.bodySuppressed();
        if (code == 204) {
            self.content_length = null;
        } else {
            if (!suppressed and self.has_explicit_cl and self.content_length != null and self.content_length.? != total_len) {
                return error.InvalidHeader;
            }
            self.setContentLength(total_len);
        }
        if (self.trailers.items.len == 0 or code == 204 or code == 304) {
            if (self.sink.vtable.sendComplete) |send_complete| {
                if (suppressed or self.cork_buf.items.len == 0 or total_len <= response_cork_watermark) {
                    var stack_ct: [1]Header = undefined;
                    const use_stack_ct = self.extra.items.len == 0 and self.extra.capacity == 0;
                    if (use_stack_ct) {
                        self.extra = .initBuffer(&stack_ct);
                        self.extra.appendAssumeCapacity(.{ .name = "content-type", .value = content_type });
                    } else {
                        try self.header("content-type", content_type);
                    }
                    defer if (use_stack_ct) {
                        self.extra = .empty;
                    };
                    if (suppressed) {
                        try send_complete(self.sink.ctx, self, "");
                        self.cork_buf.items.len = 0;
                        self.head_sent = true;
                        self.finished = true;
                        return;
                    } else if (self.cork_buf.items.len == 0) {
                        try send_complete(self.sink.ctx, self, body);
                        self.body_bytes +|= @as(u64, body.len);
                        self.head_sent = true;
                        self.finished = true;
                        return;
                    } else {
                        const prev_len = self.cork_buf.items.len;
                        if (body.len > 0) {
                            self.cork_buf.appendSlice(self.arena, body) catch |err| {
                                self.cork_buf.items.len = prev_len;
                                return err;
                            };
                        }
                        // Preserve pre-head cork_buf on transient write failure, but clear
                        // on `head_sent == true` or `DeadlineExceeded` so recovery `finish()`
                        // / `send(504, ..., "")` never retries expired corked bytes.
                        send_complete(self.sink.ctx, self, self.cork_buf.items) catch |err| {
                            self.cork_buf.items.len = if (self.head_sent or err == error.DeadlineExceeded) 0 else prev_len;
                            return err;
                        };
                        self.cork_buf.items.len = 0;
                        self.body_bytes +|= total_len;
                        self.head_sent = true;
                        self.finished = true;
                        return;
                    }
                }
            }
        }
        try self.header("content-type", content_type);
        if (suppressed) {
            self.cork_buf.items.len = 0;
            self.allow_post_deadline_head = true;
            defer self.allow_post_deadline_head = false;
            try self.ensureHead();
        } else if (body.len > 0) {
            const one = [_][]const u8{body};
            try self.writeVec(&one);
        } else if (self.cork_buf.items.len == 0) {
            self.allow_post_deadline_head = true;
            defer self.allow_post_deadline_head = false;
            try self.ensureHead();
        } else {
            try self.flushCorkBuf();
            try self.ensureHead();
        }
        try self.finish();
    }

    pub fn finish(self: *Response) !void {
        if (self.finished) return;
        const suppressed = self.bodySuppressed();
        if (!self.head_sent and (self.trailers.items.len == 0 or self.status_code == 204 or self.status_code == 304)) {
            if (self.sink.vtable.sendComplete) |send_complete| {
                const body = if (suppressed) "" else self.cork_buf.items;
                send_complete(self.sink.ctx, self, body) catch |err| {
                    if (self.head_sent or err == error.DeadlineExceeded) {
                        self.cork_buf.items.len = 0;
                    }
                    return err;
                };
                self.cork_buf.items.len = 0;
                if (!suppressed) self.body_bytes +|= @as(u64, body.len);
                self.head_sent = true;
                self.finished = true;
                return;
            }
        }
        if (suppressed) {
            self.cork_buf.items.len = 0;
        } else {
            try self.flushCorkBuf();
        }
        if (!self.head_sent) {
            self.allow_post_deadline_head = true;
            defer self.allow_post_deadline_head = false;
            try self.ensureHead();
        }
        try self.sink.vtable.finish(self.sink.ctx, self);
        self.finished = true;
    }
};

/// Incremental request-body reader for streaming requests (gRPC client-streaming
/// / bidi). The driver supplies this when it delivers request DATA to a
/// still-running handler instead of buffering the whole body. `read` returns 0
/// at end-of-body (peer half-close); errors on transport teardown.
pub const BodyReader = struct {
    ctx: *anyopaque,
    readFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!usize,

    pub fn read(self: BodyReader, buf: []u8) anyerror!usize {
        return self.readFn(self.ctx, buf);
    }
};

pub const Context = struct {
    req: *Request,
    res: *Response,
    arena: std.mem.Allocator,
    io: std.Io,
    /// Opaque pointer to shared application state (set via Server.userdata).
    userdata: ?*anyopaque,
    /// Optional per-connection opaque context supplied via `serveConnWithOptions`
    /// (e.g. negotiated TLS fingerprint, ALPN, or mTLS peer identity). Null for
    /// plain `serveConn`.
    conn_userdata: ?*anyopaque = null,
    /// Optional per-stream opaque pointer persisted across an `InlineHandler`
    /// fallback to `Server.handler` on the same stream (e.g. passing pre-parsed
    /// request/WAF state allocated on `ctx.arena` without re-running side effects
    /// on the worker pool). Always starts `null` for each new stream.
    stream_userdata: ?*anyopaque = null,
    /// Streaming request-body reader. The HTTP/2 driver sets this so the handler
    /// can pull the body incrementally; null when there is no body.
    body_reader: ?BodyReader = null,
    /// Whether the request carries a body, as determined by the driver (HTTP/2
    /// END_STREAM framing). A request may have a body with no content-length
    /// header (H2), so consult this rather than sniffing headers.
    has_body: bool = false,
    /// Client (peer) IP as a string, when the driver knows it — used to build
    /// X-Forwarded-For. Null when unavailable.
    client_ip: ?[]const u8 = null,
    /// Scheme this node received the request on ("http" / "https") — used for
    /// X-Forwarded-Proto. Secure (TLS) is `!eql(scheme, "http")`.
    scheme: []const u8 = "http",

    /// Per-RPC deadline support. The HTTP/2 driver arms a watchdog that aborts
    /// a blocking `body_reader.read()`/`res.write()` with `error.DeadlineExceeded`
    /// once `deadline` passes. Null when the driver doesn't provide it.
    set_deadline_ctx: ?*anyopaque = null,
    set_deadline_fn: ?*const fn (ctx: *anyopaque, deadline: std.Io.Timestamp) void = null,

    /// Optional driver callback returning received request trailers once
    /// `END_STREAM` has been observed on the request body.
    trailers_ctx: ?*anyopaque = null,
    trailers_fn: ?*const fn (ctx: *anyopaque) []const Header = null,

    /// Arms a per-RPC deadline at an absolute timestamp. No-op if unsupported.
    pub fn setDeadline(self: *Context, deadline: std.Io.Timestamp) void {
        if (self.set_deadline_fn) |f| f(self.set_deadline_ctx.?, deadline);
    }

    /// Convenience: arm a deadline `ns` nanoseconds from now (e.g. from a parsed
    /// `grpc-timeout`). No-op if unsupported.
    pub fn setDeadlineIn(self: *Context, ns: u64) void {
        const now = std.Io.Timestamp.now(self.io, .awake);
        self.setDeadline(.{ .nanoseconds = now.nanoseconds + @as(i96, ns) });
    }

    /// Returns validated request trailers received on this stream (empty until
    /// the peer closes its send half with trailing `HEADERS(END_STREAM)`).
    pub fn trailers(self: *const Context) []const Header {
        if (self.trailers_fn) |f| return f(self.trailers_ctx.?);
        return self.req.trailers;
    }
};

pub const Handler = *const fn (ctx: *Context) anyerror!void;

/// Non-blocking reader-thread handler invoked for bodyless requests (`!ctx.has_body`).
/// Return `true` when the response was handled inline, or `false` (before sending
/// headers) to hand the decoded request off to `Server.handler` on the worker pool.
pub const InlineHandler = *const fn (ctx: *Context) anyerror!bool;

test "Context.setDeadlineIn handles u64 values above maxInt(i64) without panicking (#23)" {
    const Capture = struct {
        seen: ?std.Io.Timestamp = null,
        fn set(ctx: *anyopaque, dl: std.Io.Timestamp) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.seen = dl;
        }
    };
    var cap: Capture = .{};
    var req: Request = .{
        .method = "GET",
        .target = "/",
        .minor_version = 0,
        .headers = &.{},
        .content_length = null,
        .keep_alive = true,
    };
    var res: Response = undefined;
    var ctx: Context = .{
        .req = &req,
        .res = &res,
        .arena = std.testing.allocator,
        .io = std.testing.io,
        .userdata = null,
        .set_deadline_ctx = &cap,
        .set_deadline_fn = Capture.set,
    };
    const big_ns: u64 = @as(u64, std.math.maxInt(i64)) + 4096;
    ctx.setDeadlineIn(big_ns);
    try std.testing.expect(cap.seen != null);
    try std.testing.expect(cap.seen.?.nanoseconds >= @as(i96, big_ns));
}

test "Response.write and Response.send reject writes after finish()" {
    const DummySink = struct {
        heads: usize = 0,
        writes: usize = 0,
        finishes: usize = 0,
        fn sendHead(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.heads += 1;
        }
        fn writeBody(ctx: *anyopaque, _: *Response, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.writes += 1;
        }
        fn finish(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.finishes += 1;
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var ds: DummySink = .{};
    const vtable: Sink.Vtable = .{
        .sendHead = DummySink.sendHead,
        .writeBody = DummySink.writeBody,
        .finish = DummySink.finish,
    };
    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &ds, .vtable = &vtable },
    };
    try res.write("hello");
    try res.finish();
    try std.testing.expectError(error.ResponseFinished, res.write("late"));
    try std.testing.expectError(error.ResponseFinished, res.send(200, "text/plain", "late"));
    try std.testing.expectEqual(@as(usize, 1), ds.heads);
    try std.testing.expectEqual(@as(usize, 1), ds.writes);
    try std.testing.expectEqual(@as(usize, 1), ds.finishes);
}

test "Response.sendInformational and sendEarlyHints enforce RFC 9113 / RFC 9110 rules" {
    const InfoSink = struct {
        infos: usize = 0,
        last_code: u16 = 0,
        heads: usize = 0,
        fn sendInfo(ctx: *anyopaque, code: u16, _: []const Header) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.infos += 1;
            self.last_code = code;
        }
        fn sendHead(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.heads += 1;
        }
        fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {}
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var is: InfoSink = .{};
    const vtable: Sink.Vtable = .{
        .sendHead = InfoSink.sendHead,
        .writeBody = InfoSink.writeBody,
        .finish = InfoSink.finish,
        .sendInformational = InfoSink.sendInfo,
    };
    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &is, .vtable = &vtable },
    };
    // Invalid codes (101, 99, 200) rejected.
    try std.testing.expectError(error.InvalidInformationalStatus, res.sendInformational(101, &.{}));
    try std.testing.expectError(error.InvalidInformationalStatus, res.sendInformational(99, &.{}));
    try std.testing.expectError(error.InvalidInformationalStatus, res.sendInformational(200, &.{}));
    // Forbidden headers (pseudo, content-length, connection, te) rejected.
    try std.testing.expectError(error.InvalidInformationalHeader, res.sendEarlyHints(&.{.{ .name = ":status", .value = "103" }}));
    try std.testing.expectError(error.InvalidInformationalHeader, res.sendEarlyHints(&.{.{ .name = "content-length", .value = "0" }}));
    try std.testing.expectError(error.InvalidInformationalHeader, res.sendEarlyHints(&.{.{ .name = "connection", .value = "close" }}));

    // Valid 103 + 100 leave head_sent false; flushHead sends final head and blocks further 1xx.
    try res.sendEarlyHints(&.{.{ .name = "link", .value = "</app.css>; rel=preload; as=style" }});
    try res.sendInformational(100, &.{});
    try std.testing.expectEqual(@as(usize, 2), is.infos);
    try std.testing.expectEqual(@as(u16, 100), is.last_code);
    try std.testing.expect(!res.head_sent);

    try res.flushHead();
    try std.testing.expect(res.head_sent);
    try std.testing.expectEqual(@as(usize, 1), is.heads);
    try std.testing.expectError(error.HeadAlreadySent, res.sendEarlyHints(&.{}));
}

test "Response corking, writeVec, outbound InvalidHeader guard, and Request.getAll" {
    const BatchSink = struct {
        writes: usize = 0,
        vec_calls: usize = 0,
        complete_calls: usize = 0,
        out: std.ArrayList(u8) = .empty,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.writes += 1;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn writeBodyVec(ctx: *anyopaque, _: *Response, slices: []const []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.vec_calls += 1;
            for (slices) |s| try self.out.appendSlice(std.testing.allocator, s);
        }
        fn sendComplete(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.complete_calls += 1;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var bs: BatchSink = .{};
    defer bs.out.deinit(std.testing.allocator);
    const vtable: Sink.Vtable = .{
        .sendHead = BatchSink.sendHead,
        .writeBody = BatchSink.writeBody,
        .writeBodyVec = BatchSink.writeBodyVec,
        .sendComplete = BatchSink.sendComplete,
        .finish = BatchSink.finish,
    };
    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &bs, .vtable = &vtable },
    };

    // Outbound CRLF / pseudo-header injection rejected locally with `error.InvalidHeader`.
    try std.testing.expectError(error.InvalidHeader, res.header(":status", "200"));
    try std.testing.expectError(error.InvalidHeader, res.header("x-bad", "val\r\ninjected: 1"));
    try std.testing.expectError(error.InvalidHeader, res.trailer("connection", "close"));

    // 10 small corked writes coalesce into `sendComplete` on `finish()` with 0 intermediate `writeBody` calls!
    try res.setCork(true);
    for (0..10) |_| try res.write("chunk-");
    try std.testing.expectEqual(@as(usize, 0), bs.writes);
    try res.finish();
    try std.testing.expectEqual(@as(usize, 1), bs.complete_calls);
    try std.testing.expectEqual(@as(u64, 60), res.body_bytes);

    // Corked writes followed by `send()` preserve exact `content_length = cork + body` and coalesce!
    var res2: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &bs, .vtable = &vtable },
    };
    bs.out.clearRetainingCapacity();
    try res2.setCork(true);
    try res2.write("prefix-");
    try res2.send(200, "text/plain", "suffix");
    try std.testing.expectEqual(@as(?u64, 13), res2.content_length);
    try std.testing.expectEqual(@as(usize, 2), bs.complete_calls);
    try std.testing.expectEqualStrings("prefix-suffix", bs.out.items);

    // Request.getAll yields all matching headers case-insensitively.
    const hdrs = [_]Header{
        .{ .name = "accept-encoding", .value = "br" },
        .{ .name = "x-other", .value = "1" },
        .{ .name = "Accept-Encoding", .value = "gzip" },
    };
    const req: Request = .{
        .method = "GET",
        .target = "/",
        .minor_version = 0,
        .headers = &hdrs,
        .content_length = null,
        .keep_alive = true,
        .scheme = "https",
        .authority = "cdn.example.com",
    };
    var it = req.getAll("accept-encoding");
    try std.testing.expectEqualStrings("br", it.next().?);
    try std.testing.expectEqualStrings("gzip", it.next().?);
    try std.testing.expectEqual(@as(?[]const u8, null), it.next());
}

test "Batch 2: Response state machine guards, 204 content-length suppression, writeVec coalescing, and sink-error cork preservation" {
    const TestSink = struct {
        fail_writes: bool = false,
        vec_calls: usize = 0,
        finished: usize = 0,
        out: std.ArrayList(u8) = .empty,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail_writes) return error.WriteFailed;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn writeBodyVec(ctx: *anyopaque, _: *Response, slices: []const []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail_writes) return error.WriteFailed;
            self.vec_calls += 1;
            for (slices) |s| try self.out.appendSlice(std.testing.allocator, s);
        }
        fn finish(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.finished += 1;
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var ts: TestSink = .{};
    defer ts.out.deinit(std.testing.allocator);
    const vtable: Sink.Vtable = .{
        .sendHead = TestSink.sendHead,
        .writeBody = TestSink.writeBody,
        .writeBodyVec = TestSink.writeBodyVec,
        .finish = TestSink.finish,
    };

    // 1. header/status/setContentLength/send after head_sent, trailer after finish.
    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &ts, .vtable = &vtable },
    };
    try res.flushHead();
    try std.testing.expectError(error.HeadAlreadySent, res.header("x-late", "1"));
    try std.testing.expectError(error.HeadAlreadySent, res.send(200, "text/plain", "late"));
    res.status(500);
    res.setContentLength(999);
    try std.testing.expectEqual(@as(u16, 200), res.status_code);
    try std.testing.expectEqual(@as(?u64, null), res.content_length);
    try res.finish();
    try std.testing.expectError(error.ResponseFinished, res.trailer("x-t", "1"));

    // 2. send() validates content_type before mutating status, omits CL on 204, and finishes on fallback sink.
    var res2: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &ts, .vtable = &vtable },
    };
    try std.testing.expectError(error.InvalidHeader, res2.send(201, "bad\r\ntype", "hi"));
    try std.testing.expectEqual(@as(u16, 200), res2.status_code);
    try res2.send(204, "text/plain", "");
    try std.testing.expectEqual(@as(?u64, null), res2.content_length);
    try std.testing.expect(res2.finished);
    try std.testing.expectEqual(@as(usize, 2), ts.finished);

    // 3. Sink failure preserves cork_buf and body_bytes; writeVec coalesces cork_buf + slices in 1 call.
    var res3: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &ts, .vtable = &vtable },
    };
    try res3.setCork(true);
    try res3.write("hello-");
    ts.fail_writes = true;
    const big_slice: [response_cork_watermark + 16]u8 = @splat('x');
    try std.testing.expectError(error.WriteFailed, res3.writeVec(&.{&big_slice}));
    try std.testing.expectEqual(@as(u64, 0), res3.body_bytes);
    try std.testing.expectEqualStrings("hello-", res3.cork_buf.items);

    ts.fail_writes = false;
    try res3.writeVec(&.{ &big_slice, "!" });
    try std.testing.expectEqual(@as(usize, 1), ts.vec_calls);
    try std.testing.expectEqual(@as(usize, 0), res3.cork_buf.items.len);
    try std.testing.expectEqual(@as(u64, 6 + big_slice.len + 1), res3.body_bytes);
    try std.testing.expect(std.mem.startsWith(u8, ts.out.items, "hello-"));
    try std.testing.expect(std.mem.endsWith(u8, ts.out.items, "!"));
}

test "R2 Batch 1: Response.setCork(false) failure preserves body ordering across subsequent writes" {
    const TestSink = struct {
        fail: bool = false,
        out: std.ArrayList(u8) = .empty,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail) return error.WriteFailed;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn writeBodyVec(ctx: *anyopaque, _: *Response, slices: []const []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail) return error.WriteFailed;
            for (slices) |s| try self.out.appendSlice(std.testing.allocator, s);
        }
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var ts: TestSink = .{};
    defer ts.out.deinit(std.testing.allocator);
    const vtable: Sink.Vtable = .{
        .sendHead = TestSink.sendHead,
        .writeBody = TestSink.writeBody,
        .writeBodyVec = TestSink.writeBodyVec,
        .finish = TestSink.finish,
    };

    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &ts, .vtable = &vtable },
    };
    try res.setCork(true);
    try res.write("FIRST-");
    ts.fail = true;
    try std.testing.expectError(error.WriteFailed, res.setCork(false));
    try std.testing.expect(res.corked); // failure must not flip corked to false
    try std.testing.expectEqualStrings("FIRST-", res.cork_buf.items);

    // Even if corked is cleared externally, write() must still emit cork_buf BEFORE new bytes.
    res.corked = false;
    ts.fail = false;
    try res.write("SECOND");
    try res.finish();
    try std.testing.expectEqualStrings("FIRST-SECOND", ts.out.items);
}

test "R2 Batch 2: Response.send validates status pre-mutation and clears content_length on 204" {
    const NoopSink = struct {
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {}
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var dummy: u8 = 0;
    const vtable: Sink.Vtable = .{
        .sendHead = NoopSink.sendHead,
        .writeBody = NoopSink.writeBody,
        .finish = NoopSink.finish,
    };

    var res: Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &dummy, .vtable = &vtable },
    };
    try std.testing.expectError(error.InvalidHeader, res.send(100, "text/plain", ""));
    try std.testing.expectEqual(@as(u16, 200), res.status_code);
    try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);

    try std.testing.expectError(error.InvalidHeader, res.send(600, "text/plain", "bad"));
    try std.testing.expectEqual(@as(u16, 200), res.status_code);
    try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);

    res.setContentLength(123);
    try res.send(204, "text/plain", "");
    try std.testing.expectEqual(@as(u16, 204), res.status_code);
    try std.testing.expectEqual(@as(?u64, null), res.content_length);
}

test "R3 Batch 2: Response.send/finish clear cork_buf after partial sendComplete failure so gRPC trailer recovery succeeds" {
    const PartialSink = struct {
        write_calls: usize = 0,
        finish_calls: usize = 0,
        fail_send_complete: bool = true,
        fn sendHead(_: *anyopaque, res: *Response) anyerror!void {
            res.head_sent = true;
        }
        fn writeBody(ctx: *anyopaque, _: *Response, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.write_calls += 1;
            return error.DeadlineExceeded;
        }
        fn sendComplete(ctx: *anyopaque, res: *Response, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            res.head_sent = true; // HEADERS + partial body already emitted
            if (self.fail_send_complete) return error.DeadlineExceeded;
        }
        fn finish(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.finish_calls += 1;
        }
    };
    const vtable: Sink.Vtable = .{
        .sendHead = PartialSink.sendHead,
        .writeBody = PartialSink.writeBody,
        .sendComplete = PartialSink.sendComplete,
        .finish = PartialSink.finish,
    };

    // 1. Response.finish() clears cork_buf when sendComplete sets head_sent=true and fails mid-body.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ps: PartialSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ps, .vtable = &vtable } };
        try res.setCork(true);
        try res.write("partial-body");
        try std.testing.expectError(error.DeadlineExceeded, res.finish());
        try std.testing.expect(res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);

        // gRPC recovery: add trailer and finish() must reach sink.finish without retrying writeBody.
        try res.trailer("grpc-status", "4");
        try res.finish();
        try std.testing.expectEqual(@as(usize, 0), ps.write_calls);
        try std.testing.expectEqual(@as(usize, 1), ps.finish_calls);
    }

    // 2. Response.send() with pre-corked bytes also clears cork_buf after head_sent=true partial failure.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ps: PartialSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ps, .vtable = &vtable } };
        try res.setCork(true);
        try res.write("corked-");
        try std.testing.expectError(error.DeadlineExceeded, res.send(200, "application/grpc", "tail"));
        try std.testing.expect(res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);

        try res.trailer("grpc-status", "4");
        try res.finish();
        try std.testing.expectEqual(@as(usize, 0), ps.write_calls);
        try std.testing.expectEqual(@as(usize, 1), ps.finish_calls);
    }
}

test "R4: flushCorkBuf/writeVec clear cork_buf on DeadlineExceeded, body_bytes stays 0 on HEAD/204/304, and Response.print uses stack buffer" {
    const DeadlineSink = struct {
        write_calls: usize = 0,
        vec_calls: usize = 0,
        send_complete_calls: usize = 0,
        finish_calls: usize = 0,
        fail_deadline: bool = true,
        out: std.ArrayList(u8) = .empty,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.write_calls += 1;
            if (self.fail_deadline) return error.DeadlineExceeded;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn writeBodyVec(ctx: *anyopaque, _: *Response, slices: []const []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.vec_calls += 1;
            if (self.fail_deadline) return error.DeadlineExceeded;
            for (slices) |s| try self.out.appendSlice(std.testing.allocator, s);
        }
        fn sendComplete(ctx: *anyopaque, _: *Response, b: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.send_complete_calls += 1;
            try self.out.appendSlice(std.testing.allocator, b);
        }
        fn finish(ctx: *anyopaque, _: *Response) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.finish_calls += 1;
        }
    };
    const vtable: Sink.Vtable = .{
        .sendHead = DeadlineSink.sendHead,
        .writeBody = DeadlineSink.writeBody,
        .writeBodyVec = DeadlineSink.writeBodyVec,
        .sendComplete = DeadlineSink.sendComplete,
        .finish = DeadlineSink.finish,
    };

    // 1. flushCorkBuf() via flush() / setCork(false) clears cork_buf on DeadlineExceeded -> trailer recovery succeeds.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ds: DeadlineSink = .{};
        defer ds.out.deinit(std.testing.allocator);
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ds, .vtable = &vtable } };
        try res.setCork(true);
        try res.write("buffered");
        try std.testing.expectError(error.DeadlineExceeded, res.flush());
        try std.testing.expect(res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);
        try res.trailer("grpc-status", "4");
        try res.finish();
        try std.testing.expectEqual(@as(usize, 1), ds.write_calls);
        try std.testing.expectEqual(@as(usize, 1), ds.finish_calls);
    }

    // 2. writeVec() coalescing cork_buf clears cork_buf on DeadlineExceeded -> trailer recovery succeeds.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ds: DeadlineSink = .{};
        defer ds.out.deinit(std.testing.allocator);
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ds, .vtable = &vtable } };
        try res.setCork(true);
        try res.write("prefix-");
        try std.testing.expectError(error.DeadlineExceeded, res.writeVec(&.{"tail"}));
        try std.testing.expect(res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);
        try res.trailer("grpc-status", "4");
        try res.finish();
        try std.testing.expectEqual(@as(usize, 1), ds.vec_calls);
        try std.testing.expectEqual(@as(usize, 0), ds.write_calls);
        try std.testing.expectEqual(@as(usize, 1), ds.finish_calls);
    }

    // 3. body_bytes stays 0 on HEAD (suppress_body), 204, and 304 (even with trailers).
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var ds: DeadlineSink = .{ .fail_deadline = false };
        defer ds.out.deinit(std.testing.allocator);

        var res_head: Response = .{
            .arena = arena.allocator(),
            .sink = .{ .ctx = &ds, .vtable = &vtable },
            .suppress_body = true,
        };
        try res_head.send(200, "text/plain", "hello");
        try std.testing.expectEqual(@as(?u64, 5), res_head.content_length);
        try std.testing.expectEqual(@as(u64, 0), res_head.body_bytes);
        try std.testing.expectEqual(@as(usize, 0), ds.out.items.len);

        var res_204: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ds, .vtable = &vtable } };
        res_204.status(204);
        try res_204.trailer("x-ignored", "1");
        try res_204.finish();
        try std.testing.expectEqual(@as(u64, 0), res_204.body_bytes);
        try std.testing.expectEqual(@as(usize, 2), ds.send_complete_calls);

        var res_304: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &ds, .vtable = &vtable } };
        res_304.status(304);
        try res_304.write("ignored");
        try res_304.writeVec(&.{"also-ignored"});
        try res_304.finish();
        try std.testing.expectEqual(@as(u64, 0), res_304.body_bytes);
    }

    // 4. Response.print formats small chunks on the stack with zero arena allocations.
    {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var ds: DeadlineSink = .{ .fail_deadline = false };
        defer ds.out.deinit(std.testing.allocator);
        var res: Response = .{ .arena = failing.allocator(), .sink = .{ .ctx = &ds, .vtable = &vtable } };
        try res.print("id={d}, ok={s}", .{ 42, "yes" });
        try std.testing.expectEqualStrings("id=42, ok=yes", ds.out.items);
        try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    }
}

test "R5: Response.send/finish roll back pre-head metadata and clear cork_buf on pre-head DeadlineExceeded" {
    const PreHeadDeadlineSink = struct {
        seen_status: u16 = 0,
        seen_cl: ?u64 = null,
        seen_ct_count: usize = 0,
        seen_body_len: usize = 0,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {
            return error.DeadlineExceeded;
        }
        fn sendComplete(ctx: *anyopaque, res: *Response, body: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            // Mirror H2Sink.sendComplete: reject non-empty body pre-head on deadline,
            // allow header-only completion (`body.len == 0`) for gRPC Trailers-Only / 504.
            if (body.len > 0) return error.DeadlineExceeded;
            self.seen_status = res.status_code;
            self.seen_cl = res.content_length;
            self.seen_body_len = body.len;
            self.seen_ct_count = 0;
            for (res.extra.items) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "content-type")) self.seen_ct_count += 1;
            }
        }
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    const vtable: Sink.Vtable = .{
        .sendHead = PreHeadDeadlineSink.sendHead,
        .writeBody = PreHeadDeadlineSink.writeBody,
        .sendComplete = PreHeadDeadlineSink.sendComplete,
        .finish = PreHeadDeadlineSink.finish,
    };

    // 1. Pre-head DeadlineExceeded in Response.send() rolls back status, content-type,
    //    and content_length so subsequent gRPC Trailers-Only finish() or 504 send() is valid.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var s: PreHeadDeadlineSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &s, .vtable = &vtable } };

        try std.testing.expectError(error.DeadlineExceeded, res.send(201, "application/grpc", "payload"));
        try std.testing.expect(!res.head_sent);
        try std.testing.expectEqual(@as(u16, 200), res.status_code);
        try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);
        try std.testing.expectEqual(@as(?u64, null), res.content_length);

        try res.header("grpc-status", "4");
        try res.finish();
        try std.testing.expectEqual(@as(u16, 200), s.seen_status);
        try std.testing.expectEqual(@as(?u64, null), s.seen_cl);
        try std.testing.expectEqual(@as(usize, 0), s.seen_ct_count);
    }

    // 2. Pre-head DeadlineExceeded in Response.send() with corked bytes clears cork_buf
    //    and rolls back metadata so recovery `send(504, "text/plain", "")` has a single content-type.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var s: PreHeadDeadlineSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &s, .vtable = &vtable } };

        try res.setCork(true);
        try res.write("corked-");
        try std.testing.expectError(error.DeadlineExceeded, res.send(200, "application/grpc", "tail"));
        try std.testing.expect(!res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);
        try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);
        try std.testing.expectEqual(@as(?u64, null), res.content_length);

        try res.send(504, "text/plain", "");
        try std.testing.expectEqual(@as(u16, 504), s.seen_status);
        try std.testing.expectEqual(@as(?u64, 0), s.seen_cl);
        try std.testing.expectEqual(@as(usize, 1), s.seen_ct_count);
    }

    // 3. Pre-head DeadlineExceeded in Response.finish() with corked bytes clears cork_buf
    //    so subsequent header-only recovery finish() succeeds.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var s: PreHeadDeadlineSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &s, .vtable = &vtable } };

        try res.setCork(true);
        try res.write("buffered-body");
        try std.testing.expectError(error.DeadlineExceeded, res.finish());
        try std.testing.expect(!res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);

        try res.header("grpc-status", "4");
        try res.finish();
        try std.testing.expect(res.finished);
        try std.testing.expectEqual(@as(usize, 0), s.seen_body_len);
    }
}

test "Issue #70: Response.send fast path performs zero arena allocations when extra is empty" {
    const FastSink = struct {
        saw_ct: bool = false,
        body_len: usize = 0,
        fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
        fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {}
        fn sendComplete(ctx: *anyopaque, res: *Response, body: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.body_len = body.len;
            for (res.extra.items) |h| {
                if (std.mem.eql(u8, h.name, "content-type") and std.mem.eql(u8, h.value, "application/dns-message")) {
                    self.saw_ct = true;
                }
            }
        }
        fn finish(_: *anyopaque, _: *Response) anyerror!void {}
    };
    const vtable: Sink.Vtable = .{
        .sendHead = FastSink.sendHead,
        .writeBody = FastSink.writeBody,
        .sendComplete = FastSink.sendComplete,
        .finish = FastSink.finish,
    };

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var fs: FastSink = .{};
    var res: Response = .{ .arena = failing.allocator(), .sink = .{ .ctx = &fs, .vtable = &vtable } };
    try res.send(200, "application/dns-message", "dns-ans");
    try std.testing.expect(fs.saw_ct);
    try std.testing.expectEqual(@as(usize, 7), fs.body_len);
    try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
}

test "Response validates content-length headers, guards post-deadline pre-head sends, and leaks nothing on OOM" {
    // 1. Malformed or conflicting content-length is rejected cleanly before writing.
    {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const NoopSink = struct {
            fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
            fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {}
            fn finish(_: *anyopaque, _: *Response) anyerror!void {}
            const vtable: Sink.Vtable = .{ .sendHead = sendHead, .writeBody = writeBody, .finish = finish };
        };
        var dummy: u8 = 0;
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &dummy, .vtable = &NoopSink.vtable } };
        try std.testing.expectError(error.InvalidHeader, res.header("content-length", "not-a-number"));
        try res.header("content-length", "5");
        try std.testing.expectError(error.InvalidHeader, res.header("content-length", "6"));
        try std.testing.expectError(error.InvalidHeader, res.send(200, "text/plain", "hi"));
        try std.testing.expectEqual(@as(usize, 1), res.extra.items.len);
    }

    // 2. Fallback Response.send() with trailers + DeadlineExceeded never sets allow_post_deadline_head
    //    when body is non-empty, and clears cork_buf when ensureHead() returns DeadlineExceeded.
    {
        const HeadRejectSink = struct {
            head_calls: usize = 0,
            saw_allow_on_finish: bool = false,
            fn sendHead(ctx: *anyopaque, res: *Response) anyerror!void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                self.head_calls += 1;
                if (!res.allow_post_deadline_head) return error.DeadlineExceeded;
                self.saw_allow_on_finish = true;
            }
            fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {
                return error.UnexpectedWrite;
            }
            fn finish(_: *anyopaque, _: *Response) anyerror!void {}
            const vtable: Sink.Vtable = .{ .sendHead = sendHead, .writeBody = writeBody, .finish = finish };
        };
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var s: HeadRejectSink = .{};
        var res: Response = .{ .arena = arena.allocator(), .sink = .{ .ctx = &s, .vtable = &HeadRejectSink.vtable } };
        try res.setCork(true);
        try res.write("corked-");
        try res.trailer("grpc-status", "0");
        try std.testing.expectError(error.DeadlineExceeded, res.send(201, "application/grpc", "tail"));
        try std.testing.expect(!res.head_sent);
        try std.testing.expectEqual(@as(usize, 0), res.cork_buf.items.len);
        try std.testing.expectEqual(@as(usize, 0), res.extra.items.len);

        // Empty header-only recovery finish() allows post-deadline head.
        res.trailers.items.len = 0;
        try res.trailer("grpc-status", "4");
        try res.finish();
        try std.testing.expect(s.saw_allow_on_finish);
    }

    // 3. GPA OOM leak check for Response.header / trailer / print.
    {
        const NoopSink = struct {
            fn sendHead(_: *anyopaque, _: *Response) anyerror!void {}
            fn writeBody(_: *anyopaque, _: *Response, _: []const u8) anyerror!void {}
            fn finish(_: *anyopaque, _: *Response) anyerror!void {}
            const vtable: Sink.Vtable = .{ .sendHead = sendHead, .writeBody = writeBody, .finish = finish };
        };
        const big_fmt = try std.testing.allocator.alloc(u8, 1200);
        defer std.testing.allocator.free(big_fmt);
        @memset(big_fmt, 'z');
        for (0..6) |fail_idx| {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_idx });
            var dummy: u8 = 0;
            var res: Response = .{ .arena = failing.allocator(), .sink = .{ .ctx = &dummy, .vtable = &NoopSink.vtable } };
            defer {
                for (res.extra.items) |h| {
                    failing.allocator().free(h.name);
                    failing.allocator().free(h.value);
                }
                res.extra.deinit(failing.allocator());
                for (res.trailers.items) |h| {
                    failing.allocator().free(h.name);
                    failing.allocator().free(h.value);
                }
                res.trailers.deinit(failing.allocator());
                res.cork_buf.deinit(failing.allocator());
            }
            _ = res.header("x-test", "value") catch {};
            _ = res.trailer("x-trail", "tval") catch {};
            _ = res.print("{s}", .{big_fmt}) catch {};
        }
    }
}
