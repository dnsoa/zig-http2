//! HTTP/2 client on the shared wire primitives (`proto.zig`) and HPACK codec.
//!
//! Multiplexed: many concurrent streams on one connection. A background reader
//! thread demultiplexes inbound frames into per-stream queues and handles
//! SETTINGS/PING/WINDOW_UPDATE housekeeping. Send-side DATA is flow-controlled
//! against the peer's connection + per-stream windows. Transport-agnostic — the
//! caller passes an `Io.Reader`/`Io.Writer` (TLS-wrapped for real connections).
//!
//! Usage:
//!   ```zig
//!   var c: h2.Client = undefined;
//!   try c.init(io, gpa, &reader, &writer);
//!   defer c.deinit();
//!   const s = try c.openStream(.{ .path = "/svc/Echo" }, false);
//!   defer s.close();
//!   try s.send("ping", true);
//!   switch (try s.readEvent(arena)) { .headers => ..., .data => ..., ... }
//!   ```
//! `deinit` stops the reader (cancelling any in-flight read on concurrent
//! `std.Io` backends; close the transport as well for non-concurrent fallback
//! and prompt peer teardown). Keepalive (optional) detects half-open peers.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const hpack = @import("hpack.zig");
const p2 = @import("proto.zig");
const frame_writer = @import("frame_writer.zig");
const priority_sched = @import("priority_sched.zig");

pub const Header = hpack.Header;
pub const ReadDeadline = p2.ReadDeadline;

const client_stream_pool_cap: usize = 16;
const client_reader_stack_size: usize = 512 * 1024;

pub const RequestHead = struct {
    method: []const u8 = "POST",
    scheme: []const u8 = "https",
    /// Request `:path` pseudo-header. Must be non-empty for normal requests and
    /// Extended `CONNECT`; omit (leave `""`) for standard RFC 9113 §8.5 `CONNECT`.
    path: []const u8 = "",
    authority: []const u8 = "",
    /// Optional RFC 8441 Extended `CONNECT` `:protocol` pseudo-header
    /// (e.g. `"websocket"`). Requires `method = "CONNECT"` and peer support.
    protocol: ?[]const u8 = null,
    /// Optional RFC 9218 `Priority` header parameters (`u=0..7`, `i`).
    /// Ignored when `headers` already carries an explicit `priority` field.
    priority: ?p2.StreamPriority = null,
    headers: []const Header = &.{},
};

/// A surfaced stream event. Housekeeping frames (SETTINGS/PING/WINDOW_UPDATE)
/// are handled internally and never surfaced.
pub const Event = union(enum) {
    /// Response HEADERS (initial) or trailing HEADERS. `end_stream` marks the
    /// end of the stream (trailers, or a Trailers-Only response).
    headers: struct { sid: u31, headers: []const Header, end_stream: bool },
    data: struct { sid: u31, payload: []const u8, end_stream: bool },
    rst: struct { sid: u31, code: u32 },
    goaway,
};

const max_pooled_hdr_slab_bytes: usize = 512;

/// Contiguous single-slab header block queued on a `Stream`: both the `[]Header`
/// array and all non-static name/value bytes reside in `slab` (reusing `Stream.hdr_slab`
/// on pooled streams when `<= 512 B`; static-table strings stay zero-copy).
const QueuedHeaders = struct {
    headers: []const Header,
    slab: []align(@alignOf(Header)) u8 = &.{},
    borrowed_from_stream: bool = false,

    fn release(self: QueuedHeaders, st: *Stream, gpa: std.mem.Allocator) void {
        if (self.borrowed_from_stream) {
            st.hdr_slab_in_use = false;
        } else if (self.slab.len > 0) {
            gpa.free(self.slab);
        }
    }
};

/// One inbound item buffered on a stream's queue. Response DATA bytes are
/// stored in the stream's contiguous circular `rx_buf` (`proto.RxRing`) rather
/// than individual `gpa`-allocated slices; `data` tracks only `len` and `fc_cost`.
const QueuedData = struct { len: u32, fc_cost: u32 };

const QueuedKind = union(enum) {
    headers: QueuedHeaders,
    data: QueuedData,
};

const DeliverInput = union(enum) {
    headers: []const Header,
    data: QueuedData,
};

const QueuedItem = struct {
    end_stream: bool,
    kind: QueuedKind,
};

fn measureQueuedHeaders(decoded: []const Header) !struct { hdr_bytes: usize, total_bytes: usize } {
    const hdr_bytes = std.math.mul(usize, decoded.len, @sizeOf(Header)) catch return error.OutOfMemory;
    var total_bytes = hdr_bytes;
    for (decoded) |h| {
        if (!hpack.isStaticSlice(h.name)) {
            total_bytes = std.math.add(usize, total_bytes, h.name.len) catch return error.OutOfMemory;
        }
        if (!hpack.isStaticSlice(h.value)) {
            total_bytes = std.math.add(usize, total_bytes, h.value.len) catch return error.OutOfMemory;
        }
    }
    return .{ .hdr_bytes = hdr_bytes, .total_bytes = total_bytes };
}

fn fillQueuedHeaders(slab: []align(@alignOf(Header)) u8, decoded: []const Header, hdr_bytes: usize, total_bytes: usize) []const Header {
    const out_hdrs: []Header = @as([*]Header, @ptrCast(slab.ptr))[0..decoded.len];
    var off: usize = hdr_bytes;
    for (decoded, 0..) |h, i| {
        const nm: []const u8 = if (hpack.isStaticSlice(h.name)) h.name else blk: {
            const dst = slab[off .. off + h.name.len];
            @memcpy(dst, h.name);
            off += h.name.len;
            break :blk dst;
        };
        const vl: []const u8 = if (hpack.isStaticSlice(h.value)) h.value else blk: {
            const dst = slab[off .. off + h.value.len];
            @memcpy(dst, h.value);
            off += h.value.len;
            break :blk dst;
        };
        out_hdrs[i] = .{ .name = nm, .value = vl };
    }
    std.debug.assert(off == total_bytes);
    return out_hdrs;
}

/// Max DATA payload bytes coalesced into one `write_mu` acquisition + `w.flush()`
/// batch (4 default 16 KiB frames). Keeps typical unary/POST payloads in 1 flush
/// while bounding `write_mu` hold time so control frames and concurrent streams
/// stay responsive during large uploads (#44).
const max_write_batch: usize = 64 * 1024;

/// Tunables for a client connection. `Client.init` uses these defaults; pass
/// custom values via `Client.initWithConfig`.
pub const Config = struct {
    /// Connection-level inbound flow-control window, aggregated across streams.
    /// RFC 9113 fixes the initial connection window at 65535; anything larger is
    /// advertised via a stream-0 WINDOW_UPDATE during handshake. Clamped to
    /// [65535, 2^31-1]. Default 8 MiB paired with `initial_window_size = 512 KiB`
    /// provides a 16:1 ratio so slow-reading streams cannot easily starve shared pools.
    connection_window_size: u32 = 8 << 20,
    /// `SETTINGS_INITIAL_WINDOW_SIZE` advertised for each stream we open.
    /// Clamped to [0, 2^31-1]. Default 512 KiB.
    initial_window_size: u32 = 512 << 10,
    /// `SETTINGS_MAX_FRAME_SIZE` advertised and enforced on inbound frames,
    /// clamped to `[16384, 16777215]`. Larger values reduce framing overhead
    /// on high-throughput origin fetches.
    max_frame_size: u32 = p2.our_max_frame_size,
    /// Bound on flushing outbound frame batches to the transport (0 = unbounded).
    write_timeout_ms: u64 = 30_000,
    /// Bound on reading an in-progress inbound frame (once its first header byte
    /// arrives) or a `HEADERS` + `CONTINUATION` block, enforced even when
    /// `keepalive_time_ms == 0` (`0` = unbounded unless keepalive is active).
    frame_read_timeout_ms: u64 = 30_000,
    /// Optional transport-managed read deadline hooks for readers whose blocking
    /// waits live outside `std.Io` cancellation (e.g. BoringSSL/OpenSSL C `poll()`
    /// shims). Mandatory for such transports — otherwise `Client.deinit()`,
    /// `frame_read_timeout_ms`, and keepalive probes cannot interrupt a blocked read.
    read_deadline: ?ReadDeadline = null,
    /// Optional keepalive PING interval (ms). 0 disables keepalive.
    keepalive_time_ms: u64 = 0,
    /// Keepalive PING response / mid-frame stall timeout (ms). When 0 and
    /// `keepalive_time_ms > 0`, falls back to `keepalive_time_ms`.
    keepalive_timeout_ms: u64 = 0,
    /// Force spawning a dedicated OS thread for `readerLoop` instead of
    /// scheduling onto `Io.Group.concurrent` first.
    spawn_reader_thread: bool = false,
    /// Upper bound on our outbound HPACK encoder dynamic table size (bytes),
    /// capping per-connection memory even if the server advertises a massive
    /// `SETTINGS_HEADER_TABLE_SIZE`. Set to 0 to disable dynamic-table encoding.
    max_encoder_table_size: u32 = p2.our_header_table_size,
    /// Inbound `SETTINGS_HEADER_TABLE_SIZE` enforced on our HPACK decoder dynamic
    /// table (and advertised in initial `SETTINGS` when `!= 4096`). Set to `0` to
    /// disable inbound dynamic-table indexing.
    max_decoder_table_size: u32 = p2.our_header_table_size,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` advertised and enforced inbound on
    /// decoded response/trailer header lists. Set to `0` to disable the cap
    /// and omit `SETTINGS_MAX_HEADER_LIST_SIZE`. Note that compressed wire
    /// header blocks (`HEADERS` + `CONTINUATION`) are independently bounded by
    /// `max_header_block_bytes` (default `256 KiB`).
    max_header_list_size: u32 = @intCast(hpack.default_max_header_list_size),
    /// Hard cap (bytes) on a single compressed `HEADERS` + `CONTINUATION` wire
    /// block (CVE-2024-27316 anti-DoS cap), enforced on both inbound responses/
    /// trailers and outbound `openStream*` requests. Defaults to `256 KiB`;
    /// `0` falls back to `256 KiB` so the CONTINUATION memory bound is never
    /// silently disabled. Raise alongside `max_header_list_size` for large
    /// header workloads.
    max_header_block_bytes: u32 = p2.default_max_header_block_bytes,
    /// Max non-ACK `PING`, post-preface non-ACK `SETTINGS`, `PRIORITY`,
    /// and tiny (`< 1024 B`) `WINDOW_UPDATE` frames allowed
    /// from the origin within `control_frame_window_ms` before tearing down
    /// with `GOAWAY(ENHANCE_YOUR_CALM)`. `0` disables.
    max_control_frames_per_window: u32 = 500,
    /// Sliding window duration (ms) for `max_control_frames_per_window` (`0` = lifetime cap).
    control_frame_window_ms: u64 = 10_000,
    /// Max consecutive empty non-`END_STREAM` `DATA` frames allowed from the
    /// origin before tearing down with `GOAWAY(ENHANCE_YOUR_CALM)`. `0` disables.
    max_empty_data_frames: u32 = 32,
    /// Per-connection warm recycled `Stream` pool size (`0..=16`). Defaults to
    /// `4` to bound idle RAM across large CDN origin pools; set to `0` to disable
    /// per-connection retention or up to `16` for bursty connections.
    stream_pool_cap: u16 = 4,
};

const ClientConfig = Config;

pub const Stream = struct {
    client: *Client,
    id: u31,
    /// Flow-control window for DATA we send, guarded by `client.send_mu`.
    send_window: i64,
    unreplenished_tx: i64 = 0,
    had_tx_data: std.atomic.Value(bool) = .init(false),
    resize_wu_excused: std.atomic.Value(bool) = .init(false),
    /// Per-stream send wakeup condition (guarded by `client.send_mu`) so
    /// stream-level `WINDOW_UPDATE`/`RST_STREAM`/`cancel` wakes only this stream.
    send_cond: Io.Condition = .init,
    /// True while parked on `client.send_cond` waiting for connection send window.
    /// Guarded by `client.send_mu`.
    waiting_conn_window: bool = false,
    /// RFC 9218 Extensible Priority & intrusive 8-bucket outbound `DATA` scheduler
    /// links (guarded by `client.send_mu`, zero heap allocations).
    priority: p2.StreamPriority = .{},
    sched_prev: ?*Stream = null,
    sched_next: ?*Stream = null,
    in_sched: bool = false,
    ever_scheduled: std.atomic.Value(bool) = .init(false),
    sched_bucket: u3 = 3,
    /// Flow-control window for DATA we receive (RFC 7540 §6.9.2), decremented
    /// by the reader thread on each DATA frame and credited back as the caller
    /// consumes items. Guarded by `recv_mu`; written by the reader under
    /// streams_mu -> recv_mu, read/credited by readEvent under recv_mu.
    recv_window: i64 = p2.default_window,
    /// Consumed-but-not-yet-acknowledged stream bytes, flushed as a batched
    /// stream WINDOW_UPDATE once reaching half of `initial_window_size`. recv_mu.
    recv_pending: i64 = 0,

    recv_mu: Io.Mutex = .init,
    recv_cond: Io.Condition = .init,
    rx_buf: p2.RxRing = .{},
    queue: std.ArrayList(QueuedItem) = .empty,
    hdr_slab: []align(@alignOf(Header)) u8 = &.{},
    hdr_slab_in_use: bool = false,
    /// Read cursor into `queue`: `readEvent`/`readBody` advances this instead of
    /// `orderedRemove(0)` (`O(1)` per event). Backing array is cleared once drained.
    q_head: usize = 0,
    reset: ?u32 = null,
    rst_delivered: bool = false,
    remote_closed: bool = false,
    peer_early_closed: bool = false,
    /// True once the peer sent `RST_STREAM` for this stream (so any subsequent
    /// peer `HEADERS`/`DATA` violates RFC 9113 §5.1/`STREAM_CLOSED`).
    peer_reset: bool = false,
    /// Set by a local `cancel()` so a blocked `readEvent` wakes and returns
    /// `error.StreamCancelled` instead of hanging until the peer acts (RST to
    /// the peer does not, by itself, unblock our own reader). Guarded by
    /// `recv_mu`; distinct from `reset`, which is a peer-initiated RST_STREAM.
    cancelled: bool = false,
    /// Set when the stream is reset (peer RST_STREAM). Read by `send` without
    /// holding `recv_mu`, so it is atomic; lets a send blocked on the flow
    /// window bail out instead of deadlocking after a reset.
    aborted: std.atomic.Value(bool) = .init(false),
    /// Set when a GOAWAY with a lower last-stream-id refuses this stream: it was
    /// not processed by the peer and is safe to retry. Surfaced to the caller as
    /// one Event.goaway, then the stream ends. Guarded by recv_mu.
    goaway_refused: bool = false,
    goaway_delivered: bool = false,
    /// Concurrency-slot accounting (peer MAX_CONCURRENT_STREAMS), guarded by
    /// client.admit_mu. The slot is freed once both half-close directions are
    /// seen (or the stream is reset/abandoned), exactly once.
    adm_local_end: bool = false,
    adm_remote_end: bool = false,
    admit_released: bool = false,
    /// True once our side has sent END_STREAM (on HEADERS or DATA). Atomic so
    /// `deliver`, `send`, and `close` can inspect local half-close state without
    /// taking `admit_mu` under `recv_mu`.
    local_closed: std.atomic.Value(bool) = .init(false),

    is_head_request: bool = false,
    is_connect_request: bool = false,
    is_plain_connect: bool = false,
    resp_phase: RespPhase = .expect_headers,
    /// Counts `1xx` informational `HEADERS` frames received on this stream so a
    /// hostile peer cannot OOM the client by flooding unbounded `1xx` slabs.
    informational_count: u8 = 0,
    resp_content_length: ?u64 = null,
    rx_body_bytes: u64 = 0,

    const RespPhase = enum { expect_headers, expect_body_or_trailers, tunnel_data_only };
    const max_informational_headers_per_stream: u8 = 16;

    fn advanceQueue(self: *Stream) void {
        self.q_head += 1;
        if (self.q_head == self.queue.items.len) {
            if (self.queue.capacity > 64) {
                self.queue.clearAndFree(self.client.gpa);
            } else {
                self.queue.clearRetainingCapacity();
            }
            self.q_head = 0;
        } else if (self.q_head >= 64 and self.q_head * 2 >= self.queue.items.len) {
            const rem = self.queue.items.len - self.q_head;
            std.mem.copyForwards(QueuedItem, self.queue.items[0..rem], self.queue.items[self.q_head..]);
            self.queue.items.len = rem;
            self.q_head = 0;
        }
    }

    fn packHeadersLocked(self: *Stream, gpa: std.mem.Allocator, decoded: []const Header) !QueuedHeaders {
        if (decoded.len == 0) return .{ .headers = &.{} };
        const sz = try measureQueuedHeaders(decoded);
        if (!self.hdr_slab_in_use and self.client.cfg.stream_pool_cap > 0 and sz.total_bytes <= max_pooled_hdr_slab_bytes) {
            if (self.hdr_slab.len < sz.total_bytes) {
                const cap = @min(max_pooled_hdr_slab_bytes, @max(sz.total_bytes, 160));
                const new_slab = try gpa.alignedAlloc(u8, .of(Header), cap);
                if (self.hdr_slab.len > 0) gpa.free(self.hdr_slab);
                self.hdr_slab = new_slab;
            }
            const out_hdrs = fillQueuedHeaders(self.hdr_slab, decoded, sz.hdr_bytes, sz.total_bytes);
            self.hdr_slab_in_use = true;
            return .{ .headers = out_hdrs, .borrowed_from_stream = true };
        }
        const slab = try gpa.alignedAlloc(u8, .of(Header), sz.total_bytes);
        const out_hdrs = fillQueuedHeaders(slab, decoded, sz.hdr_bytes, sz.total_bytes);
        return .{ .headers = out_hdrs, .slab = slab };
    }

    /// Updates stream-level pending receive credit while `self.recv_mu` is held.
    fn consumeStreamWindowLocked(self: *Stream, amt: u32) struct { stream_amt: u32, stream_ended: bool } {
        if (amt == 0) return .{ .stream_amt = 0, .stream_ended = true };
        const c = self.client;
        if (!self.remote_closed and self.reset == null and !self.cancelled and !self.goaway_refused) {
            self.recv_pending += @as(i64, amt);
            const iw: i64 = @intCast(p2.clampInitialWindow(c.cfg.initial_window_size));
            const threshold = @max(@as(i64, 1), iw >> 1);
            if (self.recv_pending >= threshold) {
                const room: i64 = 0x7fff_ffff - self.recv_window;
                const grant = @min(self.recv_pending, @max(@as(i64, 0), room));
                if (grant > 0) {
                    self.recv_window += grant;
                    self.recv_pending -= grant;
                    return .{ .stream_amt = @intCast(grant), .stream_ended = false };
                }
            }
            return .{ .stream_amt = 0, .stream_ended = false };
        }
        return .{ .stream_amt = 0, .stream_ended = true };
    }

    /// Sends `data` as flow-controlled DATA frames; `end_stream` half-closes.
    /// Blocks while the send window is empty; errors on reset/teardown.
    pub fn send(self: *Stream, data: []const u8, end_stream: bool) !void {
        const one = [_][]const u8{data};
        return self.sendVec(&one, end_stream);
    }

    /// Sends scatter-gather `slices` as flow-controlled `DATA` frames without
    /// copying into an intermediate contiguous buffer, scheduled by RFC 9218
    /// `urgency` (`0..7`) and `incremental` fairness when `conn_send_window` is contended.
    pub fn sendVec(self: *Stream, slices: []const []const u8, end_stream: bool) !void {
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        if (self.local_closed.load(.acquire)) return error.StreamClosed;
        if (c.dead.load(.acquire)) return error.ConnectionClosed;
        if (self.aborted.load(.acquire)) return error.StreamReset;

        var total_len: usize = 0;
        for (slices) |s| {
            total_len = std.math.add(usize, total_len, s.len) catch return error.WriteFailed;
        }
        if (total_len == 0) {
            if (end_stream) {
                var idx0: usize = 0;
                var off0: usize = 0;
                _ = try c.writeDataVecWindowForStream(self, &.{}, &idx0, &off0, 0, true, 0);
                c.noteEnd(self, true, false);
            }
            return;
        }

        var off: usize = 0;
        var s_idx: usize = 0;
        var s_off: usize = 0;
        var rotate_on_reentry = false;
        while (off < total_len) {
            const max_frame: usize = c.peer_max_frame.load(.acquire);
            const batch_cap: i64 = @intCast(@max(max_write_batch, max_frame));
            var stayed_in_sched = false;
            c.send_mu.lockUncancelable(c.io);
            if (rotate_on_reentry) {
                rotate_on_reentry = false;
                c.sched.rotateTail(self);
                c.sched.wakeNext(c.io, c.conn_send_window);
            }
            const res: struct { n: usize, iw_gen: u64 } = blk: while (true) {
                if (c.dead.load(.acquire)) {
                    c.sched.leaveAndWake(c.io, self, c.conn_send_window);
                    c.send_mu.unlock(c.io);
                    return error.ConnectionClosed;
                }
                if (self.aborted.load(.acquire)) {
                    c.sched.leaveAndWake(c.io, self, c.conn_send_window);
                    c.send_mu.unlock(c.io);
                    return error.StreamReset;
                }
                if (self.local_closed.load(.acquire)) {
                    c.sched.leaveAndWake(c.io, self, c.conn_send_window);
                    c.send_mu.unlock(c.io);
                    return error.StreamClosed;
                }
                if (self.send_window <= 0) {
                    c.sched.leaveAndWake(c.io, self, c.conn_send_window);
                    self.send_cond.waitUncancelable(c.io, &c.send_mu);
                    continue;
                }
                const remaining = total_len - off;
                // Uncontended single-stream fast path: zero scheduler list touches.
                if (!self.in_sched and c.sched.count == 0 and c.conn_send_window > 0 and remaining <= @as(usize, @intCast(@min(@min(self.send_window, c.conn_send_window), batch_cap)))) {
                    const avail = @min(self.send_window, c.conn_send_window);
                    const want: i64 = @intCast(@min(remaining, @as(usize, @intCast(@min(avail, batch_cap)))));
                    self.send_window -= want;
                    c.conn_send_window -= want;
                    if (want > 0) {
                        self.unreplenished_tx +|= want;
                        self.had_tx_data.store(true, .release);
                    }
                    break :blk .{ .n = @as(usize, @intCast(want)), .iw_gen = c.peer_iw_reduce_gen.load(.monotonic) };
                }

                self.ever_scheduled.store(true, .release);
                c.sched.pushTail(self);
                if (c.conn_send_window <= 0) {
                    self.waiting_conn_window = true;
                    defer self.waiting_conn_window = false;
                    c.send_cond.waitUncancelable(c.io, &c.send_mu);
                    continue;
                }
                if (c.sched.top()) |top| {
                    if (top != self) {
                        self.send_cond.waitUncancelable(c.io, &c.send_mu);
                        continue;
                    }
                }

                const quantum: i64 = if (c.sched.shouldYieldPerFrame(self)) @intCast(max_frame) else batch_cap;
                const avail = @min(self.send_window, c.conn_send_window);
                const want: i64 = @intCast(@min(remaining, @as(usize, @intCast(@min(avail, quantum)))));
                self.send_window -= want;
                c.conn_send_window -= want;
                if (want > 0) {
                    self.unreplenished_tx +|= want;
                    self.had_tx_data.store(true, .release);
                }
                const got: usize = @intCast(want);
                stayed_in_sched = true;
                if (off + got < total_len and self.priority.incremental) {
                    rotate_on_reentry = true;
                }
                break :blk .{ .n = got, .iw_gen = c.peer_iw_reduce_gen.load(.monotonic) };
            };
            c.send_mu.unlock(c.io);
            const n = res.n;
            const last = off + n == total_len;
            const wrote = c.writeDataVecWindowForStream(self, slices, &s_idx, &s_off, n, end_stream and last, res.iw_gen) catch |err| {
                c.send_mu.lockUncancelable(c.io);
                if (err == error.StreamReset or err == error.StreamClosed) {
                    self.send_window = @min(@as(i64, 0x7fff_ffff), self.send_window + @as(i64, @intCast(n)));
                    c.conn_send_window = @min(@as(i64, 0x7fff_ffff), c.conn_send_window + @as(i64, @intCast(n)));
                    self.unreplenished_tx = @max(0, self.unreplenished_tx - @as(i64, @intCast(n)));
                    c.send_cond.broadcast(c.io);
                }
                c.sched.remove(self);
                c.sched.wakeNext(c.io, c.conn_send_window);
                c.send_mu.unlock(c.io);
                return err;
            };
            if (!wrote) {
                // Peer lowered SETTINGS_INITIAL_WINDOW_SIZE (and SETTINGS(ACK)
                // was flushed) before we entered `fw.lock()`; credit was already
                // refunded — retry reservation against the updated window.
                rotate_on_reentry = false;
                continue;
            }
            off += n;
            if (last and stayed_in_sched) {
                c.send_mu.lockUncancelable(c.io);
                c.sched.leaveAndWake(c.io, self, c.conn_send_window);
                c.send_mu.unlock(c.io);
            }
        }
        if (end_stream) {
            c.noteEnd(self, true, false);
        }
    }

    /// Terminates the request body with trailing `HEADERS(END_STREAM)` (HTTP/2
    /// request trailers, RFC 9113 §8.1). Rejects pseudo-headers, connection-specific
    /// headers, and `te`.
    pub fn sendTrailers(self: *Stream, trailers: []const Header) !void {
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        if (self.local_closed.load(.acquire)) return error.StreamClosed;
        if (self.is_plain_connect) return error.InvalidTrailer;
        var list_bytes: u64 = 0;
        for (trailers) |h| {
            if (h.name.len == 0 or h.name[0] == ':') return error.InvalidTrailer;
            for (h.name) |ch| {
                if (!p2.isTokenChar(ch)) return error.InvalidTrailer;
            }
            if (!p2.isValidFieldValue(h.value) or
                p2.isConnectionSpecificHeader(h.name) or
                std.ascii.eqlIgnoreCase(h.name, "te"))
            {
                return error.InvalidTrailer;
            }
            list_bytes = list_bytes +| @as(u64, h.name.len) +| @as(u64, h.value.len) +| 32;
        }
        if (list_bytes > c.peer_max_header_list.load(.acquire)) return error.HeadersTooLarge;
        try c.writeTrailersForStream(self, trailers);
        c.noteEnd(self, true, false);
    }

    /// Emits an RFC 9218 `PRIORITY_UPDATE` frame on stream `0` dynamically
    /// updating this stream's local outbound scheduler priority AND signaling
    /// the peer's inbound response scheduler (`urgency 0..7`, `incremental`).
    pub fn setPriority(self: *Stream, prio: p2.StreamPriority) !void {
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        if (c.dead.load(.acquire)) return error.ConnectionClosed;
        c.send_mu.lockUncancelable(c.io);
        c.sched.reprioritize(c.io, self, prio, c.conn_send_window);
        c.send_mu.unlock(c.io);
        try c.emitPriorityUpdateFrame(self.id, prio);
    }

    /// Reads the next event on this stream, blocking until one is available.
    /// Decoded headers / copied DATA are owned by `arena`. Returns
    /// `error.EndOfStream` once the peer has half-closed and the queue drains,
    /// `error.ConnectionClosed` when the connection tears down.
    pub fn readEvent(self: *Stream, arena: std.mem.Allocator) !Event {
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        // Credit connection + stream flow-control windows after releasing
        // `recv_mu` (defers run LIFO) without re-locking `streams_mu`.
        var credit: u32 = 0;
        var stream_wu: u32 = 0;
        var stream_ended = true;
        var flush_conn_eof = false;
        defer if (credit > 0 or flush_conn_eof) {
            const conn_amt = c.creditConn(credit, stream_ended or flush_conn_eof);
            c.writeWindowUpdates(conn_amt, self.id, stream_wu);
        };
        self.recv_mu.lockUncancelable(c.io);
        defer self.recv_mu.unlock(c.io);
        while (true) {
            if (self.cancelled) return error.StreamCancelled;
            if (self.queue.items.len > self.q_head) {
                const entry = self.queue.items[self.q_head];
                const end_stream = entry.end_stream;
                switch (entry.kind) {
                    .headers => |qh| {
                        const hs = qh.headers;
                        const out = try arena.alloc(Header, hs.len);
                        errdefer arena.free(out);
                        var str_bytes: usize = 0;
                        for (hs) |h| {
                            if (!hpack.isStaticSlice(h.name)) str_bytes += h.name.len;
                            if (!hpack.isStaticSlice(h.value)) str_bytes += h.value.len;
                        }
                        const str_slab: []u8 = if (str_bytes > 0) try arena.alloc(u8, str_bytes) else &.{};
                        var soff: usize = 0;
                        for (hs, 0..) |h, i| {
                            const name = if (hpack.isStaticSlice(h.name)) h.name else blk: {
                                const dst = str_slab[soff .. soff + h.name.len];
                                @memcpy(dst, h.name);
                                soff += h.name.len;
                                break :blk dst;
                            };
                            const value = if (hpack.isStaticSlice(h.value)) h.value else blk: {
                                const dst = str_slab[soff .. soff + h.value.len];
                                @memcpy(dst, h.value);
                                soff += h.value.len;
                                break :blk dst;
                            };
                            out[i] = .{ .name = name, .value = value };
                        }
                        self.advanceQueue();
                        qh.release(self, c.gpa);
                        if (end_stream) flush_conn_eof = true;
                        return .{ .headers = .{ .sid = self.id, .headers = out, .end_stream = end_stream } };
                    },
                    .data => |d| {
                        const data_len: usize = d.len;
                        const out = try arena.alloc(u8, data_len);
                        const got = self.rx_buf.readWithShrink(out, c.gpa, c.rxRetainCap());
                        std.debug.assert(got == data_len);
                        const fc = d.fc_cost;
                        self.advanceQueue();
                        const sw = self.consumeStreamWindowLocked(fc);
                        credit = fc;
                        stream_wu = sw.stream_amt;
                        stream_ended = sw.stream_ended;
                        if (end_stream) flush_conn_eof = true;
                        return .{ .data = .{ .sid = self.id, .payload = out, .end_stream = end_stream } };
                    },
                }
            }
            if (self.reset != null) {
                // Surface the reset once as an event; any later call ends the
                // stream so a "readEvent until EndOfStream" loop terminates
                // instead of blocking forever.
                flush_conn_eof = true;
                if (!self.rst_delivered) {
                    self.rst_delivered = true;
                    return .{ .rst = .{ .sid = self.id, .code = self.reset.? } };
                }
                return error.EndOfStream;
            }
            if (self.goaway_refused) {
                // The peer's GOAWAY refused this (unprocessed) stream: surface it
                // once as Event.goaway, then end so a drain loop terminates.
                flush_conn_eof = true;
                if (!self.goaway_delivered) {
                    self.goaway_delivered = true;
                    return .goaway;
                }
                return error.EndOfStream;
            }
            if (self.remote_closed) {
                flush_conn_eof = true;
                return error.EndOfStream;
            }
            if (c.dead.load(.acquire)) return error.ConnectionClosed;
            self.recv_cond.waitUncancelable(c.io, &self.recv_mu);
        }
    }

    /// Streams response body bytes directly into caller-owned `dst` from the
    /// bounded circular `rx_buf` with **zero heap allocations**.
    ///
    /// Typical usage: read initial response `.headers` via `readEvent`, then
    /// loop `readBody(&buf)` until it returns `0` (end of body or start of
    /// trailing `HEADERS`, which remain readable via a subsequent `readEvent`).
    /// Returns `error.HeadersPending` if unconsumed non-`END_STREAM` response
    /// headers are still at the front of the queue.
    pub fn readBody(self: *Stream, dst: []u8) !usize {
        if (dst.len == 0) return 0;
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        var credit: u32 = 0;
        var stream_wu: u32 = 0;
        var stream_ended = true;
        var flush_conn_eof = false;
        defer if (credit > 0 or flush_conn_eof) {
            const conn_amt = c.creditConn(credit, stream_ended or flush_conn_eof);
            c.writeWindowUpdates(conn_amt, self.id, stream_wu);
        };
        self.recv_mu.lockUncancelable(c.io);
        defer self.recv_mu.unlock(c.io);

        var copied: usize = 0;
        while (true) {
            if (self.cancelled) return error.StreamCancelled;
            var hit_eof = false;
            while (self.queue.items.len > self.q_head) {
                const entry = &self.queue.items[self.q_head];
                const end_stream = entry.end_stream;
                switch (entry.kind) {
                    .headers => {
                        if (copied > 0) {
                            const sw = self.consumeStreamWindowLocked(credit);
                            stream_wu = sw.stream_amt;
                            stream_ended = sw.stream_ended;
                            return copied;
                        }
                        if (credit > 0) {
                            const sw = self.consumeStreamWindowLocked(credit);
                            stream_wu = sw.stream_amt;
                            stream_ended = sw.stream_ended;
                        }
                        if (end_stream) {
                            flush_conn_eof = true;
                            return 0; // Trailers (or Trailers-Only): body is complete.
                        }
                        return error.HeadersPending;
                    },
                    .data => |*item| {
                        const overhead: u32 = item.fc_cost - item.len;
                        if (item.len == 0) {
                            credit += item.fc_cost;
                            self.advanceQueue();
                            if (end_stream) {
                                hit_eof = true;
                                break;
                            }
                            continue;
                        }
                        if (copied == dst.len) break;
                        const want: usize = @min(dst.len - copied, @as(usize, item.len));
                        const got = self.rx_buf.readWithShrink(dst[copied .. copied + want], c.gpa, c.rxRetainCap());
                        std.debug.assert(got == want);
                        copied += got;
                        const got_u32: u32 = @intCast(got);
                        const fc_take: u32 = got_u32 + overhead;
                        credit += fc_take;
                        item.len -= got_u32;
                        item.fc_cost -= fc_take;
                        if (item.len == 0) {
                            std.debug.assert(item.fc_cost == 0);
                            self.advanceQueue();
                            if (end_stream) {
                                hit_eof = true;
                                break;
                            }
                        }
                    },
                }
            }
            if (copied > 0) {
                const sw = self.consumeStreamWindowLocked(credit);
                stream_wu = sw.stream_amt;
                stream_ended = sw.stream_ended;
                if (hit_eof or (self.remote_closed and self.queue.items.len == self.q_head)) {
                    flush_conn_eof = true;
                }
                return copied;
            }
            if (hit_eof) {
                flush_conn_eof = true;
                if (credit > 0) {
                    const sw = self.consumeStreamWindowLocked(credit);
                    stream_wu = sw.stream_amt;
                    stream_ended = sw.stream_ended;
                }
                return 0;
            }
            if (self.reset != null) {
                flush_conn_eof = true;
                return error.StreamReset;
            }
            if (self.goaway_refused) {
                flush_conn_eof = true;
                return error.GoingAway;
            }
            if (self.remote_closed) {
                flush_conn_eof = true;
                if (credit > 0) {
                    const sw = self.consumeStreamWindowLocked(credit);
                    stream_wu = sw.stream_amt;
                    stream_ended = sw.stream_ended;
                }
                return 0;
            }
            if (c.dead.load(.acquire)) return error.ConnectionClosed;
            // Flush accumulated credit from padded empty DATA frames before sleeping
            // so a peer that exhausted our receive window with padding never deadlocks.
            if (credit > 0) {
                const sw = self.consumeStreamWindowLocked(credit);
                const flush_credit = credit;
                credit = 0;
                self.recv_mu.unlock(c.io);
                const conn_wu = c.creditConn(flush_credit, sw.stream_ended);
                c.writeWindowUpdates(conn_wu, self.id, sw.stream_amt);
                self.recv_mu.lockUncancelable(c.io);
                continue;
            }
            self.recv_cond.waitUncancelable(c.io, &self.recv_mu);
        }
    }

    fn streamBodyReadAdapter(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Stream = @ptrCast(@alignCast(ctx));
        return self.readBody(buf);
    }

    /// Returns a `types.BodyReader` backed by `readBody` for zero-allocation
    /// streaming origin-to-edge forwarding.
    pub fn bodyReader(self: *Stream) types.BodyReader {
        return .{ .ctx = self, .readFn = streamBodyReadAdapter };
    }

    /// Cancels the stream: wakes any local reader/sender, then sends
    /// RST_STREAM(CANCEL) so the peer tears down its half.
    ///
    /// Concurrency note: only call on a live `*Stream` whose lifetime is owned
    /// by the caller (never race `Stream.cancel()` with another thread calling
    /// `Stream.close()`). For cross-thread cancellation of a stream owned by a
    /// worker with `defer s.close()`, use `Client.cancelStream(sid)` instead so
    /// stream teardown/pooling cannot cause a UAF or ABA cross-stream cancel.
    /// Stop using the stream afterwards.
    pub fn cancel(self: *Stream) !void {
        const c = self.client;
        if (!c.tryBeginOp()) return error.ConnectionClosed;
        defer c.endOp();
        // Hold `c.streams_mu` across membership verification, `abortLocalLocked`,
        // `wakeStreamSender`, and `noteEnd` so a worker woken from
        // `readEvent`/`readBody`/`send` that runs `defer s.close()` -> `removeStream()`
        // blocks on `streams_mu` instead of freeing `self` while `cancel()` still
        // touches it. Lock order: `streams_mu -> {recv_mu, send_mu, admit_mu}`.
        c.streams_mu.lockUncancelable(c.io);
        const sid = self.id;
        if (c.streams.get(sid) != self) {
            c.streams_mu.unlock(c.io);
            return;
        }
        const res = self.abortLocalLocked();
        c.noteEnd(self, true, true); // reset closes both directions
        c.streams_mu.unlock(c.io);
        // Never touch `self` after unlocking `streams_mu`: a woken worker may
        // now have destroyed `self` via `Stream.close()`.
        if (c.dead.load(.acquire)) return error.ConnectionClosed;
        if (res.owed > 0) {
            const conn_amt = c.creditConn(res.owed, true);
            c.writeWindowUpdates(conn_amt, 0, 0);
        }
        if (res.send_rst) {
            var p: [4]u8 = undefined;
            std.mem.writeInt(u32, &p, @backingInt(p2.ErrorCode.cancel), .big);
            try c.writeFrame(.rst_stream, 0, sid, &p);
        }
    }

    /// Marks the stream locally cancelled, releases any unread queued items/rx_buf,
    /// and wakes blocked readers (`recv_cond`) and senders (`aborted` + `send_cond`).
    /// Returns the unconsumed flow-control cost owed back to `conn_recv_window` and
    /// whether a wire `RST_STREAM(CANCEL)` still needs to be emitted (false if
    /// already cancelled, reset, GOAWAY-refused, or fully closed).
    /// Caller MUST hold `self.client.streams_mu`. Touches no wire; idempotent.
    fn abortLocalLocked(self: *Stream) struct { owed: u32, send_rst: bool } {
        const c = self.client;
        self.recv_mu.lockUncancelable(c.io);
        const already_closed = self.cancelled or self.reset != null or self.goaway_refused or
            self.peer_early_closed or (self.remote_closed and self.local_closed.load(.acquire));
        self.cancelled = true;
        // Publish `aborted` under `recv_mu` AFTER setting `cancelled = true` so a
        // woken sender entering `Stream.close()` always observes `cancelled == true`
        // under `recv_mu` and cannot race into a redundant `cancel()`.
        self.aborted.store(true, .release);
        const owed = self.unconsumedFcCost();
        self.freeQueued(c.gpa);
        self.recv_cond.broadcast(c.io);
        self.recv_mu.unlock(c.io);
        c.wakeStreamSender(self);
        return .{ .owed = owed, .send_rst = !already_closed };
    }

    /// Releases the stream: deregisters it from the client and frees it.
    ///
    /// Call this once you are done with a stream — a completed stream is NOT
    /// reclaimed automatically (the caller still holds this `*Stream`), so
    /// without `close` every opened stream lives until `Client.deinit`, which
    /// leaks memory on a long-lived connection (a gRPC channel, a CDN origin
    /// pool). If the stream has not ended yet, `close` first sends
    /// RST_STREAM(CANCEL) so the peer tears down its half.
    ///
    /// After `close` returns, `self` is invalid — do not touch the stream (and
    /// do not `close` it twice, or race it with `readEvent`/`send` on the same
    /// stream). Do NOT call `close` once `Client.deinit` has begun (`deinit`
    /// reclaims all remaining streams itself); if separate threads hold
    /// `*Stream` handles with `defer s.close()`, cancel the streams and `join`
    /// those threads before calling `deinit`.
    pub fn close(self: *Stream) void {
        const c = self.client;
        if (!c.tryBeginOp()) return; // deinit owns the stream table and frees remaining streams
        defer c.endOp();
        self.recv_mu.lockUncancelable(c.io);
        // Only skip RST_STREAM when the stream is fully closed (both halves
        // ended), already reset/cancelled/peer-early-closed, or refused by GOAWAY.
        const ended = (self.remote_closed and self.local_closed.load(.acquire)) or
            self.peer_early_closed or self.reset != null or self.cancelled or self.goaway_refused;
        self.recv_mu.unlock(c.io);
        if (!ended and !c.dead.load(.acquire)) self.cancel() catch {};
        c.removeStream(self.id);
    }

    /// Wakes a blocked `readEvent` (after teardown or reset).
    fn shutdown(self: *Stream, io: Io) void {
        self.recv_mu.lockUncancelable(io);
        self.recv_cond.broadcast(io);
        self.recv_mu.unlock(io);
    }

    /// Frees everything still buffered on this stream. Items before `q_head`
    /// were already consumed (and freed) by `readEvent`/`readBody`, so only
    /// `[q_head..]` remains to free alongside `rx_buf`.
    fn freeQueued(self: *Stream, gpa: std.mem.Allocator) void {
        for (self.queue.items[self.q_head..]) |entry| {
            switch (entry.kind) {
                .headers => |qh| qh.release(self, gpa),
                .data => {},
            }
        }
        if (self.hdr_slab.len > 0) {
            gpa.free(self.hdr_slab);
            self.hdr_slab = &.{};
        }
        self.hdr_slab_in_use = false;
        self.rx_buf.deinit(gpa);
        self.queue.deinit(gpa);
        self.queue = .empty;
        self.q_head = 0;
    }

    fn resetForPool(self: *Stream, gpa: std.mem.Allocator, retain_cap: usize) void {
        for (self.queue.items[self.q_head..]) |entry| {
            switch (entry.kind) {
                .headers => |qh| qh.release(self, gpa),
                .data => {},
            }
        }
        std.debug.assert(!self.hdr_slab_in_use);
        if (self.hdr_slab.len > max_pooled_hdr_slab_bytes) {
            gpa.free(self.hdr_slab);
            self.hdr_slab = &.{};
        }
        self.rx_buf.head = 0;
        self.rx_buf.len = 0;
        if (self.rx_buf.buf.len > retain_cap) {
            self.rx_buf.deinit(gpa);
        }
        if (self.queue.capacity > 64) {
            self.queue.clearAndFree(gpa);
        } else {
            self.queue.clearRetainingCapacity();
        }
        self.q_head = 0;
    }

    /// Sum of the flow-control cost of DATA still buffered (from `q_head`) — the
    /// connection window we owe the peer back if the stream is torn down before
    /// the caller consumes it.
    fn unconsumedFcCost(self: *const Stream) u32 {
        var sum: u32 = 0;
        for (self.queue.items[self.q_head..]) |entry| {
            switch (entry.kind) {
                .headers => {},
                .data => |d| sum += d.fc_cost,
            }
        }
        return sum;
    }
};

const HtsUpdate = frame_writer.HtsUpdate;
const CancelledSlot = struct { sid: u31 = 0, recv_window: i64 = 0 };
const op_waking_bit: u32 = 1 << 29;
const op_wait_bit: u32 = 1 << 30;
const op_sealed_bit: u32 = 1 << 31;
const op_count_mask: u32 = ~(op_waking_bit | op_wait_bit | op_sealed_bit);

fn clampAwakeNs64(ns: i96) i64 {
    return @intCast(std.math.clamp(ns, 0, std.math.maxInt(i64)));
}

pub const Client = struct {
    pub const Config = ClientConfig;

    io: Io,
    gpa: std.mem.Allocator,
    r: *Io.Reader,
    w: *Io.Writer,
    dec: hpack.Decoder,
    cfg: ClientConfig = .{},
    next_id: std.atomic.Value(u32) = .init(1),
    /// Peer's SETTINGS_MAX_FRAME_SIZE. Written by the reader thread on SETTINGS
    /// and read by caller threads sizing DATA frames in `Stream.send`, so it is
    /// atomic — the same reader-writes/worker-reads pattern as the server's
    /// `Settings.max_frame_size`.
    peer_max_frame: std.atomic.Value(u32) = .init(16384),
    /// Peer's advertised SETTINGS_INITIAL_WINDOW_SIZE. Written by the reader
    /// thread (applyInitialWindow) and read by opener threads (openStream), so
    /// it is atomic to avoid a data race on that cross-thread read.
    peer_initial_window: std.atomic.Value(u32) = .init(@intCast(p2.default_window)),
    /// Peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE` (`maxInt(u64)` until advertised).
    peer_max_header_list: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    /// Peer's most recent SETTINGS_HEADER_TABLE_SIZE (reader-thread-only).
    peer_header_table_size: u32 = p2.our_header_table_size,
    /// True once the peer has advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (RFC 8441).
    peer_enable_connect_protocol: std.atomic.Value(bool) = .init(false),
    /// True once the peer has advertised `SETTINGS_NO_RFC7540_PRIORITIES = 1` (RFC 9218).
    peer_no_rfc7540_priorities: std.atomic.Value(bool) = .init(false),
    /// Set once the server's mandatory initial `SETTINGS` frame has been applied
    /// (allowing `waitPeerSettings` to unblock before RFC 8441 Extended `CONNECT`).
    peer_settings_received: std.atomic.Value(bool) = .init(false),
    peer_settings_event: Io.Event = .unset,

    /// Shared serialized frame writer, connection-stateful outbound HPACK
    /// encoder, and non-blocking control-frame piggyback queue.
    fw: frame_writer.FrameWriter = .{
        .io = undefined,
        .w = undefined,
    },
    fw_bound: bool = false,

    // Send-side flow control & RFC 9218 priority scheduler (guarded by `send_mu`).
    send_mu: Io.Mutex = .init,
    send_cond: Io.Condition = .init,
    conn_send_window: i64 = p2.default_window,
    closed_wu_credit: i64 = 0,
    closed_wu_tokens: std.atomic.Value(u32) = .init(0),
    /// Incremented under `send_mu` whenever peer `SETTINGS_INITIAL_WINDOW_SIZE`
    /// decreases, so `writeDataVecWindowForStream` detects an unlocked-gap window
    /// reduction after `SETTINGS(ACK)` and retries without emitting over-window DATA.
    peer_iw_reduce_gen: std.atomic.Value(u64) = .init(0),
    sched: priority_sched.PriorityScheduler(Stream) = .{},

    // Inbound (receive) flow control, connection level: every DATA frame is
    // deducted in full (padding included) on arrival and credited back only as
    // the caller consumes it. A window gone negative means the peer ignored
    // the window we advertised — a connection FLOW_CONTROL_ERROR (RFC 7540
    // §6.9). `fc_mu` is a leaf lock; when nested, taken under streams_mu only.
    fc_mu: Io.Mutex = .init,
    conn_recv_window: i64 = p2.default_window,
    /// Consumed/reclaimed connection-level bytes awaiting half-window batched
    /// stream-0 WINDOW_UPDATE emission. Guarded by `fc_mu`.
    conn_recv_pending: i64 = 0,

    streams_mu: Io.Mutex = .init,
    streams: std.AutoHashMapUnmanaged(u31, *Stream) = .empty,
    stream_pool: [client_stream_pool_cap]?*Stream = @splat(null),
    stream_pool_len: usize = 0,
    /// Bounded ring of recently closed locally-cancelled streams whose remote
    /// half had not ended yet, retaining their remaining `recv_window` so
    /// in-flight `DATA` after `s.cancel(); s.close();` is silently ignored
    /// within window (RFC 9113 §5.1) instead of emitting `RST_STREAM(STREAM_CLOSED)`
    /// or charging `FloodGuard`. Guarded by `streams_mu`.
    recently_cancelled: [64]CancelledSlot = @splat(.{}),
    recently_cancelled_pos: usize = 0,

    /// Lock-free active user op counter + `deinit` wait/waking/seal state (#46):
    ///   bits 0..28 : active in-flight op count
    ///   bit 29     : `op_waking_bit` (last `endOp` inside `futexWake`; holds `deinit`)
    ///   bit 30     : `op_wait_bit` (`deinit` waiting for count to reach 0)
    ///   bit 31     : `op_sealed_bit` (drained & sealed; rejects late `close()`)
    op_state: std.atomic.Value(u32) = .init(0),

    // Outbound-stream admission (peer SETTINGS_MAX_CONCURRENT_STREAMS). openStream
    // blocks here until a slot frees. Both fields are guarded by admit_mu; atomic
    // snapshots mirror them for lock-free origin connection-pool routing.
    admit_mu: Io.Mutex = .init,
    admit_cond: Io.Condition = .init,
    peer_max_streams: u32 = std.math.maxInt(u32), // "unlimited" until advertised
    active_streams: u32 = 0,
    peer_max_streams_snap: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    active_streams_snap: std.atomic.Value(u32) = .init(0),
    ids_exhausted: std.atomic.Value(bool) = .init(false),
    local_draining: std.atomic.Value(bool) = .init(false),

    keepalive_time_ms: std.atomic.Value(u64) = .init(0),
    keepalive_timeout_ms: std.atomic.Value(u64) = .init(0),
    ping_outstanding: std.atomic.Value(bool) = .init(false),
    /// Monotonic awake timestamps (ns clamped to `i64`) anchoring keepalive idle
    /// (`last_rx_ns`, advanced only on substantive RX / matched ACKs) and active
    /// keepalive probe reply timeout (`ping_sent_ns`) so low-frequency non-substantive
    /// frames (`PRIORITY`, unknown, unsolicited ACKs) cannot reset keepalive timers.
    last_rx_ns: std.atomic.Value(i64) = .init(0),
    ping_sent_ns: std.atomic.Value(i64) = .init(0),
    /// Timestamp (ns clamped to `i64`) when keepalive last transitioned `0 -> >0`,
    /// clamped into mid-frame stall anchors so enabling keepalive mid-header/block
    /// does not immediately kill the connection on a stale pre-enable timestamp.
    ka_enabled_ns: std.atomic.Value(i64) = .init(0),
    /// Count of client-initiated keepalive PINGs awaiting matching `PING(ACK)`.
    unacked_ka_pings: std.atomic.Value(u32) = .init(0),
    /// Unacknowledged client `SETTINGS` frames sent (initialized to 1 for initial
    /// preface `SETTINGS`). Reader-thread-only.
    unacked_settings_sent: u32 = 1,

    dead: std.atomic.Value(bool) = .init(false),
    reader_thread: ?std.Thread = null,
    reader_group: Io.Group = .init,
    reader_done: Io.Event = .unset,
    reader_group_started: std.atomic.Value(bool) = .init(false),
    /// Reusable inbound frame payload scratch buffer & header decode arena (reader-thread-only).
    rx_scratch: std.ArrayList(u8) = .empty,
    hdr_decode_arena: ?std.heap.ArenaAllocator = null,
    /// Shared anti-flood guard against hostile/compromised custom origins (reader-thread-only).
    flood: p2.FloodGuard = .{},
    /// Event-driven wakeup for the keepalive/teardown watcher on `deinit()`,
    /// `kill()`, and `setKeepalive()` without 50 ms polling or live-read cancellation (#40).
    wake_mu: Io.Mutex = .init,
    wake_cond: Io.Condition = .init,
    ka_gen: u64 = 0,

    // Graceful GOAWAY state packed into one atomic u64 so multiple GOAWAY frames
    // (RFC 9113 §6.8) can update last_stream_id/code concurrently with `goAway()`
    // without a data race or torn read:
    //   bit 63      : seen flag (1 = GOAWAY received)
    //   bits 62..32 : last_stream_id (u31)
    //   bits 31..0  : error code (u32)
    goaway_state: std.atomic.Value(u64) = .init(0),

    const ReaderWake = enum { dead, canceled };
    const ReadChunkOp = union(enum) { work: anyerror!usize, wake: ReaderWake };
    const keepalive_ping_payload: [8]u8 = .{ 'z', 'h', '2', '-', 'c', 'k', 0, 1 };

    /// Sends the connection preface + initial SETTINGS (+ connection window
    /// enlargement) with default `Config` and starts the reader thread.
    /// Takes `self` by pointer so the reader thread has a stable address.
    pub fn init(self: *Client, io: Io, gpa: std.mem.Allocator, r: *Io.Reader, w: *Io.Writer) !void {
        return self.initWithConfig(io, gpa, r, w, .{});
    }

    fn maxRecvFrame(self: *const Client) u32 {
        return p2.clampMaxFrameSize(self.cfg.max_frame_size);
    }

    fn maxHeaderBlockBytes(self: *const Client) usize {
        return p2.effectiveMaxHeaderBlockBytes(self.cfg.max_header_block_bytes);
    }

    inline fn rxRetainCap(self: *const Client) usize {
        return @max(p2.rx_ring_retain_cap, @as(usize, self.maxRecvFrame()) * 2);
    }

    fn onWriterBroken(ctx: *anyopaque) void {
        const self: *Client = @ptrCast(@alignCast(ctx));
        self.kill();
    }

    fn writer(self: *Client) *frame_writer.FrameWriter {
        if (!self.fw_bound) {
            self.fw.io = self.io;
            self.fw.w = self.w;
            self.fw.gpa = self.gpa;
            self.fw.write_timeout_ms = self.cfg.write_timeout_ms;
            self.fw.on_broken_ctx = self;
            self.fw.on_broken_fn = onWriterBroken;
            self.fw_bound = true;
        } else if (self.fw.on_broken_fn == null) {
            self.fw.on_broken_ctx = self;
            self.fw.on_broken_fn = onWriterBroken;
        }
        return &self.fw;
    }

    fn initHandshakeThunk(fw: *frame_writer.FrameWriter, settings: []const u8, cwnd: i64) anyerror!void {
        try fw.w.writeAll(p2.preface);
        try fw.frameLocked(.settings, 0, 0, settings);
        if (cwnd > p2.default_window) {
            var wu: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu, @intCast(cwnd - p2.default_window), .big);
            try fw.frameLocked(.window_update, 0, 0, &wu);
        }
        try fw.flushLocked();
    }

    /// As `init`, with explicit receive-window, frame-size, timeout, and keepalive configuration.
    pub fn initWithConfig(self: *Client, io: Io, gpa: std.mem.Allocator, r: *Io.Reader, w: *Io.Writer, cfg: ClientConfig) !void {
        if (cfg.spawn_reader_thread and !p2.isThreadedIo(io)) {
            return error.SystemResources;
        }
        const cwnd = p2.clampConnWindow(cfg.connection_window_size);
        const iw = p2.clampInitialWindow(cfg.initial_window_size);
        const mfs = p2.clampMaxFrameSize(cfg.max_frame_size);
        var dec = hpack.Decoder.initConn(gpa, cfg.max_decoder_table_size);
        dec.max_list_size = cfg.max_header_list_size;
        const init_now_ns = clampAwakeNs64(Io.Timestamp.now(io, .awake).nanoseconds);
        self.* = .{
            .io = io,
            .gpa = gpa,
            .r = r,
            .w = w,
            .dec = dec,
            .fw = .{
                .io = io,
                .w = w,
                .gpa = gpa,
                .write_timeout_ms = cfg.write_timeout_ms,
                .enc = hpack.EncoderContext.initWithMaxSize(cfg.max_encoder_table_size),
            },
            .fw_bound = true,
            .cfg = cfg,
            .conn_recv_window = cwnd,
            .keepalive_time_ms = .init(cfg.keepalive_time_ms),
            .keepalive_timeout_ms = .init(cfg.keepalive_timeout_ms),
            .last_rx_ns = .init(init_now_ns),
        };
        const fw = self.writer();
        errdefer {
            fw.deinitWithAllocator(gpa);
            self.dec.deinit();
        }
        {
            fw.lock();
            defer fw.unlock();
            var settings: [36]u8 = undefined;
            var slen: usize = 24;
            p2.putSetting(settings[0..6], p2.set_enable_push, 0);
            p2.putSetting(settings[6..12], p2.set_max_frame_size, mfs);
            p2.putSetting(settings[12..18], p2.set_initial_window_size, iw);
            p2.putSetting(settings[18..24], p2.set_no_rfc7540_priorities, 1);
            if (cfg.max_decoder_table_size != p2.our_header_table_size) {
                p2.putSetting(settings[slen..][0..6], p2.set_header_table_size, cfg.max_decoder_table_size);
                slen += 6;
            }
            if (self.dec.max_list_size > 0) {
                p2.putSetting(settings[slen..][0..6], p2.set_max_header_list_size, @intCast(@min(self.dec.max_list_size, std.math.maxInt(u32))));
                slen += 6;
            }
            p2.runTimed(self.io, fw.write_timeout_ms, initHandshakeThunk, .{ fw, settings[0..slen], cwnd }) catch |err| {
                fw.broken = true;
                return err;
            };
        }
        if (cfg.spawn_reader_thread) {
            if (!p2.isThreadedIo(self.io)) return error.SystemResources;
            self.reader_thread = std.Thread.spawn(.{ .stack_size = client_reader_stack_size }, readerLoop, .{self}) catch return error.SystemResources;
        } else {
            // Publish `reader_group_started` BEFORE `concurrent()` spawns
            // `readerLoop` so an instant EOF exit cannot miss setting `reader_done`.
            self.reader_group_started.store(true, .release);
            self.reader_group.concurrent(self.io, readerLoop, .{self}) catch |err| switch (err) {
                error.ConcurrencyUnavailable => {
                    self.reader_group_started.store(false, .release);
                    if (!p2.isThreadedIo(self.io)) return error.SystemResources;
                    self.reader_thread = std.Thread.spawn(.{ .stack_size = client_reader_stack_size }, readerLoop, .{self}) catch return error.SystemResources;
                },
            };
        }
    }

    fn wakeReader(self: *Client, bump_ka_gen: bool) void {
        self.wake_mu.lockUncancelable(self.io);
        if (bump_ka_gen) self.ka_gen +%= 1;
        self.wake_cond.broadcast(self.io);
        self.wake_mu.unlock(self.io);
        if (self.cfg.read_deadline) |rd| rd.wakeRead();
    }

    /// Configures keepalive PING cadence and response timeout safely across
    /// threads (the reader thread may already be running). `time_ms == 0`
    /// disables keepalive; `timeout_ms == 0` falls back to `time_ms`.
    pub fn setKeepalive(self: *Client, time_ms: u64, timeout_ms: u64) void {
        if (!self.tryBeginOp()) return;
        defer self.endOp();
        self.wake_mu.lockUncancelable(self.io);
        const prev_time = self.keepalive_time_ms.load(.acquire);
        self.keepalive_timeout_ms.store(timeout_ms, .release);
        if (time_ms == 0) {
            self.ping_outstanding.store(false, .release);
        } else {
            const now64 = clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds);
            if (prev_time == 0) {
                self.ka_enabled_ns.store(now64, .release);
            }
            if (!self.ping_outstanding.load(.acquire)) {
                self.last_rx_ns.store(now64, .release);
            }
        }
        self.keepalive_time_ms.store(time_ms, .release);
        self.ka_gen +%= 1;
        self.wake_cond.broadcast(self.io);
        self.wake_mu.unlock(self.io);
        if (self.cfg.read_deadline) |rd| rd.wakeRead();
    }

    fn noteSubstantiveRx(self: *Client) void {
        self.last_rx_ns.store(clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds), .release);
        self.ping_outstanding.store(false, .release);
    }

    fn hasGoaway(self: *const Client) bool {
        return (self.goaway_state.load(.acquire) >> 63) != 0;
    }

    /// If the peer has sent a GOAWAY, returns its last-processed stream id and
    /// error code; null otherwise. Streams with a higher id were not processed
    /// and are safe to retry on a fresh connection.
    pub fn goAway(self: *Client) ?struct { last_stream_id: u31, code: u32 } {
        const s = self.goaway_state.load(.acquire);
        if ((s >> 63) == 0) return null;
        return .{
            .last_stream_id = @intCast((s >> 32) & 0x7fff_ffff),
            .code = @truncate(s),
        };
    }

    /// Lock-free snapshot of currently active outbound streams on this connection.
    pub fn activeStreams(self: *const Client) u32 {
        return self.active_streams_snap.load(.acquire);
    }

    /// Lock-free snapshot of the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` limit.
    pub fn peerMaxStreams(self: *const Client) u32 {
        return self.peer_max_streams_snap.load(.acquire);
    }

    /// Lock-free count of concurrency slots immediately available for `tryOpenStream`.
    /// Returns `0` once the connection is dead, sealed, draining (`GOAWAY` or
    /// `startDrain()`), out of client stream IDs, or at `peerMaxStreams()`.
    pub fn availableStreams(self: *const Client) u32 {
        if (self.isSealed() or self.dead.load(.acquire) or self.hasGoaway() or self.local_draining.load(.acquire) or self.ids_exhausted.load(.acquire)) {
            return 0;
        }
        return self.peer_max_streams_snap.load(.acquire) -| self.active_streams_snap.load(.acquire);
    }

    /// Lock-free health & capacity check for CDN origin connection-pool routers.
    pub fn canOpenStream(self: *const Client) bool {
        return self.availableStreams() > 0;
    }

    /// Returns `true` if graceful drain has been initiated locally (`startDrain()`)
    /// or remotely (peer `GOAWAY` received).
    pub fn isDraining(self: *const Client) bool {
        return self.local_draining.load(.acquire) or self.hasGoaway();
    }

    /// Initiates graceful client connection drain for origin pool rotation:
    /// marks the connection draining (`canOpenStream() == false`, new `openStream*`
    /// calls return `error.GoingAway`), wakes any callers waiting in `admit_cond`,
    /// and emits `GOAWAY(NO_ERROR, last_stream_id = 0)` while allowing all
    /// already-open in-flight streams to finish normally. Idempotent.
    pub fn startDrain(self: *Client) !void {
        if (!self.tryBeginOp()) return error.ConnectionClosed;
        defer self.endOp();
        if (self.dead.load(.acquire)) return error.ConnectionClosed;
        const already = self.local_draining.swap(true, .acq_rel);
        self.wakeAdmit();
        if (!already) {
            var p: [8]u8 = undefined;
            std.mem.writeInt(u32, p[0..4], 0, .big);
            std.mem.writeInt(u32, p[4..8], @backingInt(p2.ErrorCode.no_error), .big);
            try self.writeFrame(.goaway, 0, 0, &p);
        }
    }

    /// Returns `true` once the server has advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (RFC 8441).
    pub fn peerSupportsExtendedConnect(self: *const Client) bool {
        return self.peer_enable_connect_protocol.load(.acquire);
    }

    /// Returns `true` once the server has advertised `SETTINGS_NO_RFC7540_PRIORITIES = 1` (RFC 9218).
    pub fn peerDisablesRfc7540Priorities(self: *const Client) bool {
        return self.peer_no_rfc7540_priorities.load(.acquire);
    }

    /// Returns `true` once the connection has terminated (EOF, timeout, fatal error, or `deinit`).
    pub fn isDead(self: *const Client) bool {
        return self.dead.load(.acquire);
    }

    /// Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, or `null` if unadvertised.
    pub fn peerMaxHeaderListSize(self: *const Client) ?u32 {
        const v = self.peer_max_header_list.load(.acquire);
        return if (v > std.math.maxInt(u32)) null else @intCast(v);
    }

    /// Waits until the server's mandatory initial `SETTINGS` frame has been
    /// received and applied (e.g. before issuing an RFC 8441 Extended `CONNECT`
    /// request that checks `peerSupportsExtendedConnect()`), bounded by
    /// `timeout_ms` (`0` = no timeout). Returns `error.Timeout` on expiry or
    /// `error.ConnectionClosed` if the connection tears down before initial `SETTINGS`.
    pub fn waitPeerSettings(self: *Client, timeout_ms: u64) !void {
        if (!self.tryBeginOp()) return error.ConnectionClosed;
        defer self.endOp();
        if (self.peer_settings_received.load(.acquire)) return;
        if (self.dead.load(.acquire)) return error.ConnectionClosed;
        if (timeout_ms > 0) {
            self.peer_settings_event.waitTimeout(self.io, .{
                .duration = .{ .raw = .{ .nanoseconds = @as(i96, timeout_ms) * std.time.ns_per_ms }, .clock = .awake },
            }) catch |err| switch (err) {
                error.Timeout => return error.Timeout,
                else => return err,
            };
        } else {
            try self.peer_settings_event.wait(self.io);
        }
        if (self.peer_settings_received.load(.acquire)) return;
        return error.ConnectionClosed;
    }

    fn emitPriorityUpdateFrame(self: *Client, sid: u31, prio: p2.StreamPriority) !void {
        var payload: [20]u8 = undefined;
        std.mem.writeInt(u32, payload[0..4], @as(u32, sid), .big);
        var fbuf: [16]u8 = undefined;
        const fv = p2.formatPriorityField(prio, &fbuf);
        @memcpy(payload[4 .. 4 + fv.len], fv);
        try self.writeFrame(.priority_update, 0, 0, payload[0 .. 4 + fv.len]);
    }

    /// Cancels an active stream by ID without requiring a live `*Stream` pointer.
    /// Safe to call concurrently with another thread owning `*Stream` (even if
    /// that thread completes and calls `Stream.close()` concurrently). No-op if
    /// `sid` is already closed or unknown.
    pub fn cancelStream(self: *Client, sid: u31) !void {
        if (!self.tryBeginOp()) return error.ConnectionClosed;
        defer self.endOp();
        var owed: u32 = 0;
        var send_rst = false;
        self.streams_mu.lockUncancelable(self.io);
        if (self.streams.get(sid)) |st| {
            const res = st.abortLocalLocked();
            self.noteEnd(st, true, true);
            owed = res.owed;
            send_rst = res.send_rst;
        }
        self.streams_mu.unlock(self.io);
        if (self.dead.load(.acquire)) return error.ConnectionClosed;
        if (owed > 0) {
            const conn_amt = self.creditConn(owed, true);
            self.writeWindowUpdates(conn_amt, 0, 0);
        }
        if (send_rst) {
            var p: [4]u8 = undefined;
            std.mem.writeInt(u32, &p, @backingInt(p2.ErrorCode.cancel), .big);
            try self.writeFrame(.rst_stream, 0, sid, &p);
        }
    }

    /// Emits an RFC 9218 `PRIORITY_UPDATE` frame on stream `0` for `sid` (`> 0` odd client ID)
    /// and updates the local outbound scheduler if `sid` is currently open.
    pub fn sendPriorityUpdate(self: *Client, sid: u31, prio: p2.StreamPriority) !void {
        if (sid == 0 or sid % 2 == 0) return error.InvalidStreamId;
        if (!self.tryBeginOp()) return error.ConnectionClosed;
        defer self.endOp();
        if (self.dead.load(.acquire)) return error.ConnectionClosed;
        self.streams_mu.lockUncancelable(self.io);
        if (self.streams.get(sid)) |st| {
            self.send_mu.lockUncancelable(self.io);
            self.sched.reprioritize(self.io, st, prio, self.conn_send_window);
            self.send_mu.unlock(self.io);
        }
        self.streams_mu.unlock(self.io);
        try self.emitPriorityUpdateFrame(sid, prio);
    }

    /// Releases the client: stops the reader thread, waits for in-flight
    /// stream/client operations to drain, then frees all remaining streams.
    ///
    /// Lifecycle contract: `deinit` wakes and waits for calls *already* inside
    /// `readEvent`, `send`, `cancel`, `close`, or `openStream`/`openStreamWithBody`
    /// to return. Once `deinit` has begun, callers MUST NOT start any new
    /// `Client` or `Stream` calls — including `Stream.close()` (`deinit` frees
    /// every remaining `*Stream` itself). When separate threads hold `*Stream`
    /// handles with `defer s.close()`, unblock them first via
    /// `client.cancelStream(sid)`, `join` those threads, and only then call `deinit()`.
    ///
    /// On concurrent `std.Io` backends, `deinit` wakes the reader watcher and
    /// cancels the in-flight `readVec` so `reader_thread.join` returns promptly
    /// even if the peer is silent. On non-concurrent backends (or custom
    /// readers that do not observe cancellation), the caller must still close
    /// the underlying transport so the blocking read returns.
    pub fn deinit(self: *Client) void {
        // Tell the reader to stop and wake it + any blocked senders/readers so
        // they observe `dead` and return promptly.
        self.dead.store(true, .release);
        self.peer_settings_event.set(self.io);
        self.wakeReader(false);
        self.wakeAdmit(); // release a blocked openStream
        self.wakeAllStreamsAndSenders();
        if (self.reader_thread) |t| {
            t.join();
        } else if (self.reader_group_started.load(.acquire)) {
            self.reader_done.waitUncancelable(self.io);
            const prev_prot = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(prev_prot);
            self.reader_group.await(self.io) catch {};
        }

        // Lock-free drain & seal (#46): wait for any in-flight user op to
        // finish (including the last `endOp()`'s `futexWake` under `op_waking_bit`
        // so `self` / `self.io` / `&self.op_state` are never freed while `endOp()`
        // is still waking us), then ensure `op_sealed_bit` is set.
        var cur_op = self.op_state.fetchOr(op_wait_bit, .acq_rel) | op_wait_bit;
        while (true) {
            if (cur_op == op_sealed_bit) break;
            if ((cur_op & op_waking_bit) != 0) {
                std.atomic.spinLoopHint();
                cur_op = self.op_state.load(.acquire);
                continue;
            }
            if ((cur_op & op_count_mask) == 0) {
                if (self.op_state.cmpxchgWeak(cur_op, op_sealed_bit, .acq_rel, .acquire)) |actual| {
                    cur_op = actual;
                    continue;
                }
                break;
            }
            self.io.futexWaitUncancelable(u32, &self.op_state.raw, cur_op);
            cur_op = self.op_state.load(.acquire);
        }

        self.fw.deinitWithAllocator(self.gpa);
        if (self.hdr_decode_arena) |*da| da.deinit();
        self.rx_scratch.deinit(self.gpa);
        self.dec.deinit();
        self.streams_mu.lockUncancelable(self.io);
        var streams = self.streams;
        self.streams = .empty;
        const pooled_n = self.stream_pool_len;
        var pooled = self.stream_pool;
        self.stream_pool = @splat(null);
        self.stream_pool_len = 0;
        self.streams_mu.unlock(self.io);
        for (pooled[0..pooled_n]) |st_opt| {
            if (st_opt) |st| {
                st.freeQueued(self.gpa);
                self.gpa.destroy(st);
            }
        }
        var it2 = streams.valueIterator();
        while (it2.next()) |s| {
            s.*.freeQueued(self.gpa);
            self.gpa.destroy(s.*);
        }
        streams.deinit(self.gpa);
    }

    /// Records that a stream reached one/both half-close directions and frees
    /// its concurrency slot once both are seen (RFC 7540 §5.1.2). Idempotent.
    fn noteEnd(self: *Client, s: *Stream, local: bool, remote: bool) void {
        self.admit_mu.lockUncancelable(self.io);
        if (local) s.adm_local_end = true;
        if (remote) s.adm_remote_end = true;
        if (!s.admit_released and s.adm_local_end and s.adm_remote_end) {
            s.admit_released = true;
            self.active_streams -= 1;
            self.active_streams_snap.store(self.active_streams, .release);
            self.admit_cond.broadcast(self.io);
        }
        self.admit_mu.unlock(self.io);
    }

    /// Frees a stream's slot unconditionally (backstop for a stream removed
    /// before it reached the closed state). Idempotent via `admit_released`.
    fn releaseSlot(self: *Client, s: *Stream) void {
        self.admit_mu.lockUncancelable(self.io);
        if (!s.admit_released) {
            s.admit_released = true;
            self.active_streams -= 1;
            self.active_streams_snap.store(self.active_streams, .release);
            self.admit_cond.broadcast(self.io);
        }
        self.admit_mu.unlock(self.io);
    }

    /// Lock-free entry into a user-facing client/stream op (`readEvent`,
    /// `readBody`, `send`, `cancel`, `close`, `openStreamWithBody`), rejected
    /// once `deinit` has drained in-flight ops and set `op_sealed_bit` (#46).
    fn tryBeginOp(self: *Client) bool {
        var cur = self.op_state.load(.monotonic);
        while (true) {
            if (cur & (op_sealed_bit | op_waking_bit) != 0) return false;
            if ((cur & op_count_mask) == op_count_mask) return false;
            if (self.op_state.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic)) |actual| {
                cur = actual;
                continue;
            }
            return true;
        }
    }

    fn endOp(self: *Client) void {
        const io = self.io;
        var cur = self.op_state.load(.monotonic);
        while (true) {
            std.debug.assert((cur & op_count_mask) > 0);
            if (cur == (op_wait_bit | 1)) {
                // Handshake with `deinit()`: keep `op_waking_bit` set across
                // `futexWake` so `deinit()` cannot return and let the caller
                // free `self` before `futexWake(&self.op_state.raw)` finishes.
                if (self.op_state.cmpxchgWeak(cur, op_waking_bit, .acq_rel, .monotonic)) |actual| {
                    cur = actual;
                    continue;
                }
                io.futexWake(u32, &self.op_state.raw, 1);
                // Last touch of `self`: pure release store into sealed state.
                self.op_state.store(op_sealed_bit, .release);
                return;
            }
            if (self.op_state.cmpxchgWeak(cur, cur - 1, .acq_rel, .monotonic)) |actual| {
                cur = actual;
                continue;
            }
            return;
        }
    }

    inline fn isSealed(self: *const Client) bool {
        return (self.op_state.load(.acquire) & (op_sealed_bit | op_waking_bit)) != 0;
    }

    fn ackPeerSettings(self: *Client, hts_update: ?HtsUpdate) !void {
        return self.writer().writeControlFrame(.settings, p2.flag_ack, 0, "", hts_update, true);
    }

    fn writeFrame(self: *Client, ftype: p2.FrameType, flags: u8, sid: u31, payload: []const u8) !void {
        const kill_on_err = self.reader_thread != null or self.reader_group_started.load(.acquire);
        return self.writer().writeControlFrame(ftype, flags, sid, payload, null, kill_on_err);
    }

    fn writeStreamDataVecWindowThunk(
        fw: *frame_writer.FrameWriter,
        peer_max_frame: *const std.atomic.Value(u32),
        sid: u31,
        slices: []const []const u8,
        start_idx: *usize,
        start_off: *usize,
        byte_count: usize,
        end_stream: bool,
    ) anyerror!void {
        // Do NOT drain `ctrl_buf` before writing `DATA`: a concurrently queued
        // `SETTINGS(ACK)` (lowering `INITIAL_WINDOW_SIZE`) or `RST_STREAM(sid)`
        // from `Stream.cancel()` MUST land AFTER this pre-reserved `DATA` batch.
        const max: usize = peer_max_frame.load(.acquire);
        try fw.writeDataVecWindowLocked(sid, slices, start_idx, start_off, byte_count, end_stream, max);
        try fw.drainCtrlToBufferLocked();
        try fw.flushLocked();
    }

    fn writeDataVecWindowForStream(
        self: *Client,
        st: *Stream,
        slices: []const []const u8,
        start_idx: *usize,
        start_off: *usize,
        byte_count: usize,
        end_stream: bool,
        expected_iw_gen: u64,
    ) !bool {
        const fw = self.writer();
        fw.lock();
        if (fw.broken) {
            fw.unlock();
            return error.ConnectionClosed;
        }
        if (self.dead.load(.acquire)) {
            fw.finishAndUnlockEx(null, false) catch {};
            return error.ConnectionClosed;
        }
        if (st.aborted.load(.acquire)) {
            try fw.finishAndUnlockEx(null, true);
            return error.StreamReset;
        }
        if (st.local_closed.load(.acquire)) {
            try fw.finishAndUnlockEx(null, true);
            return error.StreamClosed;
        }
        if (byte_count > 0 and self.peer_iw_reduce_gen.load(.acquire) != expected_iw_gen) {
            // Lock order: `fw.mu -> send_mu` (matches `openStreamWithBodyImpl`).
            // If a concurrent `SETTINGS(INITIAL_WINDOW_SIZE)` reduction drove
            // `st.send_window < 0` (meaning `SETTINGS(ACK)` may already have
            // flushed ahead of us on the wire), refund the reservation and let
            // `Stream.sendVec` retry against the reduced window (RFC 9113 §6.9.2).
            self.send_mu.lockUncancelable(self.io);
            const over_window = st.send_window < 0;
            if (over_window) {
                st.send_window = @min(@as(i64, 0x7fff_ffff), st.send_window + @as(i64, @intCast(byte_count)));
                self.conn_send_window = @min(@as(i64, 0x7fff_ffff), self.conn_send_window + @as(i64, @intCast(byte_count)));
                st.unreplenished_tx = @max(0, st.unreplenished_tx - @as(i64, @intCast(byte_count)));
                self.send_cond.broadcast(self.io);
                self.sched.wakeNext(self.io, self.conn_send_window);
            }
            self.send_mu.unlock(self.io);
            if (over_window) {
                try fw.finishAndUnlockEx(null, true);
                return false;
            }
        }
        const err_opt: ?anyerror = if (p2.runTimed(self.io, fw.write_timeout_ms, writeStreamDataVecWindowThunk, .{ fw, &self.peer_max_frame, st.id, slices, start_idx, start_off, byte_count, end_stream })) |_|
            null
        else |e|
            e;
        if (err_opt == null and end_stream) st.local_closed.store(true, .release);
        try fw.finishAndUnlockEx(err_opt, true);
        return true;
    }

    fn writeStreamTrailersThunk(fw: *frame_writer.FrameWriter, sid: u31, max: usize, block: []const u8) anyerror!void {
        // Do NOT drain `ctrl_buf` before `writeHeaderBlockLocked`: `block` was already
        // encoded against the table state synced before encoding; emitting a newly
        // queued `SETTINGS(ACK)` ahead of `block` would violate RFC 7541 §4.2.
        try fw.writeHeaderBlockLocked(sid, true, max, block);
        try fw.drainCtrlToBufferLocked();
        try fw.flushLocked();
    }

    fn writeTrailersForStream(self: *Client, st: *Stream, trailers: []const Header) !void {
        const fw = self.writer();
        fw.lock();
        if (fw.broken) {
            fw.unlock();
            return error.ConnectionClosed;
        }
        // Drain queued control frames BEFORE checking `dead`/`aborted`/`local_closed`
        // so a concurrent `RST_STREAM(sid)` is flushed and aborts trailer emission
        // rather than landing on the wire ahead of trailing `HEADERS(sid)`.
        fw.drainCtrlTimedLocked() catch |err| {
            return fw.finishAndUnlockEx(err, true);
        };
        if (self.dead.load(.acquire)) {
            fw.finishAndUnlockEx(null, false) catch {};
            return error.ConnectionClosed;
        }
        if (st.aborted.load(.acquire)) {
            try fw.finishAndUnlockEx(null, true);
            return error.StreamReset;
        }
        if (st.local_closed.load(.acquire)) {
            try fw.finishAndUnlockEx(null, true);
            return error.StreamClosed;
        }
        var list_bytes: u64 = 0;
        for (trailers) |h| {
            list_bytes = list_bytes +| @as(u64, h.name.len) +| @as(u64, h.value.len) +| 32;
        }
        if (list_bytes > self.peer_max_header_list.load(.acquire)) {
            try fw.finishAndUnlockEx(null, true);
            return error.HeadersTooLarge;
        }
        fw.hpack_buf.clearRetainingCapacity();
        fw.enc.encodeTrailers(self.gpa, &fw.hpack_buf, trailers) catch |err| {
            fw.resetHpackBuf(self.gpa);
            if (err == error.InvalidHeader) {
                try fw.finishAndUnlockEx(null, true);
                return error.InvalidTrailer;
            }
            fw.finishAndUnlockEx(err, true) catch {};
            return if (err == error.OutOfMemory) error.OutOfMemory else error.ConnectionClosed;
        };
        const max: usize = self.peer_max_frame.load(.acquire);
        const err_opt: ?anyerror = if (p2.runTimed(self.io, fw.write_timeout_ms, writeStreamTrailersThunk, .{ fw, st.id, max, fw.hpack_buf.items })) |_|
            null
        else |e|
            e;
        fw.resetHpackBuf(self.gpa);
        if (err_opt == null) st.local_closed.store(true, .release);
        try fw.finishAndUnlockEx(err_opt, true);
    }

    /// Returns true if `sid` is in the idle state (never initiated: even push
    /// stream id with ENABLE_PUSH=0, or odd id not yet allocated by openStream).
    /// Lock-free (`next_id` is atomic) so `readerLoop` never blocks on `fw.mu`.
    fn isIdleStream(self: *Client, sid: u31) bool {
        if (sid == 0) return false;
        if (sid % 2 == 0) return true;
        return !self.ids_exhausted.load(.acquire) and @as(u32, sid) >= self.next_id.load(.acquire);
    }

    /// Best-effort GOAWAY(last_stream_id=0, code). The client only observes
    /// peer-initiated (even/push) streams — disabled — so the last id is 0.
    fn sendGoaway(self: *Client, code: p2.ErrorCode) void {
        var p: [8]u8 = undefined;
        std.mem.writeInt(u32, p[0..4], 0, .big);
        std.mem.writeInt(u32, p[4..8], @backingInt(code), .big);
        self.writeFrame(.goaway, 0, 0, &p) catch {};
    }

    fn writeOpenStreamThunk(
        fw: *frame_writer.FrameWriter,
        sid: u31,
        max: usize,
        block: []const u8,
        initial_body: []const u8,
        hdr_end_stream: bool,
        data_end_stream: bool,
    ) anyerror!void {
        // Do NOT drain `ctrl_buf` before `writeHeaderBlockLocked`: `block` was already
        // encoded against the table state synced before encoding; emitting a newly
        // queued `SETTINGS(ACK)` ahead of `block` would violate RFC 7541 §4.2.
        try fw.writeHeaderBlockLocked(sid, hdr_end_stream, max, block);
        if (initial_body.len > 0) {
            try fw.writeDataFramesLocked(sid, initial_body, data_end_stream, max);
        }
        try fw.drainCtrlToBufferLocked();
        try fw.flushLocked();
    }

    fn estimateMaxEncodedBytes(head: RequestHead) usize {
        // Upper bound on non-indexed HPACK encoding: 20 bytes of integer prefix
        // overhead per field + raw octets + up to 20 bytes for table-size updates.
        var total: usize = 20;
        total +|= head.method.len +| head.scheme.len +| head.path.len +| head.authority.len +| 120;
        if (head.protocol) |pr| total +|= pr.len +| 20;
        for (head.headers) |h| {
            total +|= h.name.len +| h.value.len +| 20;
        }
        return total;
    }

    fn hasExplicitHeader(headers: []const Header, name: []const u8) bool {
        for (headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return true;
        }
        return false;
    }

    /// Opens a new stream, sending the request HEADERS. Returns a handle for
    /// send/readEvent/cancel. `end_stream` half-closes immediately (bodyless).
    /// For requests with an initial body payload (e.g. gRPC unary RPCs or
    /// known-body POSTs), prefer `openStreamWithBody` to coalesce HEADERS +
    /// initial DATA (+ END_STREAM) into a single flush.
    pub fn openStream(self: *Client, head: RequestHead, end_stream: bool) !*Stream {
        return self.openStreamWithBodyImpl(head, "", end_stream, false);
    }

    /// Non-blocking variant of `openStream` for CDN origin connection pools:
    /// returns `error.ConcurrencyLimitReached` immediately instead of waiting
    /// when `activeStreams() >= peerMaxStreams()`.
    pub fn tryOpenStream(self: *Client, head: RequestHead, end_stream: bool) !*Stream {
        return self.openStreamWithBodyImpl(head, "", end_stream, true);
    }

    /// Opens a new stream and coalesces request HEADERS + initial DATA (+
    /// END_STREAM when the full body fits in the current flow-control window
    /// and batch cap) into a single `write_mu` lock and single `w.flush()` (#44).
    ///
    /// Encodes request headers with `self.enc` inside `write_mu` into reusable
    /// `self.hpack_buf` so HPACK dynamic-table mutations strictly match wire order
    /// with zero per-stream `ArenaAllocator` overhead.
    pub fn openStreamWithBody(self: *Client, head: RequestHead, body: []const u8, end_stream: bool) !*Stream {
        return self.openStreamWithBodyImpl(head, body, end_stream, false);
    }

    /// Non-blocking variant of `openStreamWithBody`: returns
    /// `error.ConcurrencyLimitReached` immediately if the peer's concurrency
    /// cap is full so callers can spill over to another pooled connection.
    pub fn tryOpenStreamWithBody(self: *Client, head: RequestHead, body: []const u8, end_stream: bool) !*Stream {
        return self.openStreamWithBodyImpl(head, body, end_stream, true);
    }

    fn resolveInitialPriority(self: *const Client, head: RequestHead) !p2.StreamPriority {
        var prio_count: usize = 0;
        var prio_single: []const u8 = "";
        var prio_total_len: usize = 0;
        for (head.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "priority")) {
                if (prio_count == 0) {
                    prio_single = h.value;
                    prio_total_len = h.value.len;
                } else {
                    const sep_and_val = std.math.add(usize, 2, h.value.len) catch return error.OutOfMemory;
                    prio_total_len = std.math.add(usize, prio_total_len, sep_and_val) catch return error.OutOfMemory;
                }
                prio_count += 1;
            }
        }
        if (prio_count == 0) return head.priority orelse .{};
        if (prio_count == 1) return p2.parsePriorityField(prio_single);

        var stack_buf: [256]u8 = undefined;
        var heap_buf: ?[]u8 = null;
        defer if (heap_buf) |hb| self.gpa.free(hb);
        const joined: []u8 = if (prio_total_len <= stack_buf.len)
            stack_buf[0..prio_total_len]
        else blk: {
            const hb = try self.gpa.alloc(u8, prio_total_len);
            heap_buf = hb;
            break :blk hb;
        };
        var pos: usize = 0;
        var first = true;
        for (head.headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "priority")) continue;
            if (!first) {
                joined[pos] = ',';
                joined[pos + 1] = ' ';
                pos += 2;
            }
            first = false;
            @memcpy(joined[pos..][0..h.value.len], h.value);
            pos += h.value.len;
        }
        std.debug.assert(pos == prio_total_len);
        return p2.parsePriorityField(joined);
    }

    fn openStreamWithBodyImpl(self: *Client, head: RequestHead, body: []const u8, end_stream: bool, non_blocking: bool) !*Stream {
        if (!self.tryBeginOp()) return error.ConnectionClosed;
        defer self.endOp();
        if (self.dead.load(.acquire)) return error.ConnectionClosed;

        const is_connect = std.mem.eql(u8, head.method, "CONNECT");
        const is_plain_connect = is_connect and head.protocol == null;
        if (head.protocol) |proto_tok| {
            if (!is_connect or
                !p2.isValidToken(proto_tok) or
                !p2.isValidScheme(head.scheme) or
                head.path.len == 0 or
                !p2.isValidAuthority(head.authority))
            {
                return error.InvalidConnectRequest;
            }
            if (!self.peerSupportsExtendedConnect()) return error.ExtendedConnectUnsupported;
        } else if (is_plain_connect) {
            // RFC 9113 §8.5: standard CONNECT requires `host:port` `:authority` and omits `:scheme`/`:path`.
            if (!p2.isValidConnectAuthority(head.authority) or head.path.len != 0) {
                return error.InvalidConnectRequest;
            }
        }

        if (!p2.isValidToken(head.method)) {
            return error.InvalidHeader;
        }
        if (!is_plain_connect) {
            if (!p2.isValidScheme(head.scheme) or head.path.len == 0) {
                return error.InvalidHeader;
            }
            for (head.path) |ch| {
                if (ch <= 0x20 or ch >= 0x7f) return error.InvalidHeader;
            }
            const is_http_like = std.ascii.eqlIgnoreCase(head.scheme, "http") or
                std.ascii.eqlIgnoreCase(head.scheme, "https") or
                std.ascii.eqlIgnoreCase(head.scheme, "ws") or
                std.ascii.eqlIgnoreCase(head.scheme, "wss");
            if (is_http_like and head.path[0] != '/' and !(std.mem.eql(u8, head.method, "OPTIONS") and std.mem.eql(u8, head.path, "*"))) {
                return error.InvalidHeader;
            }
            if (head.authority.len > 0 and !p2.isValidAuthority(head.authority)) {
                return error.InvalidHeader;
            }
        }
        var saw_host = false;
        for (head.headers) |h| {
            const val = if (std.ascii.eqlIgnoreCase(h.name, "te"))
                std.mem.trim(u8, h.value, " \t")
            else
                h.value;
            if (!p2.isValidOutboundHeaderName(h.name) or !p2.isValidFieldValue(val)) {
                return error.InvalidHeader;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "host")) {
                if (saw_host) return error.InvalidHeader;
                saw_host = true;
                const valid_host = if (is_plain_connect)
                    p2.isValidConnectAuthority(h.value)
                else
                    p2.isValidAuthority(h.value);
                if (!valid_host) return error.InvalidHeader;
                if (head.authority.len > 0 and !std.ascii.eqlIgnoreCase(h.value, head.authority)) {
                    return error.InvalidHeader;
                }
            }
        }

        var prio_buf: [16]u8 = undefined;
        const emit_prio: ?[]const u8 = if (head.priority) |pr|
            (if (!hasExplicitHeader(head.headers, "priority")) p2.formatPriorityField(pr, &prio_buf) else null)
        else
            null;
        const req_list_bytes = computeRequestHeaderListSize(head, is_plain_connect, emit_prio);
        if (req_list_bytes > self.peer_max_header_list.load(.acquire)) {
            return error.HeadersTooLarge;
        }
        const init_prio = try self.resolveInitialPriority(head);

        // Pre-validate huge header sets (`> ~max_block` worst case) using stateless
        // encoding BEFORE acquiring slots or mutating `fw.enc.dyn`.
        const max_block = self.maxHeaderBlockBytes();
        var huge_stateless: std.ArrayList(u8) = .empty;
        defer huge_stateless.deinit(self.gpa);
        const use_stateless = estimateMaxEncodedBytes(head) > max_block -| 64;
        if (use_stateless) {
            try hpack.Encoder.encodeRequestExUnchecked(self.gpa, &huge_stateless, head.method, head.scheme, head.path, head.authority, head.protocol, head.headers);
            if (emit_prio) |ps| {
                try hpack.Encoder.encodeTrailersUnchecked(self.gpa, &huge_stateless, &.{.{ .name = "priority", .value = ps }});
            }
            if (huge_stateless.items.len > max_block -| 20) return error.HeadersTooLarge;
        }

        // Admission: block until a concurrency slot is free (peer
        // MAX_CONCURRENT_STREAMS), return immediately when `non_blocking`,
        // or bail if the connection is closing.
        self.admit_mu.lockUncancelable(self.io);
        while (true) {
            if (self.dead.load(.acquire)) {
                self.admit_mu.unlock(self.io);
                return error.ConnectionClosed;
            }
            if (self.hasGoaway() or self.local_draining.load(.acquire)) {
                self.admit_mu.unlock(self.io);
                return error.GoingAway;
            }
            if (self.active_streams < self.peer_max_streams) break;
            if (non_blocking) {
                self.admit_mu.unlock(self.io);
                return error.ConcurrencyLimitReached;
            }
            self.admit_cond.waitUncancelable(self.io, &self.admit_mu);
        }
        self.active_streams += 1;
        self.active_streams_snap.store(self.active_streams, .release);
        self.admit_mu.unlock(self.io);

        const fw = self.writer();
        fw.lockForBatch();
        if (fw.broken) {
            fw.unlock();
            self.admitCancel();
            return error.ConnectionClosed;
        }
        if (self.ids_exhausted.load(.acquire)) {
            fw.finishAndUnlockEx(null, true) catch {};
            self.admitCancel();
            return error.StreamIdsExhausted;
        }
        // Drain queued control frames (including `SETTINGS(ACK)` carrying peer
        // `INITIAL_WINDOW_SIZE` / `MAX_FRAME_SIZE` / `HEADER_TABLE_SIZE` updates)
        // BEFORE reserving `first_chunk` or encoding `HEADERS` so `SETTINGS(ACK)`
        // can never jump ahead of `HEADERS` + pre-reserved `DATA(first_chunk)`.
        fw.drainCtrlTimedLocked() catch |drain_err| {
            fw.finishAndUnlockEx(drain_err, true) catch {};
            self.admitCancel();
            return error.ConnectionClosed;
        };
        if (req_list_bytes > self.peer_max_header_list.load(.acquire)) {
            fw.finishAndUnlockEx(null, true) catch {};
            self.admitCancel();
            return error.HeadersTooLarge;
        }
        const sid: u31 = @intCast(self.next_id.load(.acquire));
        const is_final_sid = (sid == std.math.maxInt(u31));
        const next_sid: u31 = if (is_final_sid) sid else sid + 2;

        const max: usize = self.peer_max_frame.load(.acquire);
        const batch_cap: usize = @max(max_write_batch, max);
        var first_chunk: usize = 0;
        self.streams_mu.lockUncancelable(self.io);
        if (self.dead.load(.acquire)) {
            self.streams_mu.unlock(self.io);
            fw.finishAndUnlockEx(null, false) catch {};
            self.admitCancel();
            return error.ConnectionClosed;
        }
        if (self.hasGoaway() or self.local_draining.load(.acquire)) {
            self.streams_mu.unlock(self.io);
            fw.finishAndUnlockEx(null, true) catch {};
            self.admitCancel();
            return error.GoingAway;
        }
        var pooled_st: ?*Stream = null;
        if (self.stream_pool_len > 0) {
            self.stream_pool_len -= 1;
            pooled_st = self.stream_pool[self.stream_pool_len];
            self.stream_pool[self.stream_pool_len] = null;
        }
        const st = pooled_st orelse (self.gpa.create(Stream) catch {
            self.streams_mu.unlock(self.io);
            fw.finishAndUnlockEx(null, true) catch {};
            self.admitCancel();
            return error.OutOfMemory;
        });
        const saved_rx = if (pooled_st != null) st.rx_buf else p2.RxRing{};
        const saved_q = if (pooled_st != null) st.queue else std.ArrayList(QueuedItem).empty;
        const saved_hdr_slab: []align(@alignOf(Header)) u8 = if (pooled_st != null) st.hdr_slab else &.{};
        st.* = .{
            .client = self,
            .id = sid,
            .send_window = 0,
            .priority = init_prio,
            .recv_window = p2.clampInitialWindow(self.cfg.initial_window_size),
            .rx_buf = saved_rx,
            .queue = saved_q,
            .hdr_slab = saved_hdr_slab,
            .local_closed = .init(false),
            .is_head_request = std.mem.eql(u8, head.method, "HEAD"),
            .is_connect_request = std.mem.eql(u8, head.method, "CONNECT"),
            .is_plain_connect = is_plain_connect,
        };
        self.streams.put(self.gpa, sid, st) catch {
            self.streams_mu.unlock(self.io);
            fw.finishAndUnlockEx(null, true) catch {};
            self.releaseSlot(st);
            st.freeQueued(self.gpa);
            self.gpa.destroy(st);
            return error.OutOfMemory;
        };
        self.next_id.store(next_sid, .release);
        if (is_final_sid) {
            self.ids_exhausted.store(true, .release);
        }
        {
            self.send_mu.lockUncancelable(self.io);
            defer self.send_mu.unlock(self.io);
            st.send_window = self.peer_initial_window.load(.acquire);
            if (body.len > 0 and self.sched.canSendImmediate(st, true)) {
                const avail = @min(st.send_window, self.conn_send_window);
                if (avail > 0) {
                    const cap: i64 = if (self.sched.count > 0) @intCast(max) else @intCast(batch_cap);
                    const want: i64 = @intCast(@min(body.len, @as(usize, @intCast(@min(avail, cap)))));
                    st.send_window -= want;
                    self.conn_send_window -= want;
                    if (want > 0) {
                        st.unreplenished_tx +|= want;
                        st.had_tx_data.store(true, .release);
                    }
                    first_chunk = @intCast(want);
                }
            }
        }
        const all_sent = first_chunk == body.len;
        if (end_stream and all_sent) st.local_closed.store(true, .release);
        self.streams_mu.unlock(self.io);

        fw.hpack_buf.clearRetainingCapacity();
        const enc_res = if (use_stateless) blk: {
            if (fw.enc.pending_target_size) |target| {
                const min_s = fw.enc.pending_min_size orelse target;
                fw.hpack_buf.ensureUnusedCapacity(self.gpa, 22) catch |e| break :blk @as(anyerror!void, e);
                var tbuf: [11]u8 = undefined;
                if (min_s < target) {
                    fw.hpack_buf.appendSliceAssumeCapacity(hpack.Encoder.encodeTableSizeUpdate(min_s, &tbuf));
                    fw.enc.dyn.setMaxSize(min_s);
                }
                fw.hpack_buf.appendSliceAssumeCapacity(hpack.Encoder.encodeTableSizeUpdate(target, &tbuf));
                fw.enc.dyn.setMaxSize(target);
                fw.enc.pending_min_size = null;
                fw.enc.pending_target_size = null;
            }
            break :blk @as(anyerror!void, fw.hpack_buf.appendSlice(self.gpa, huge_stateless.items));
        } else blk: {
            fw.enc.encodeRequestExUnchecked(self.gpa, &fw.hpack_buf, head.method, head.scheme, head.path, head.authority, head.protocol, head.headers) catch |e| break :blk @as(anyerror!void, e);
            if (emit_prio) |ps| {
                fw.enc.encodeTrailersUnchecked(self.gpa, &fw.hpack_buf, &.{.{ .name = "priority", .value = ps }}) catch |e| break :blk @as(anyerror!void, e);
            }
            break :blk @as(anyerror!void, {});
        };

        if (enc_res) |_| {} else |enc_err| {
            fw.resetHpackBuf(self.gpa);
            if (first_chunk > 0) {
                self.send_mu.lockUncancelable(self.io);
                self.conn_send_window = @min(@as(i64, 0x7fff_ffff), self.conn_send_window + @as(i64, @intCast(first_chunk)));
                st.unreplenished_tx = 0;
                self.send_cond.broadcast(self.io);
                self.sched.wakeNext(self.io, self.conn_send_window);
                self.send_mu.unlock(self.io);
            }
            fw.finishAndUnlockEx(enc_err, true) catch {};
            self.removeStream(sid);
            return if (enc_err == error.OutOfMemory) error.OutOfMemory else error.ConnectionClosed;
        }

        const hdr_end_stream = end_stream and body.len == 0;
        const data_end_stream = end_stream and all_sent;
        const data_slice = body[0..first_chunk];
        // Reload peer `SETTINGS_MAX_FRAME_SIZE` AFTER `drainCtrlTimedLocked()` flushed
        // any queued `SETTINGS(ACK)` so we never emit an oversized frame post-ACK.
        const write_max: usize = self.peer_max_frame.load(.acquire);
        const hdr_frames = @max(@as(usize, 1), (fw.hpack_buf.items.len + write_max - 1) / write_max);
        const data_frames = if (data_slice.len == 0) @as(usize, 0) else (data_slice.len + write_max - 1) / write_max;
        const wire_bytes = (hdr_frames + data_frames) * 9 + fw.hpack_buf.items.len + data_slice.len;
        const open_err: ?anyerror = if (data_end_stream and fw.canDeferBatchFlush(wire_bytes)) blk: {
            fw.writeHeaderBlockLocked(sid, hdr_end_stream, write_max, fw.hpack_buf.items) catch |e| break :blk e;
            if (data_slice.len > 0) {
                fw.writeDataFramesLocked(sid, data_slice, true, write_max) catch |e| break :blk e;
            }
            fw.noteDeferredFlushLocked();
            break :blk null;
        } else if (p2.runTimed(self.io, fw.write_timeout_ms, writeOpenStreamThunk, .{
            fw,
            sid,
            write_max,
            fw.hpack_buf.items,
            data_slice,
            hdr_end_stream,
            data_end_stream,
        })) |_|
            null
        else |e|
            e;
        fw.resetHpackBuf(self.gpa);
        fw.finishAndUnlockEx(open_err, true) catch {
            self.removeStream(sid); // releases the slot
            return error.ConnectionClosed;
        };

        if (all_sent) {
            if (end_stream) self.noteEnd(st, true, false);
            return st;
        }
        // Remaining body bytes exceed the initial window or batch cap: stream
        // them via `Stream.send` (which also handles END_STREAM + noteEnd).
        // On failure, close & reclaim `st` since the caller never receives it.
        st.send(body[first_chunk..], end_stream) catch |err| {
            if (err == error.StreamReset) {
                st.recv_mu.lockUncancelable(self.io);
                const early = st.peer_early_closed;
                const goaway = st.goaway_refused;
                st.recv_mu.unlock(self.io);
                if (early) return st;
                st.close();
                return if (goaway) error.GoingAway else err;
            }
            st.close();
            return err;
        };
        return st;
    }

    /// Undoes an admission reservation on an openStream failure that happens
    /// before a *Stream exists to carry the `admit_released` flag.
    fn admitCancel(self: *Client) void {
        self.admit_mu.lockUncancelable(self.io);
        self.active_streams -= 1;
        self.active_streams_snap.store(self.active_streams, .release);
        self.admit_cond.broadcast(self.io);
        self.admit_mu.unlock(self.io);
    }

    inline fn grantClosedWuToken(self: *Client) void {
        var cur = self.closed_wu_tokens.load(.monotonic);
        while (cur < p2.max_closed_window_update_tokens) {
            cur = self.closed_wu_tokens.cmpxchgWeak(cur, cur + 1, .monotonic, .monotonic) orelse return;
        }
    }

    inline fn tryConsumeClosedWuToken(self: *Client) bool {
        var cur = self.closed_wu_tokens.load(.monotonic);
        while (cur > 0) {
            cur = self.closed_wu_tokens.cmpxchgWeak(cur, cur - 1, .monotonic, .monotonic) orelse return true;
        }
        return false;
    }

    inline fn retireStreamClose(self: *Client, st: *Stream) void {
        if (st.had_tx_data.load(.acquire)) {
            self.send_mu.lockUncancelable(self.io);
            if (st.unreplenished_tx > 0) {
                self.closed_wu_credit = @min(p2.max_closed_window_update_credit, self.closed_wu_credit +| st.unreplenished_tx);
                st.unreplenished_tx = 0;
            }
            self.send_mu.unlock(self.io);
        }
        if (!st.resize_wu_excused.load(.acquire)) {
            self.grantClosedWuToken();
        }
    }

    fn removeStream(self: *Client, sid: u31) void {
        self.streams_mu.lockUncancelable(self.io);
        if (self.isSealed()) {
            self.streams_mu.unlock(self.io);
            return;
        }
        if (self.streams.fetchRemove(sid)) |kv| {
            const st = kv.value;
            self.retireStreamClose(st);
            st.recv_mu.lockUncancelable(self.io);
            const record_cancel = st.cancelled and !st.remote_closed and
                st.reset == null and !st.goaway_refused and !st.peer_early_closed and st.recv_window > 0;
            const rem_win = st.recv_window;
            st.recv_mu.unlock(self.io);
            if (record_cancel) {
                self.recently_cancelled[self.recently_cancelled_pos] = .{ .sid = sid, .recv_window = rem_win };
                self.recently_cancelled_pos = (self.recently_cancelled_pos + 1) % self.recently_cancelled.len;
            }
            self.streams_mu.unlock(self.io);
            if (st.ever_scheduled.load(.acquire)) {
                self.send_mu.lockUncancelable(self.io);
                self.sched.leaveAndWake(self.io, st, self.conn_send_window);
                self.send_mu.unlock(self.io);
            }
            const owed = st.unconsumedFcCost();
            self.releaseSlot(st);
            const pool_limit = @min(@as(usize, self.cfg.stream_pool_cap), client_stream_pool_cap);
            const can_pool = pool_limit > 0 and !st.cancelled and st.queue.items.len == st.q_head;
            var recycled = false;
            if (can_pool and !self.dead.load(.acquire) and !self.isSealed()) {
                st.resetForPool(self.gpa, self.rxRetainCap());
                self.streams_mu.lockUncancelable(self.io);
                if (!self.isSealed() and !self.dead.load(.acquire) and self.stream_pool_len < pool_limit) {
                    self.stream_pool[self.stream_pool_len] = st;
                    self.stream_pool_len += 1;
                    recycled = true;
                }
                self.streams_mu.unlock(self.io);
            }
            if (!recycled) {
                st.freeQueued(self.gpa);
                self.gpa.destroy(st);
            }
            if (!self.dead.load(.acquire)) {
                const conn_amt = self.creditConn(owed, true);
                self.writeWindowUpdates(conn_amt, 0, 0);
            }
        } else {
            self.streams_mu.unlock(self.io);
        }
    }

    // --- reader thread ------------------------------------------------------

    /// Borrows a reusable reader-thread scratch buffer of length `needed`,
    /// growing on demand (starting at 16 KiB) up to `maxRecvFrame()` (#41).
    fn borrowScratch(self: *Client, needed: usize) ![]u8 {
        if (needed == 0) return &.{};
        if (self.rx_scratch.capacity < needed) {
            const target = @max(@as(usize, p2.our_max_frame_size), needed);
            const max_f: usize = self.maxRecvFrame();
            // Clamp growth via `ensureTotalCapacityPrecise` when approaching
            // `max_f` so `ArrayList`'s 1.5x growth factor never overshoots
            // `releaseScratch`'s retention ceiling on full-sized frames.
            if (target >= max_f / 2) {
                try self.rx_scratch.ensureTotalCapacityPrecise(self.gpa, @max(target, max_f));
            } else {
                try self.rx_scratch.ensureTotalCapacity(self.gpa, target);
            }
        }
        self.rx_scratch.items.len = needed;
        return self.rx_scratch.items;
    }

    /// Releases oversized transient `rx_scratch` capacity above
    /// `max(64 KiB, maxRecvFrame())` so high-throughput frames up to the
    /// configured `max_frame_size` reuse `rx_scratch` without per-frame realloc.
    fn releaseScratch(self: *Client) void {
        const retain = @max(p2.rx_ring_retain_cap, @as(usize, self.maxRecvFrame()));
        if (self.rx_scratch.capacity > retain) {
            self.rx_scratch.clearAndFree(self.gpa);
        }
    }

    fn decrementUnackedKaPings(self: *Client) bool {
        var cur = self.unacked_ka_pings.load(.acquire);
        while (cur > 0) {
            if (self.unacked_ka_pings.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire)) |actual| {
                cur = actual;
                continue;
            }
            return true;
        }
        return false;
    }

    fn consumeKaPingAck(self: *Client, payload: []const u8) bool {
        if (payload.len != keepalive_ping_payload.len or !std.mem.eql(u8, payload, &keepalive_ping_payload)) {
            return false;
        }
        return self.decrementUnackedKaPings();
    }

    fn readerLoop(self: *Client) void {
        defer if (self.reader_group_started.load(.acquire)) self.reader_done.set(self.io);
        var peer_settings_seen = false;
        while (!self.dead.load(.acquire)) {
            var hb: [9]u8 = undefined;
            self.readFrameHeader(&hb) catch {
                self.kill();
                return;
            };
            const fh = p2.parseHeader(&hb);
            if (fh.length > self.maxRecvFrame()) {
                self.sendGoaway(.frame_size_error);
                self.kill();
                return;
            }
            if (p2.validateInboundFrameHeader(fh)) |code| {
                self.sendGoaway(code);
                self.kill();
                return;
            }
            if (!peer_settings_seen and (fh.ftype != .settings or (fh.flags & p2.flag_ack != 0))) {
                self.sendGoaway(.protocol_error);
                self.kill();
                return;
            }
            if (fh.ftype == .push_promise or fh.ftype == .continuation or fh.ftype == .priority_update) {
                self.sendGoaway(.protocol_error);
                self.kill();
                return;
            }
            var used_scratch = false;
            defer if (used_scratch) self.releaseScratch();
            const payload: []const u8 = if (fh.length == 0)
                &.{}
            else if (self.r.buffered().len >= fh.length) blk: {
                const buf = self.r.buffered()[0..fh.length];
                self.r.toss(fh.length);
                break :blk buf;
            } else blk: {
                const scratch = self.borrowScratch(fh.length) catch {
                    self.kill();
                    return;
                };
                used_scratch = true;
                const read_res = if (fh.ftype == .data)
                    self.readBytesProgressBounded(scratch)
                else
                    self.readBytesBoundedSince(scratch, Io.Timestamp.now(self.io, .awake).nanoseconds);
                read_res catch {
                    self.kill();
                    return;
                };
                break :blk scratch;
            };
            // Same framing rules as the server (SETTINGS sid/length, PING
            // length, WINDOW_UPDATE length, DATA/HEADERS on stream 0, ...):
            // a violation is a connection error (RFC 7540 §4/§6), so GOAWAY
            // rather than mis-handle the frame.
            if (p2.validateInboundFrame(fh, payload)) |code| {
                self.sendGoaway(code);
                self.kill();
                return;
            }
            // RFC 9113 §3.4: the server connection preface MUST be a non-ACK
            // SETTINGS frame as the first frame sent on the connection.
            const is_initial_settings = !peer_settings_seen;
            if (!peer_settings_seen) {
                if (fh.ftype != .settings or (fh.flags & p2.flag_ack != 0)) {
                    self.sendGoaway(.protocol_error);
                    self.kill();
                    return;
                }
                peer_settings_seen = true;
            }
            self.handleEx(fh, payload, is_initial_settings) catch {
                self.kill();
                return;
            };
            if (is_initial_settings) {
                self.peer_settings_received.store(true, .release);
                self.peer_settings_event.set(self.io);
            }
        }
    }

    /// Caller holds `self.send_mu`. Wakes `st` whether parked on its per-stream
    /// `send_cond` or on the connection-wide `send_cond` (`O(1)` targeted wakeup).
    fn wakeStreamSenderLocked(self: *Client, st: *Stream) void {
        st.send_cond.broadcast(self.io);
        if (st.waiting_conn_window) self.send_cond.broadcast(self.io);
    }

    fn wakeStreamSender(self: *Client, st: *Stream) void {
        self.send_mu.lockUncancelable(self.io);
        self.wakeStreamSenderLocked(st);
        self.send_mu.unlock(self.io);
    }

    /// Wakes every stream receiver and sender on connection teardown.
    /// Lock order: `streams_mu -> send_mu` and `streams_mu -> recv_mu`.
    fn wakeAllStreamsAndSenders(self: *Client) void {
        self.streams_mu.lockUncancelable(self.io);
        self.send_mu.lockUncancelable(self.io);
        self.send_cond.broadcast(self.io);
        var it_s = self.streams.valueIterator();
        while (it_s.next()) |s| s.*.send_cond.broadcast(self.io);
        self.send_mu.unlock(self.io);
        var it_r = self.streams.valueIterator();
        while (it_r.next()) |s| s.*.shutdown(self.io);
        self.streams_mu.unlock(self.io);
    }

    /// Wakes every opener blocked at `MAX_CONCURRENT_STREAMS`. Holding
    /// `admit_mu` across the broadcast closes the lost-wake window against
    /// `openStream` checking `dead`/`goaway_state` before waiting.
    fn wakeAdmit(self: *Client) void {
        self.admit_mu.lockUncancelable(self.io);
        self.admit_cond.broadcast(self.io);
        self.admit_mu.unlock(self.io);
    }

    /// Marks the connection dead and releases every blocked stream/sender.
    fn kill(self: *Client) void {
        self.dead.store(true, .release);
        self.peer_settings_event.set(self.io);
        self.wakeReader(false);
        self.wakeAdmit(); // release a blocked openStream
        self.wakeAllStreamsAndSenders();
    }

    fn recordControlFlood(self: *Client) bool {
        const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
        return self.flood.recordControl(now_ns, self.cfg.max_control_frames_per_window, self.cfg.control_frame_window_ms);
    }

    fn recordEmptyDataFlood(self: *Client) bool {
        const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
        return self.flood.recordEmptyData(
            now_ns,
            self.cfg.max_empty_data_frames,
            self.cfg.max_control_frames_per_window,
            self.cfg.control_frame_window_ms,
        );
    }

    fn handle(self: *Client, fh: p2.ParsedHeader, payload: []const u8) !void {
        return self.handleEx(fh, payload, false);
    }

    fn handleEx(self: *Client, fh: p2.ParsedHeader, payload: []const u8, is_initial_settings: bool) !void {
        switch (fh.ftype) {
            .settings => {
                if (fh.flags & p2.flag_ack == 0) {
                    if (!is_initial_settings and self.recordControlFlood()) {
                        self.sendGoaway(.enhance_your_calm);
                        return error.ProtocolError;
                    }
                    self.noteSubstantiveRx();
                    const hts_update = try self.applyPeerSettings(payload);
                    try self.ackPeerSettings(hts_update);
                } else if (self.unacked_settings_sent > 0) {
                    self.unacked_settings_sent -= 1;
                    if (self.unacked_settings_sent == 0) {
                        self.dec.applyAckedMaxTableSize(self.cfg.max_decoder_table_size);
                    }
                    self.noteSubstantiveRx();
                } else if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            },
            .ping => {
                if (fh.flags & p2.flag_ack == 0) {
                    if (self.recordControlFlood()) {
                        self.sendGoaway(.enhance_your_calm);
                        return error.ProtocolError;
                    }
                    self.noteSubstantiveRx();
                    try self.writeFrame(.ping, p2.flag_ack, 0, payload);
                } else if (self.consumeKaPingAck(payload)) {
                    self.noteSubstantiveRx();
                } else if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            },
            .window_update => {
                try self.handleWindowUpdate(fh.sid, payload);
            },
            .goaway => {
                if (payload.len < 8) {
                    self.sendGoaway(.protocol_error);
                    self.kill();
                    return error.ProtocolError;
                }
                const raw_last_id: u31 = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff);
                const code = std.mem.readInt(u32, payload[4..8], .big);
                // Keep last_stream_id non-increasing across multiple GOAWAYs
                // (RFC 9113 §6.8) and publish atomically so concurrent goAway()
                // calls never race with a second GOAWAY frame.
                const prev = self.goaway_state.load(.monotonic);
                const had_prev = (prev >> 63) != 0;
                const prev_last_id: u31 = @intCast((prev >> 32) & 0x7fff_ffff);
                const last_id: u31 = if (had_prev) @min(prev_last_id, raw_last_id) else raw_last_id;
                if (had_prev and self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
                const packed_state: u64 = (@as(u64, 1) << 63) | (@as(u64, last_id) << 32) | @as(u64, code);
                self.goaway_state.store(packed_state, .release);
                if (!had_prev or last_id < prev_last_id) {
                    self.noteSubstantiveRx();
                    self.streams_mu.lockUncancelable(self.io);
                    var it = self.streams.valueIterator();
                    while (it.next()) |sp| {
                        const s = sp.*;
                        if (s.id > last_id) {
                            var changed = false;
                            s.recv_mu.lockUncancelable(self.io);
                            if (s.reset == null and !s.cancelled and !s.goaway_refused and !s.peer_early_closed) {
                                s.aborted.store(true, .release);
                                if (s.remote_closed) {
                                    // Response already reached END_STREAM: preserve queued headers/body.
                                    s.peer_early_closed = true;
                                } else if (s.resp_phase != .expect_headers or s.informational_count > 0) {
                                    // Peer already began responding on `s`, so the request was
                                    // processed and MUST NOT be marked retryable `goaway_refused`.
                                    s.reset = if (code != 0) code else @backingInt(p2.ErrorCode.protocol_error);
                                } else {
                                    s.goaway_refused = true;
                                }
                                s.recv_cond.broadcast(self.io);
                                changed = true;
                            }
                            s.recv_mu.unlock(self.io);
                            if (changed) {
                                self.wakeStreamSender(s);
                                self.noteEnd(s, true, true);
                            }
                        }
                    }
                    self.streams_mu.unlock(self.io);
                    self.wakeAdmit();
                }
            },
            .rst_stream => {
                // RFC 9113 §6.4: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
                if (self.isIdleStream(fh.sid)) {
                    self.sendGoaway(.protocol_error);
                    return error.ProtocolError;
                }
                const code: u32 = if (payload.len >= 4) std.mem.readInt(u32, payload[0..4], .big) else 0;
                var transitioned = false;
                var suppress_flood = false;
                self.streams_mu.lockUncancelable(self.io);
                if (self.streams.get(fh.sid)) |st| {
                    st.recv_mu.lockUncancelable(self.io);
                    const was_peer_rst = st.peer_reset or st.peer_early_closed;
                    st.peer_reset = true;
                    if (st.reset == null and !st.cancelled and !st.goaway_refused and !st.peer_early_closed and !(st.remote_closed and st.local_closed.load(.acquire))) {
                        st.aborted.store(true, .release);
                        // RFC 9113 §8.1: RST_STREAM(NO_ERROR) after a complete response
                        // (END_STREAM) aborts remaining upload without discarding the response.
                        if (st.remote_closed and code == @backingInt(p2.ErrorCode.no_error)) {
                            st.peer_early_closed = true;
                        } else {
                            st.reset = code;
                        }
                        st.recv_cond.broadcast(self.io);
                        st.recv_mu.unlock(self.io);
                        self.wakeStreamSender(st);
                        self.noteEnd(st, true, true);
                        transitioned = true;
                    } else {
                        suppress_flood = !was_peer_rst and st.cancelled;
                        st.recv_mu.unlock(self.io);
                    }
                } else {
                    for (&self.recently_cancelled) |*slot| {
                        if (slot.sid == fh.sid) {
                            slot.* = .{};
                            break;
                        }
                    }
                }
                self.streams_mu.unlock(self.io);
                if (transitioned) {
                    self.noteSubstantiveRx();
                    self.wakeAdmit();
                } else if (!suppress_flood and self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            },
            .headers => {
                const frag = stripHeaderPadding(fh, payload) orelse {
                    self.sendGoaway(.protocol_error);
                    self.kill();
                    return error.ProtocolError;
                };
                if (frag.len > self.maxHeaderBlockBytes()) {
                    self.sendGoaway(.enhance_your_calm);
                    self.kill();
                    return error.ProtocolError;
                }
                var cont_block: std.ArrayList(u8) = .empty;
                defer cont_block.deinit(self.gpa);
                // Fast path (`END_HEADERS` set): borrow `frag` directly out of
                // `self.rx_scratch` with zero `ArrayList` allocation or copy.
                const hdr_block: []const u8 = if (fh.flags & p2.flag_end_headers != 0)
                    frag
                else blk: {
                    try cont_block.appendSlice(self.gpa, frag);
                    try self.readContinuations(fh.sid, &cont_block);
                    break :blk cont_block.items;
                };
                // Fast path before allocating `hdr_decode_arena` / `QueuedHeaders` slab:
                // idle stream -> immediate GOAWAY(PROTOCOL_ERROR); already-closed or
                // cancelled/reset/refused stream -> zero-alloc `decodeDiscard` to keep
                // HPACK in sync without heap churn.
                const drop_reason: enum { deliver, idle, discard } = blk: {
                    self.streams_mu.lockUncancelable(self.io);
                    defer self.streams_mu.unlock(self.io);
                    if (self.streams.get(fh.sid)) |s| {
                        s.recv_mu.lockUncancelable(self.io);
                        const dead_stream = s.reset != null or s.cancelled or s.goaway_refused or s.peer_early_closed;
                        s.recv_mu.unlock(self.io);
                        break :blk if (dead_stream) .discard else .deliver;
                    }
                    break :blk if (self.isIdleStream(fh.sid)) .idle else .discard;
                };
                switch (drop_reason) {
                    .idle => {
                        self.sendGoaway(.protocol_error);
                        return error.ProtocolError;
                    },
                    .discard => {
                        self.dec.decodeDiscard(hdr_block) catch |err| {
                            const code: p2.ErrorCode = switch (err) {
                                error.OutOfMemory => .internal_error,
                                error.HeaderListTooLarge => .enhance_your_calm,
                                else => .compression_error,
                            };
                            self.sendGoaway(code);
                            return err;
                        };
                        if (self.recordControlFlood()) {
                            self.sendGoaway(.enhance_your_calm);
                            return error.ProtocolError;
                        }
                        return;
                    },
                    .deliver => {},
                }

                if (self.hdr_decode_arena == null) {
                    self.hdr_decode_arena = std.heap.ArenaAllocator.init(self.gpa);
                }
                const has_bg_reader = self.reader_thread != null or self.reader_group_started.load(.acquire);
                defer _ = self.hdr_decode_arena.?.reset(if (has_bg_reader) .{ .retain_with_limit = 1024 } else .free_all);

                var hdr_scratch: [32]Header = undefined;
                var hdr_overflow: std.ArrayList(Header) = .empty;
                const raw_hs = self.dec.decodeScratch(self.hdr_decode_arena.?.allocator(), hdr_block, &hdr_scratch, &hdr_overflow) catch |err| {
                    // RFC 9113 §4.3: HPACK decode failure is connection-fatal; map
                    // `HeaderListTooLarge` to `ENHANCE_YOUR_CALM`.
                    const code: p2.ErrorCode = switch (err) {
                        error.OutOfMemory => .internal_error,
                        error.HeaderListTooLarge => .enhance_your_calm,
                        else => .compression_error,
                    };
                    self.sendGoaway(code);
                    return err;
                };
                try self.deliver(fh.sid, .{ .headers = raw_hs }, &[_]u8{}, fh.flags & p2.flag_end_stream != 0);
            },
            .data => {
                // Flow control counts the whole frame (pad octet + data + pad).
                // We credit it only when the caller consumes the DATA (see
                // readEvent / readBody) so an unread stream backpressures the peer.
                const fc_cost: u32 = @intCast(payload.len);
                const body = stripDataPadding(fh, payload) orelse {
                    self.sendGoaway(.protocol_error);
                    self.kill();
                    return error.ProtocolError;
                };
                // Inbound connection-level flow control: deduct the full frame
                // length on arrival. A negative window means the peer sent
                // beyond what we advertised — a connection FLOW_CONTROL_ERROR
                // (RFC 7540 §6.9), not an invitation to buffer it all.
                {
                    self.fc_mu.lockUncancelable(self.io);
                    self.conn_recv_window -= @as(i64, fc_cost);
                    const overflow = self.conn_recv_window < 0;
                    self.fc_mu.unlock(self.io);
                    if (overflow) {
                        self.sendGoaway(.flow_control_error);
                        self.kill();
                        return error.FlowControlError;
                    }
                }
                const end_stream = fh.flags & p2.flag_end_stream != 0;
                try self.deliver(fh.sid, .{ .data = .{ .len = @intCast(body.len), .fc_cost = fc_cost } }, body, end_stream);
                if (body.len == 0 and !end_stream) {
                    if (self.recordEmptyDataFlood()) {
                        self.sendGoaway(.enhance_your_calm);
                        return error.ProtocolError;
                    }
                } else {
                    self.flood.resetEmptyData();
                }
            },
            .push_promise => {
                // We advertised ENABLE_PUSH=0, so a push is a protocol
                // violation. Tolerating it is also unsafe: its header block goes
                // undecoded, desyncing HPACK for every later frame. Tear down
                // (GOAWAY first, so the peer learns why).
                self.sendGoaway(.protocol_error);
                self.kill();
                return error.ConnectionClosed;
            },
            .continuation => {
                // `readContinuations` consumes an in-sequence CONTINUATION
                // inline, so one arriving here continues nothing: a connection
                // PROTOCOL_ERROR (RFC 9113 §6.10). Ignoring it also dropped a
                // header-block fragment, desyncing HPACK for every later frame.
                self.sendGoaway(.protocol_error);
                self.kill();
                return error.ProtocolError;
            },
            .priority => {
                if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            },
            .priority_update => {
                // RFC 9218 §7.1: PRIORITY_UPDATE is client-to-server only; a server
                // sending it to a client is a connection error of type PROTOCOL_ERROR.
                self.sendGoaway(.protocol_error);
                self.kill();
                return error.ProtocolError;
            },
            else => {
                // RFC 9113 §4.1: unknown extension frame types are ignored, but
                // still bounded against control-frame floods.
                if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            },
        }
    }

    /// Pushes one item onto the stream's queue (or frees it if the stream is
    /// gone). Lock order: streams_mu -> recv_mu. For DATA, also deducts the
    /// stream receive window; on overflow (or an unknown stream) the frame is
    /// a stream error — freed and RST — while the connection-level window is
    /// returned immediately, since closed streams still consume conn credit
    /// (RFC 7540 §6.9).
    fn deliver(self: *Client, sid: u31, kind: DeliverInput, bytes: []const u8, end_stream: bool) !void {
        const is_headers = (kind == .headers);
        const fc_cost: u32 = switch (kind) {
            .headers => 0,
            .data => |d| d.fc_cost,
        };
        self.streams_mu.lockUncancelable(self.io);
        const st = self.streams.get(sid);
        if (st) |s| {
            s.recv_mu.lockUncancelable(self.io);
            if (s.reset != null or s.cancelled or s.goaway_refused or s.peer_early_closed or s.peer_reset) {
                if (s.peer_reset or s.peer_early_closed or (s.remote_closed and s.local_closed.load(.acquire))) {
                    s.recv_mu.unlock(self.io);
                    self.streams_mu.unlock(self.io);
                    self.sendGoaway(.stream_closed);
                    return error.ProtocolError;
                }
                var flood_charge = false;
                if (kind == .headers) {
                    flood_charge = true;
                } else {
                    // RFC 9113 §5.1 / §6.4 / §6.9: in-flight DATA sent before the peer
                    // processes our RST_STREAM is valid up to the stream's
                    // advertised `recv_window` (and before remote `END_STREAM`).
                    // Only charge FloodGuard for post-EOF or over-window DATA without
                    // emitting a redundant second RST_STREAM on an already-reset stream.
                    if (s.remote_closed) {
                        flood_charge = true;
                    } else {
                        s.recv_window -= @as(i64, fc_cost);
                        if (s.recv_window < 0) flood_charge = true;
                        if (end_stream) s.remote_closed = true;
                    }
                }
                s.recv_mu.unlock(self.io);
                self.streams_mu.unlock(self.io);
                if (fc_cost > 0) {
                    const conn_amt = self.creditConnEx(fc_cost, end_stream, false);
                    self.writeWindowUpdates(conn_amt, 0, 0);
                }
                if (flood_charge and self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
                return;
            }
            var rst: ?p2.ErrorCode = null;
            if (s.remote_closed) {
                // RFC 9113 §5.1: DATA/HEADERS after END_STREAM is a connection
                // STREAM_CLOSED error if the stream is fully closed, or a stream
                // STREAM_CLOSED error if still half-closed (remote).
                if (s.local_closed.load(.acquire)) {
                    s.recv_mu.unlock(self.io);
                    self.streams_mu.unlock(self.io);
                    self.sendGoaway(.stream_closed);
                    return error.ProtocolError;
                }
                rst = .stream_closed;
            } else if (kind == .headers) {
                switch (validateStreamHeaders(s, kind.headers, end_stream)) {
                    .ok => {},
                    .protocol_error => rst = .protocol_error,
                    .enhance_your_calm => rst = .enhance_your_calm,
                }
            } else {
                if (s.resp_phase != .expect_body_or_trailers and s.resp_phase != .tunnel_data_only) {
                    rst = .protocol_error;
                } else {
                    s.recv_window -= @as(i64, fc_cost);
                    if (s.recv_window < 0) {
                        s.recv_window += @as(i64, fc_cost); // nothing delivered: no stream credit owed
                        rst = .flow_control_error;
                    } else {
                        if (std.math.add(u64, s.rx_body_bytes, bytes.len)) |new_total| {
                            if (s.resp_content_length) |cl| {
                                if (new_total > cl or (end_stream and new_total != cl)) {
                                    s.recv_window += @as(i64, fc_cost);
                                    rst = .protocol_error;
                                } else {
                                    s.rx_body_bytes = new_total;
                                }
                            } else {
                                s.rx_body_bytes = new_total;
                            }
                        } else |_| {
                            s.recv_window += @as(i64, fc_cost);
                            rst = .protocol_error;
                        }
                    }
                }
            }
            if (rst == null) {
                var oom = false;
                var rx_appended = false;
                var q_kind: QueuedKind = undefined;
                if (is_headers) {
                    if (s.packHeadersLocked(self.gpa, kind.headers)) |qh| {
                        q_kind = .{ .headers = qh };
                    } else |_| {
                        s.recv_mu.unlock(self.io);
                        self.streams_mu.unlock(self.io);
                        self.sendGoaway(.internal_error);
                        return error.OutOfMemory;
                    }
                } else {
                    q_kind = .{ .data = kind.data };
                    if (bytes.len > 0) {
                        s.rx_buf.appendSlice(self.gpa, bytes) catch {
                            oom = true;
                        };
                        if (!oom) rx_appended = true;
                    }
                }
                if (!oom) {
                    // Coalesce adjacent small `.data` items onto the tail of `s.queue` up to
                    // `maxRecvFrame()` so 1-byte DATA floods stay O(window / max_frame) in
                    // metadata while `readEvent(arena)` allocations stay frame-bounded.
                    var coalesced = false;
                    if (!is_headers and s.queue.items.len > s.q_head) {
                        const tail = &s.queue.items[s.queue.items.len - 1];
                        const max_coalesce: u32 = self.maxRecvFrame();
                        if (tail.kind == .data and !tail.end_stream) {
                            if (std.math.add(u32, tail.kind.data.len, kind.data.len)) |new_len| {
                                if (std.math.add(u32, tail.kind.data.fc_cost, kind.data.fc_cost)) |new_fc| {
                                    if (new_len <= max_coalesce and new_fc <= max_coalesce) {
                                        tail.kind.data.len = new_len;
                                        tail.kind.data.fc_cost = new_fc;
                                        tail.end_stream = end_stream;
                                        coalesced = true;
                                    }
                                } else |_| {}
                            } else |_| {}
                        }
                    }
                    if (!coalesced) {
                        s.queue.append(self.gpa, .{ .end_stream = end_stream, .kind = q_kind }) catch {
                            if (rx_appended) s.rx_buf.len -= bytes.len;
                            if (is_headers) q_kind.headers.release(s, self.gpa);
                            oom = true;
                        };
                    }
                }
                if (oom) {
                    s.recv_mu.unlock(self.io);
                    self.streams_mu.unlock(self.io);
                    return error.OutOfMemory;
                }
            }
            if (rst) |code| {
                s.aborted.store(true, .release);
                s.reset = @backingInt(code);
                s.recv_cond.broadcast(self.io);
                s.recv_mu.unlock(self.io);
                self.wakeStreamSender(s); // release a sender blocked on this stream's window
                self.noteEnd(s, true, true); // reset frees its slot
                self.streams_mu.unlock(self.io);
                var p: [4]u8 = undefined;
                std.mem.writeInt(u32, &p, @backingInt(code), .big);
                self.writeFrame(.rst_stream, 0, sid, &p) catch {};
                // The frame is dropped: return the connection window we
                // deducted on arrival (flush immediately; caller charges FloodGuard).
                if (fc_cost > 0) {
                    const conn_amt = self.creditConnEx(fc_cost, true, false);
                    self.writeWindowUpdates(conn_amt, 0, 0);
                }
                if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
                return;
            }
            if (end_stream) s.remote_closed = true;
            s.recv_cond.broadcast(self.io);
            s.recv_mu.unlock(self.io);
            if (end_stream) self.noteEnd(s, false, true); // remote half-closed
            self.streams_mu.unlock(self.io);
            if (!is_headers and fc_cost > 0) {
                const conn_amt = self.creditConn(0, false);
                self.writeWindowUpdates(conn_amt, 0, 0);
            }
            if (is_headers or bytes.len > 0 or end_stream) {
                self.noteSubstantiveRx();
            }
        } else {
            var matched_cancel = false;
            var cancel_over_window = false;
            if (kind == .data or (kind == .headers and end_stream)) {
                for (&self.recently_cancelled) |*slot| {
                    if (slot.sid == sid) {
                        if (kind == .headers) {
                            slot.* = .{};
                        } else {
                            matched_cancel = true;
                            slot.recv_window -= @as(i64, fc_cost);
                            if (slot.recv_window < 0) {
                                cancel_over_window = true;
                                slot.* = .{};
                            } else if (end_stream) {
                                slot.* = .{};
                            }
                        }
                        break;
                    }
                }
            }
            self.streams_mu.unlock(self.io);
            const idle = self.isIdleStream(sid);
            if (kind == .headers) {
                // RFC 9113 §5.1 / §5.1.1: HEADERS on an idle stream (even push
                // id with ENABLE_PUSH=0, or client id never opened) is a
                // connection PROTOCOL_ERROR. Frames for a stream we already
                // closed/reset may still arrive in-flight and are ignored.
                if (idle) {
                    self.sendGoaway(.protocol_error);
                    return error.ProtocolError;
                }
                if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            } else if (matched_cancel) {
                // RFC 9113 §5.1 / §6.9: silently discard in-flight DATA arriving
                // within the cancelled stream's remaining recv_window without
                // emitting RST_STREAM(STREAM_CLOSED) or charging FloodGuard;
                // over-window DATA charges FloodGuard (no duplicate RST_STREAM).
                if (fc_cost > 0) {
                    const conn_amt = self.creditConnEx(fc_cost, end_stream or cancel_over_window, false);
                    self.writeWindowUpdates(conn_amt, 0, 0);
                }
                if (cancel_over_window and self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
                return;
            } else {
                // DATA on an idle stream (even push id or >= next_id) is a
                // connection PROTOCOL_ERROR (RFC 9113 §5.1).
                if (idle) {
                    self.sendGoaway(.protocol_error);
                    return error.ProtocolError;
                }
                // An odd id below next_id that is no longer open was closed: a
                // stream error — RST STREAM_CLOSED, keeping the connection.
                var p: [4]u8 = undefined;
                std.mem.writeInt(u32, &p, @backingInt(p2.ErrorCode.stream_closed), .big);
                self.writeFrame(.rst_stream, 0, sid, &p) catch {};
                if (self.recordControlFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            }
            // Stream already gone, but the connection window must still be
            // returned for its DATA (RFC 7540 §6.9 — conn flow control spans
            // closed streams).
            if (fc_cost > 0) {
                const conn_amt = self.creditConnEx(fc_cost, true, false);
                self.writeWindowUpdates(conn_amt, 0, 0);
            }
        }
    }

    /// Records `amt` consumed/reclaimed connection-level bytes and returns the
    /// stream-0 WINDOW_UPDATE increment to emit. Uses adaptive low-water
    /// replenishment so active consumers never deadlock when other unread
    /// streams pin more than half of `connection_window_size`.
    fn creditConn(self: *Client, amt: u32, flush_all: bool) u32 {
        return self.creditConnEx(amt, flush_all, true);
    }

    /// Like `creditConn`; `adaptive_low_water` is enabled for active consumer
    /// credits (flushing once `conn_recv_pending >= conn_recv_window`, i.e.,
    /// half of the remaining unbuffered connection window) and disabled for
    /// discarded closed/reset-stream `DATA` so 1-byte closed-stream floods
    /// cannot trigger per-frame stream-0 `WINDOW_UPDATE` amplification.
    fn creditConnEx(self: *Client, amt: u32, flush_all: bool, adaptive_low_water: bool) u32 {
        self.fc_mu.lockUncancelable(self.io);
        defer self.fc_mu.unlock(self.io);
        self.conn_recv_pending += @as(i64, amt);
        if (self.conn_recv_pending <= 0) return 0;
        const threshold = @max(@as(i64, 1), p2.clampConnWindow(self.cfg.connection_window_size) >> 1);
        const eof_flush = flush_all and (self.conn_recv_pending >= p2.small_window_update_threshold or self.conn_recv_pending >= self.conn_recv_window);
        if (eof_flush or self.conn_recv_pending >= threshold or (adaptive_low_water and self.conn_recv_pending >= self.conn_recv_window)) {
            const room: i64 = 0x7fff_ffff - self.conn_recv_window;
            const grant = @min(self.conn_recv_pending, @max(@as(i64, 0), room));
            if (grant > 0) {
                self.conn_recv_window += grant;
                self.conn_recv_pending -= grant;
                return @intCast(grant);
            }
        }
        return 0;
    }

    /// Coalesces connection-level and stream-level WINDOW_UPDATE frames (`0` then `sid`)
    /// into a single `FrameWriter` lock acquisition or non-blocking `ctrl_buf` entry (#39).
    fn writeWindowUpdates(self: *Client, conn_amt: u32, sid: u31, stream_amt: u32) void {
        if (conn_amt == 0 and stream_amt == 0) return;
        const kill_on_err = self.reader_thread != null or self.reader_group_started.load(.acquire);
        self.writer().writeWindowUpdatesOrdered(0, conn_amt, sid, stream_amt, kill_on_err);
    }

    /// Credits both the connection and the stream receive windows for `amt`
    /// bytes of consumed DATA. While the stream is still open, batches both
    /// windows at their half-window thresholds and coalesces any emitted frames
    /// into one flush; once the stream has ended (remote_closed/reset/gone),
    /// skips stream WINDOW_UPDATE and flushes all pending connection credit (#39).
    fn replenish(self: *Client, sid: u31, amt: u32) void {
        if (amt == 0) return;
        var stream_amt: u32 = 0;
        var stream_ended = true;
        self.streams_mu.lockUncancelable(self.io);
        if (self.streams.get(sid)) |s| {
            s.recv_mu.lockUncancelable(self.io);
            if (!s.remote_closed and s.reset == null and !s.cancelled and !s.goaway_refused) {
                stream_ended = false;
                s.recv_pending += @as(i64, amt);
                const iw: i64 = @intCast(p2.clampInitialWindow(self.cfg.initial_window_size));
                const threshold = @max(@as(i64, 1), iw >> 1);
                if (s.recv_pending >= threshold) {
                    const room: i64 = 0x7fff_ffff - s.recv_window;
                    const grant = @min(s.recv_pending, @max(@as(i64, 0), room));
                    if (grant > 0) {
                        s.recv_window += grant;
                        s.recv_pending -= grant;
                        stream_amt = @intCast(grant);
                    }
                }
            }
            s.recv_mu.unlock(self.io);
        }
        self.streams_mu.unlock(self.io);
        const conn_amt = self.creditConn(amt, stream_ended);
        self.writeWindowUpdates(conn_amt, sid, stream_amt);
    }

    fn handleWindowUpdate(self: *Client, sid: u31, payload: []const u8) !void {
        // RFC 9113 §5.1 / §6.9: WINDOW_UPDATE on an idle stream is a connection PROTOCOL_ERROR.
        if (sid != 0 and self.isIdleStream(sid)) {
            self.sendGoaway(.protocol_error);
            return error.ProtocolError;
        }
        // Length == 4 is guaranteed by proto.validateInboundFrame before dispatch.
        const incr: i64 = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff);
        // A 0 increment is a PROTOCOL_ERROR: connection-level is fatal, stream
        // level resets just that stream (RFC 9113 §6.9), while closed streams
        // are ignored per RFC 9113 §5.1 (still charged to FloodGuard).
        if (incr == 0) {
            if (sid == 0) {
                self.sendGoaway(.protocol_error);
                return error.ProtocolError;
            }
            var reset_live = false;
            self.streams_mu.lockUncancelable(self.io);
            if (self.streams.get(sid)) |st| {
                // `st.remote_closed` is reader-thread-only; checking it alongside
                // `local_closed` avoids resetting a fully-closed stream awaiting `close()`.
                if (!st.aborted.load(.acquire) and !(st.remote_closed and st.local_closed.load(.acquire))) {
                    st.aborted.store(true, .release);
                    st.recv_mu.lockUncancelable(self.io);
                    if (st.reset == null) st.reset = @backingInt(p2.ErrorCode.protocol_error);
                    st.recv_cond.broadcast(self.io);
                    st.recv_mu.unlock(self.io);
                    self.wakeStreamSender(st);
                    self.noteEnd(st, true, true);
                    reset_live = true;
                }
            }
            self.streams_mu.unlock(self.io);
            if (reset_live) {
                var p: [4]u8 = undefined;
                std.mem.writeInt(u32, &p, @backingInt(p2.ErrorCode.protocol_error), .big);
                self.writeFrame(.rst_stream, 0, sid, &p) catch {};
            }
            if (self.recordControlFlood()) {
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
            return;
        }
        const charged_small = incr < p2.small_window_update_threshold;
        if (charged_small) {
            if (self.recordControlFlood()) {
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
        }
        var conn_overflow = false;
        var overflow_sid: ?u31 = null;
        var updated_window = false;
        var ignored_closed = false;
        {
            self.streams_mu.lockUncancelable(self.io);
            defer self.streams_mu.unlock(self.io);
            var overflow_st: ?*Stream = null;
            {
                self.send_mu.lockUncancelable(self.io);
                defer self.send_mu.unlock(self.io);
                if (sid == 0) {
                    if (self.conn_send_window + incr > 0x7fff_ffff) {
                        conn_overflow = true;
                    } else {
                        self.conn_send_window += incr;
                        updated_window = true;
                        if (self.conn_send_window > 0) {
                            self.send_cond.broadcast(self.io);
                            self.sched.wakeNext(self.io, self.conn_send_window);
                        }
                    }
                } else if (self.streams.get(sid)) |st| {
                    if (!st.aborted.load(.acquire) and !st.local_closed.load(.acquire)) {
                        if (st.send_window + incr > 0x7fff_ffff) {
                            // Stream overflow: close the stream locally and
                            // reset just that stream (RFC 7540 §6.9.1). Defer
                            // the RST_STREAM write until the locks drop.
                            st.send_window = 0;
                            st.aborted.store(true, .release);
                            overflow_st = st;
                            overflow_sid = sid;
                            self.wakeStreamSenderLocked(st);
                        } else {
                            st.send_window += incr;
                            st.unreplenished_tx = @max(0, st.unreplenished_tx - incr);
                            updated_window = true;
                            if (st.send_window > 0) st.send_cond.broadcast(self.io);
                        }
                    } else if (!charged_small) {
                        if (st.unreplenished_tx >= incr) {
                            st.unreplenished_tx -= incr;
                        } else if (!st.resize_wu_excused.swap(true, .acq_rel)) {
                            // Leave unreplenished_tx intact for trailing DATA replenishments.
                        } else {
                            st.unreplenished_tx = 0;
                            ignored_closed = true;
                        }
                    } else {
                        ignored_closed = true;
                    }
                } else if (!charged_small) {
                    if (self.closed_wu_credit >= incr) {
                        self.closed_wu_credit -= incr;
                    } else if (!self.tryConsumeClosedWuToken()) {
                        self.closed_wu_credit = 0;
                        ignored_closed = true;
                    }
                } else {
                    ignored_closed = true;
                }
            }
            if (overflow_st) |st| {
                st.recv_mu.lockUncancelable(self.io);
                if (st.reset == null) st.reset = @backingInt(p2.ErrorCode.flow_control_error);
                st.recv_cond.broadcast(self.io);
                st.recv_mu.unlock(self.io);
                self.noteEnd(st, true, true);
            }
        }
        if (conn_overflow) {
            self.sendGoaway(.flow_control_error);
            return error.FlowControlError;
        }
        if (updated_window) {
            self.noteSubstantiveRx();
        } else if (ignored_closed and !charged_small) {
            if (self.recordControlFlood()) {
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
        }
        // Send the reset outside streams_mu/send_mu: writeFrame takes write_mu,
        // and openStream takes write_mu -> streams_mu, so holding streams_mu
        // across write_mu here would be a lock-order inversion (deadlock).
        if (overflow_sid) |osid| {
            var p: [4]u8 = undefined;
            std.mem.writeInt(u32, &p, @backingInt(p2.ErrorCode.flow_control_error), .big);
            self.writeFrame(.rst_stream, 0, osid, &p) catch {};
            if (self.recordControlFlood()) {
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
        }
    }

    fn applyPeerSettings(self: *Client, payload: []const u8) !?HtsUpdate {
        var i: usize = 0;
        var min_hts: ?u32 = null;
        var last_hts: ?u32 = null;
        var hts_reduced = false;
        var max_iw: ?u32 = null;
        var last_iw: ?u32 = null;
        var last_mcs: ?u32 = null;
        var last_mfs: ?u32 = null;
        var last_mhls: ?u32 = null;
        var cur_ecp = self.peer_enable_connect_protocol.load(.acquire);
        var cur_nrp = self.peer_no_rfc7540_priorities.load(.acquire);
        while (i + 6 <= payload.len) : (i += 6) {
            const id = std.mem.readInt(u16, payload[i..][0..2], .big);
            const val = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
            switch (id) {
                p2.set_header_table_size => {
                    if (last_hts) |prev| {
                        if (val < prev) hts_reduced = true;
                    }
                    min_hts = if (min_hts) |m| @min(m, val) else val;
                    last_hts = val;
                },
                p2.set_max_frame_size => {
                    if (val < 16384 or val > 16777215) {
                        self.sendGoaway(.protocol_error);
                        return error.ProtocolError;
                    }
                    last_mfs = val;
                },
                p2.set_initial_window_size => {
                    // RFC 9113 §6.5 / §6.9.2: coalesce repeated entries per frame
                    // while tracking `max_iw` to catch intermediate wire-order overflows.
                    if (val > 0x7fff_ffff) {
                        self.sendGoaway(.flow_control_error);
                        return error.FlowControlError;
                    }
                    max_iw = if (max_iw) |m| @max(m, val) else val;
                    last_iw = val;
                },
                p2.set_max_concurrent_streams => {
                    last_mcs = val;
                },
                p2.set_max_header_list_size => {
                    last_mhls = val;
                },
                p2.set_enable_push => {
                    if (val != 0) {
                        self.sendGoaway(.protocol_error);
                        return error.ProtocolError;
                    }
                },
                p2.set_enable_connect_protocol => {
                    // RFC 8441 §3: must be 0 or 1, and MUST NOT transition from 1 back to 0.
                    if (val > 1 or (val == 0 and cur_ecp)) {
                        self.sendGoaway(.protocol_error);
                        return error.ProtocolError;
                    }
                    cur_ecp = (val == 1);
                },
                p2.set_no_rfc7540_priorities => {
                    // RFC 9218 §5.1: must be 0 or 1, and MUST NOT transition from 1 back to 0.
                    if (val > 1 or (val == 0 and cur_nrp)) {
                        self.sendGoaway(.protocol_error);
                        return error.ProtocolError;
                    }
                    cur_nrp = (val == 1);
                },
                else => {},
            }
        }
        if (last_iw) |iw| {
            try self.applyInitialWindowCoalesced(max_iw.?, iw);
        }
        if (last_mcs) |mcs| {
            self.admit_mu.lockUncancelable(self.io);
            const prev_mcs = self.peer_max_streams;
            self.peer_max_streams = mcs;
            self.peer_max_streams_snap.store(mcs, .release);
            if (mcs > prev_mcs) self.admit_cond.broadcast(self.io);
            self.admit_mu.unlock(self.io);
        }
        if (last_mhls) |mhls| {
            self.peer_max_header_list.store(mhls, .release);
        }
        self.peer_enable_connect_protocol.store(cur_ecp, .release);
        self.peer_no_rfc7540_priorities.store(cur_nrp, .release);
        if (last_mfs) |mfs| {
            self.peer_max_frame.store(mfs, .release);
        }
        if (min_hts) |m| {
            self.peer_header_table_size = last_hts.?;
            return .{ .min = m, .last = last_hts.?, .reduced = hts_reduced };
        }
        return null;
    }

    fn applyInitialWindow(self: *Client, new_iw: u32) !void {
        return self.applyInitialWindowCoalesced(new_iw, new_iw);
    }

    fn applyInitialWindowCoalesced(self: *Client, max_iw: u32, new_iw: u32) !void {
        var overflow = false;
        {
            self.streams_mu.lockUncancelable(self.io);
            defer self.streams_mu.unlock(self.io);
            self.send_mu.lockUncancelable(self.io);
            defer self.send_mu.unlock(self.io);
            const old_iw = self.peer_initial_window.load(.acquire);
            const max_delta: i64 = @as(i64, max_iw) - @as(i64, old_iw);
            const delta: i64 = @as(i64, new_iw) - @as(i64, old_iw);
            self.peer_initial_window.store(new_iw, .release);
            if (delta != 0 or max_delta > 0) {
                if (delta < 0) {
                    _ = self.peer_iw_reduce_gen.fetchAdd(1, .acq_rel);
                }
                var it = self.streams.valueIterator();
                while (it.next()) |s| {
                    if (s.*.aborted.load(.acquire) or s.*.local_closed.load(.acquire)) continue;
                    if (max_delta > 0 and s.*.send_window + max_delta > 0x7fff_ffff) overflow = true;
                    s.*.send_window += delta;
                    if (s.*.send_window > 0x7fff_ffff) overflow = true;
                    if (delta > 0 and s.*.send_window > 0) s.*.send_cond.broadcast(self.io);
                }
            }
        }
        // GOAWAY only after locks drop to respect `fw.mu -> streams_mu`.
        if (overflow) {
            self.sendGoaway(.flow_control_error);
            return error.FlowControlError;
        }
    }

    fn readContinuations(self: *Client, sid: u31, block: *std.ArrayList(u8)) !void {
        var frames: usize = 0;
        const block_start_ns: i96 = Io.Timestamp.now(self.io, .awake).nanoseconds;
        while (true) {
            var hb: [9]u8 = undefined;
            try self.readBytesBoundedSince(&hb, block_start_ns);
            const cf = p2.parseHeader(&hb);
            if (cf.ftype != .continuation or cf.sid != sid) {
                // A header block must not be interleaved with any other frame
                // (RFC 9113 §6.10) — a connection error, so say so on the wire
                // rather than just dropping the connection.
                self.sendGoaway(.protocol_error);
                return error.ProtocolError;
            }
            if (cf.length > self.maxRecvFrame()) {
                self.sendGoaway(.frame_size_error);
                return error.FrameSizeError;
            }
            const max_block = self.maxHeaderBlockBytes();
            const max_cont = p2.effectiveMaxContinuationFrames(max_block, self.maxRecvFrame());
            frames += 1;
            if (frames > max_cont) {
                // Zero-length CONTINUATIONs never grow `block`, so the byte cap
                // below cannot stop an endless stream of them; cap the count.
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
            if (cf.length > max_block -| block.items.len) {
                self.sendGoaway(.enhance_your_calm);
                return error.ProtocolError;
            }
            if (cf.length > 0) {
                self.flood.resetEmptyData();
                try block.ensureUnusedCapacity(self.gpa, cf.length);
                const prev_len = block.items.len;
                const dst = block.addManyAsSliceAssumeCapacity(cf.length);
                self.readBytesBoundedSince(dst, block_start_ns) catch |err| {
                    block.items.len = prev_len;
                    return err;
                };
            } else if (cf.flags & p2.flag_end_headers == 0) {
                if (self.recordEmptyDataFlood()) {
                    self.sendGoaway(.enhance_your_calm);
                    return error.ProtocolError;
                }
            }
            if (cf.flags & p2.flag_end_headers != 0) break;
        }
    }

    /// Background keepalive & teardown watcher raced alongside an in-flight
    /// `readVec` in `waitReadChunk`. Handles `setKeepalive()` reconfigurations
    /// and sends keepalive PING frames internally **without** returning and
    /// **without** cancelling the live `readVec` (protecting TLS record framing,
    /// #40). Only returns `.dead` once the connection is dead (`deinit`, `kill`,
    /// or keepalive timeout expiry), or `.canceled` when `readVec` completes.
    fn keepaliveAndStopWaiter(self: *Client, mid_frame: bool, initial_start_ns: i96, hard_deadline_ns: ?i96) ReaderWake {
        var mid_start_ns = initial_start_ns;
        var prev_ka_time: u64 = self.keepalive_time_ms.load(.acquire);
        while (true) {
            self.io.checkCancel() catch return .canceled;
            var should_send_ping = false;
            var should_kill = false;
            {
                self.wake_mu.lockUncancelable(self.io);
                defer self.wake_mu.unlock(self.io);
                if (self.dead.load(.acquire)) return .dead;

                const seen_gen = self.ka_gen;
                const ka_time = self.keepalive_time_ms.load(.acquire);
                const ka_to = self.keepalive_timeout_ms.load(.acquire);

                var earliest_dl: ?i96 = hard_deadline_ns;
                if (mid_frame and self.cfg.frame_read_timeout_ms > 0) {
                    const fdl = mid_start_ns + @as(i96, self.cfg.frame_read_timeout_ms) * std.time.ns_per_ms;
                    earliest_dl = if (earliest_dl) |e| @min(e, fdl) else fdl;
                }

                if (ka_time == 0) {
                    prev_ka_time = 0;
                    self.ping_outstanding.store(false, .release);
                    if (earliest_dl) |dl| {
                        const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
                        if (now_ns < dl) {
                            self.wake_cond.waitTimeout(self.io, &self.wake_mu, .{
                                .duration = .{ .raw = .{ .nanoseconds = dl - now_ns }, .clock = .awake },
                            }) catch |err| switch (err) {
                                error.Timeout => continue,
                                error.Canceled => return .canceled,
                            };
                            if (self.dead.load(.acquire)) return .dead;
                            continue;
                        }
                        self.io.checkCancel() catch return .canceled;
                        should_kill = true;
                    } else {
                        while (!self.dead.load(.acquire) and self.ka_gen == seen_gen) {
                            self.wake_cond.wait(self.io, &self.wake_mu) catch return .canceled;
                        }
                        if (self.dead.load(.acquire)) return .dead;
                        continue;
                    }
                } else {
                    const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
                    if (prev_ka_time == 0) {
                        mid_start_ns = now_ns;
                        self.last_rx_ns.store(clampAwakeNs64(now_ns), .release);
                    }
                    prev_ka_time = ka_time;

                    const stall_ms = if (ka_to != 0) ka_to else ka_time;
                    const ping_out = self.ping_outstanding.load(.acquire);
                    const waiting_reply = mid_frame or ping_out;
                    const target_ms: u64 = if (waiting_reply) stall_ms else ka_time;
                    const anchor_ns: i96 = if (mid_frame) blk: {
                        const en = self.ka_enabled_ns.load(.acquire);
                        break :blk if (en > 0) @max(mid_start_ns, @as(i96, en)) else mid_start_ns;
                    } else if (ping_out) blk: {
                        const ps = self.ping_sent_ns.load(.acquire);
                        break :blk if (ps > 0) @as(i96, ps) else mid_start_ns;
                    } else blk: {
                        const rx = self.last_rx_ns.load(.acquire);
                        break :blk if (rx > 0) @as(i96, rx) else mid_start_ns;
                    };
                    const ka_dl = anchor_ns + @as(i96, target_ms) * std.time.ns_per_ms;
                    earliest_dl = if (earliest_dl) |e| @min(e, ka_dl) else ka_dl;

                    if (now_ns < earliest_dl.?) {
                        self.wake_cond.waitTimeout(self.io, &self.wake_mu, .{
                            .duration = .{ .raw = .{ .nanoseconds = earliest_dl.? - now_ns }, .clock = .awake },
                        }) catch |err| switch (err) {
                            error.Timeout => continue,
                            error.Canceled => return .canceled,
                        };
                        if (self.dead.load(.acquire)) return .dead;
                        if (self.ka_gen != seen_gen and !mid_frame and !self.ping_outstanding.load(.acquire)) {
                            self.last_rx_ns.store(clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds), .release);
                        }
                        continue;
                    }

                    self.io.checkCancel() catch return .canceled;
                    if (waiting_reply) {
                        should_kill = true;
                    } else {
                        self.ping_sent_ns.store(clampAwakeNs64(now_ns), .release);
                        self.ping_outstanding.store(true, .release);
                        _ = self.unacked_ka_pings.fetchAdd(1, .acq_rel);
                        should_send_ping = true;
                    }
                }
            }

            if (should_kill) {
                self.io.checkCancel() catch return .canceled;
                self.kill();
                return .dead;
            }
            if (should_send_ping) {
                if (self.dead.load(.acquire)) return .dead;
                self.io.checkCancel() catch {
                    self.ping_outstanding.store(false, .release);
                    _ = self.decrementUnackedKaPings();
                    return .canceled;
                };
                if (self.keepalive_time_ms.load(.acquire) == 0) {
                    self.ping_outstanding.store(false, .release);
                    _ = self.decrementUnackedKaPings();
                    continue;
                }
                self.writeFrame(.ping, 0, 0, &keepalive_ping_payload) catch {
                    self.kill();
                    return .dead;
                };
                self.ping_sent_ns.store(clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds), .release);
            }
        }
    }

    fn readBytesBoundedSince(self: *Client, dst: []u8, deadline_start_ns: i96) !void {
        var got: usize = 0;
        while (got < dst.len) {
            const avail = self.r.buffered();
            if (avail.len > 0) {
                const take = @min(avail.len, dst.len - got);
                @memcpy(dst[got..][0..take], avail[0..take]);
                self.r.toss(take);
                got += take;
                continue;
            }
            if (self.dead.load(.acquire)) return error.ConnectionClosed;
            const n = try self.waitReadChunkEx(dst[got..], true, deadline_start_ns, null);
            if (n == 0) return error.EndOfStream;
            got += n;
        }
    }

    fn readBytesProgressBounded(self: *Client, dst: []u8) !void {
        if (self.r.bufferedLen() >= dst.len) {
            return self.r.readSliceAll(dst);
        }
        var got: usize = 0;
        const start_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
        var last_progress_ns: i96 = start_ns;
        const base_ms = self.cfg.frame_read_timeout_ms;
        while (got < dst.len) {
            const extra_ms: u64 = (@as(u64, got) / p2.our_max_frame_size) *| 250;
            const cur_total_ms = @min(base_ms +| extra_ms, @as(u64, std.math.maxInt(i64)));
            const cur_dl_ns: ?i96 = if (base_ms > 0) start_ns + @as(i96, cur_total_ms) * std.time.ns_per_ms else null;
            const avail = self.r.buffered();
            if (avail.len > 0) {
                const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
                if (cur_dl_ns) |dl| {
                    if (now_ns >= dl) return error.ConnectionClosed;
                }
                const take = @min(avail.len, dst.len - got);
                @memcpy(dst[got..][0..take], avail[0..take]);
                self.r.toss(take);
                got += take;
                last_progress_ns = now_ns;
                continue;
            }
            if (self.dead.load(.acquire)) return error.ConnectionClosed;
            const n = try self.waitReadChunkEx(dst[got..], true, last_progress_ns, cur_dl_ns);
            if (n == 0) return error.EndOfStream;
            got += n;
            last_progress_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
            if (cur_dl_ns) |dl| {
                if (last_progress_ns >= dl) return error.ConnectionClosed;
            }
        }
    }

    fn readFrameHeader(self: *Client, hb: *[9]u8) !void {
        if (self.r.bufferedLen() >= hb.len) {
            return self.r.readSliceAll(hb);
        }
        var got: usize = 0;
        var mid_start_ns: i96 = Io.Timestamp.now(self.io, .awake).nanoseconds;
        while (got < hb.len) {
            const avail = self.r.buffered();
            if (avail.len > 0) {
                if (got == 0) mid_start_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
                const take = @min(avail.len, hb.len - got);
                @memcpy(hb[got..][0..take], avail[0..take]);
                self.r.toss(take);
                got += take;
                continue;
            }
            if (self.dead.load(.acquire)) return error.ConnectionClosed;
            const n = try self.waitReadChunkEx(hb[got..], got > 0, mid_start_ns, null);
            if (n == 0) return error.EndOfStream;
            if (got == 0) mid_start_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
            got += n;
        }
    }

    fn readChunkThunk(self: *Client, dst: []u8) anyerror!usize {
        return p2.readSome(self.r, dst);
    }

    fn waitReadChunkTransport(
        self: *Client,
        rd: ReadDeadline,
        dst: []u8,
        mid_frame: bool,
        initial_start_ns: i96,
        hard_deadline_ns: ?i96,
    ) !usize {
        const slice_ns = rd.effectivePollSliceNs();
        var mid_start_ns = initial_start_ns;
        var prev_ka_time: u64 = self.keepalive_time_ms.load(.acquire);
        defer rd.setDeadlineNs(0);
        while (true) {
            try self.io.checkCancel();
            if (self.dead.load(.acquire)) return error.ConnectionClosed;
            const avail = self.r.buffered();
            if (avail.len > 0) {
                const take = @min(avail.len, dst.len);
                @memcpy(dst[0..take], avail[0..take]);
                self.r.toss(take);
                return take;
            }

            const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
            var earliest_dl: ?i96 = hard_deadline_ns;
            if (mid_frame and self.cfg.frame_read_timeout_ms > 0) {
                const fdl = mid_start_ns + @as(i96, self.cfg.frame_read_timeout_ms) * std.time.ns_per_ms;
                earliest_dl = if (earliest_dl) |e| @min(e, fdl) else fdl;
            }

            var should_send_ping = false;
            var ping_dl_ns: ?i96 = null;
            const ka_time = self.keepalive_time_ms.load(.acquire);
            const ka_to = self.keepalive_timeout_ms.load(.acquire);
            if (ka_time == 0) {
                prev_ka_time = 0;
                self.ping_outstanding.store(false, .release);
            } else {
                if (prev_ka_time == 0) {
                    mid_start_ns = now_ns;
                    self.last_rx_ns.store(clampAwakeNs64(now_ns), .release);
                }
                prev_ka_time = ka_time;
                const stall_ms = if (ka_to != 0) ka_to else ka_time;
                const ping_out = self.ping_outstanding.load(.acquire);
                if (mid_frame or ping_out) {
                    const anchor_ns: i96 = if (mid_frame) blk: {
                        const en = self.ka_enabled_ns.load(.acquire);
                        break :blk if (en > 0) @max(mid_start_ns, @as(i96, en)) else mid_start_ns;
                    } else blk: {
                        const ps = self.ping_sent_ns.load(.acquire);
                        break :blk if (ps > 0) @as(i96, ps) else mid_start_ns;
                    };
                    const kdl = anchor_ns + @as(i96, stall_ms) * std.time.ns_per_ms;
                    earliest_dl = if (earliest_dl) |e| @min(e, kdl) else kdl;
                } else {
                    const rx = self.last_rx_ns.load(.acquire);
                    const anchor_ns: i96 = if (rx > 0) @as(i96, rx) else mid_start_ns;
                    const pdl = anchor_ns + @as(i96, ka_time) * std.time.ns_per_ms;
                    if (now_ns >= pdl) {
                        self.ping_sent_ns.store(clampAwakeNs64(now_ns), .release);
                        self.ping_outstanding.store(true, .release);
                        _ = self.unacked_ka_pings.fetchAdd(1, .acq_rel);
                        should_send_ping = true;
                    } else {
                        ping_dl_ns = pdl;
                    }
                }
            }

            if (earliest_dl) |dl| {
                if (now_ns >= dl) return error.ConnectionClosed;
            }
            if (should_send_ping) {
                if (self.keepalive_time_ms.load(.acquire) == 0) {
                    self.ping_outstanding.store(false, .release);
                    _ = self.decrementUnackedKaPings();
                    continue;
                }
                try self.writeFrame(.ping, 0, 0, &keepalive_ping_payload);
                self.ping_sent_ns.store(clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds), .release);
                continue;
            }

            var wait_ns_opt: ?i96 = slice_ns;
            if (earliest_dl) |dl| {
                const rem = dl - now_ns;
                wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem) else rem;
            }
            if (ping_dl_ns) |pdl| {
                const rem = pdl - now_ns;
                wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem) else rem;
            }
            if (wait_ns_opt) |wait_ns| {
                if (wait_ns <= 0) continue;
                _ = rd.take_timeout(rd.ctx);
                rd.setDeadlineNs(@intCast(@min(wait_ns, @as(i96, std.math.maxInt(u64)))));
            } else {
                _ = rd.take_timeout(rd.ctx);
                rd.setDeadlineNs(0);
            }
            const n = p2.readSome(self.r, dst) catch |err| {
                if (err == error.ReadFailed and rd.take_timeout(rd.ctx)) continue;
                return err;
            };
            return n;
        }
    }

    fn waitReadChunk(self: *Client, dst: []u8, mid_frame: bool, wait_start_ns: i96) !usize {
        return self.waitReadChunkEx(dst, mid_frame, wait_start_ns, null);
    }

    fn checkWaitReadDeadlineInline(self: *Client, mid_frame: bool, wait_start_ns: i96, hard_deadline_ns: ?i96) !void {
        if (self.dead.load(.acquire)) return error.ConnectionClosed;
        const now_ns = Io.Timestamp.now(self.io, .awake).nanoseconds;
        var earliest_dl: ?i96 = hard_deadline_ns;
        if (mid_frame and self.cfg.frame_read_timeout_ms > 0) {
            const fdl = wait_start_ns + @as(i96, self.cfg.frame_read_timeout_ms) * std.time.ns_per_ms;
            earliest_dl = if (earliest_dl) |e| @min(e, fdl) else fdl;
        }
        const ka_time = self.keepalive_time_ms.load(.acquire);
        if (ka_time > 0) {
            const ka_to = self.keepalive_timeout_ms.load(.acquire);
            const stall_ms = if (ka_to != 0) ka_to else ka_time;
            const ping_out = self.ping_outstanding.load(.acquire);
            if (mid_frame or ping_out) {
                const anchor_ns: i96 = if (mid_frame) blk: {
                    const en = self.ka_enabled_ns.load(.acquire);
                    break :blk if (en > 0) @max(wait_start_ns, @as(i96, en)) else wait_start_ns;
                } else blk: {
                    const ps = self.ping_sent_ns.load(.acquire);
                    break :blk if (ps > 0) @as(i96, ps) else wait_start_ns;
                };
                const kdl = anchor_ns + @as(i96, stall_ms) * std.time.ns_per_ms;
                earliest_dl = if (earliest_dl) |e| @min(e, kdl) else kdl;
            }
        }
        if (earliest_dl) |dl| {
            if (now_ns >= dl) {
                self.kill();
                return error.ConnectionClosed;
            }
        }
    }

    fn requiresTimedReadSelect(self: *const Client, hard_deadline_ns: ?i96) bool {
        return !p2.isThreadedIo(self.io) or
            hard_deadline_ns != null or
            self.cfg.frame_read_timeout_ms > 0 or
            self.keepalive_time_ms.load(.acquire) > 0;
    }

    fn waitReadChunkEx(self: *Client, dst: []u8, mid_frame: bool, wait_start_ns: i96, hard_deadline_ns: ?i96) !usize {
        if (self.cfg.read_deadline) |rd| {
            return self.waitReadChunkTransport(rd, dst, mid_frame, wait_start_ns, hard_deadline_ns);
        }
        var buf: [2]ReadChunkOp = undefined;
        var sel = Io.Select(ReadChunkOp).init(self.io, &buf);
        errdefer while (sel.cancel()) |_| {};
        sel.concurrent(.wake, keepaliveAndStopWaiter, .{ self, mid_frame, wait_start_ns, hard_deadline_ns }) catch |err| {
            try self.checkWaitReadDeadlineInline(mid_frame, wait_start_ns, hard_deadline_ns);
            if (self.requiresTimedReadSelect(hard_deadline_ns)) {
                self.kill();
                return err;
            }
            return p2.readSome(self.r, dst);
        };
        sel.concurrent(.work, readChunkThunk, .{ self, dst }) catch |err| {
            var wake_opt: ?ReaderWake = null;
            while (sel.cancel()) |leftover| switch (leftover) {
                .wake => |w| wake_opt = w,
                .work => {},
            };
            if (wake_opt == .dead) return error.ConnectionClosed;
            try self.checkWaitReadDeadlineInline(mid_frame, wait_start_ns, hard_deadline_ns);
            if (self.requiresTimedReadSelect(hard_deadline_ns)) {
                self.kill();
                return err;
            }
            return p2.readSome(self.r, dst);
        };
        const first = try sel.await();
        var got_n: ?usize = switch (first) {
            .work => |r| if (r) |n| n else |_| null,
            .wake => null,
        };
        var work_err: ?anyerror = switch (first) {
            .work => |r| if (r) |_| null else |e| e,
            .wake => null,
        };
        var wake_res: ?ReaderWake = switch (first) {
            .wake => |w| w,
            .work => null,
        };
        while (sel.cancel()) |leftover| switch (leftover) {
            .work => |r| if (r) |n| {
                got_n = n;
            } else |e| {
                if (work_err == null) work_err = e;
            },
            .wake => |w| {
                wake_res = w;
            },
        };
        if (got_n) |n| return n;
        if (first == .work) return work_err orelse error.Canceled;
        if (work_err) |e| if (e == error.EndOfStream) return error.EndOfStream;
        if (wake_res == .dead) return error.ConnectionClosed;
        return work_err orelse error.Canceled;
    }
};

fn computeRequestHeaderListSize(head: RequestHead, is_plain_connect: bool, emit_prio: ?[]const u8) u64 {
    var total: u64 = 7 +| @as(u64, head.method.len) +| 32;
    if (head.protocol) |pr| total +|= 9 +| @as(u64, pr.len) +| 32;
    if (!is_plain_connect) {
        total +|= 7 +| @as(u64, head.scheme.len) +| 32;
        total +|= 5 +| @as(u64, head.path.len) +| 32;
    }
    if (head.authority.len > 0) total +|= 10 +| @as(u64, head.authority.len) +| 32;
    for (head.headers) |h| {
        if (p2.isConnectionSpecificHeader(h.name)) continue;
        if (std.ascii.eqlIgnoreCase(h.name, "te")) {
            const trimmed = std.mem.trim(u8, h.value, " \t");
            if (!std.ascii.eqlIgnoreCase(trimmed, "trailers")) continue;
            total +|= 2 + 8 + 32;
            continue;
        }
        total +|= @as(u64, h.name.len) +| @as(u64, h.value.len) +| 32;
    }
    if (emit_prio) |ps| total +|= 8 +| @as(u64, ps.len) +| 32;
    return total;
}

const ValidateHeadersResult = enum { ok, protocol_error, enhance_your_calm };

/// RFC 9113 §8.1 / §8.1.1 / §8.2 / §8.3.2 response HEADERS & trailers validator.
fn validateStreamHeaders(s: *Stream, hs: []const Header, end_stream: bool) ValidateHeadersResult {
    switch (s.resp_phase) {
        .expect_headers => {
            var saw_regular = false;
            var status_val: ?u16 = null;
            var cl: ?u64 = null;
            for (hs) |h| {
                if (h.name.len == 0 or !p2.isValidFieldValue(h.value)) return .protocol_error;
                if (h.name[0] == ':') {
                    if (saw_regular) return .protocol_error;
                    if (!std.mem.eql(u8, h.name, ":status")) return .protocol_error;
                    if (status_val != null or h.value.len != 3) return .protocol_error;
                    if (!std.ascii.isDigit(h.value[0]) or !std.ascii.isDigit(h.value[1]) or !std.ascii.isDigit(h.value[2])) return .protocol_error;
                    const code = std.fmt.parseInt(u16, h.value, 10) catch return .protocol_error;
                    if (code < 100 or code > 599 or code == 101) return .protocol_error;
                    status_val = code;
                    continue;
                }
                saw_regular = true;
                if (!p2.isValidFieldName(h.name)) return .protocol_error;
                if (p2.isConnectionSpecificHeader(h.name)) return .protocol_error;
                // RFC 9113 §8.2.2: `te` is only permitted in HTTP/2 requests.
                if (std.mem.eql(u8, h.name, "te")) return .protocol_error;
                if (std.mem.eql(u8, h.name, "content-length")) {
                    const parsed = p2.parseContentLength(h.value) orelse return .protocol_error;
                    if (cl) |first| {
                        if (first != parsed) return .protocol_error;
                    } else {
                        cl = parsed;
                    }
                }
            }
            const status = status_val orelse return .protocol_error;
            if (status < 200) {
                // RFC 9110 §8.6: 1xx informational responses cannot end the stream
                // and MUST NOT carry a Content-Length header.
                if (end_stream or cl != null) return .protocol_error;
                if (s.informational_count >= Stream.max_informational_headers_per_stream) return .enhance_your_calm;
                s.informational_count += 1;
                return .ok;
            }
            // RFC 9113 §8.1.1 / RFC 9110 §8.6: 2xx responses to `CONNECT` MUST NOT
            // carry `Content-Length`; 204, 304, and responses to HEAD MAY carry a
            // non-zero content-length header even though no DATA payload follows.
            if (s.is_connect_request and status >= 200 and status < 300) {
                if (cl != null) return .protocol_error;
                s.resp_content_length = null;
                s.resp_phase = if (s.is_plain_connect) .tunnel_data_only else .expect_body_or_trailers;
                return .ok;
            } else if (s.is_head_request or status == 204 or status == 304) {
                s.resp_content_length = 0;
            } else {
                if (end_stream and cl != null and cl.? != 0) return .protocol_error;
                s.resp_content_length = cl;
            }
            s.resp_phase = .expect_body_or_trailers;
            return .ok;
        },
        .tunnel_data_only => return .protocol_error,
        .expect_body_or_trailers => {
            if (!end_stream) return .protocol_error;
            for (hs) |h| {
                // RFC 9113 §8.2.2: connection-specific headers and `te` are forbidden in trailers.
                if (!p2.isValidFieldName(h.name) or !p2.isValidFieldValue(h.value) or
                    p2.isConnectionSpecificHeader(h.name) or std.mem.eql(u8, h.name, "te"))
                {
                    return .protocol_error;
                }
            }
            if (s.resp_content_length) |cl| {
                if (s.rx_body_bytes != cl) return .protocol_error;
            }
            return .ok;
        },
    }
}

/// Strips a DATA frame's PADDED prefix/suffix (RFC 7540 §6.1). Returns null if
/// the pad-length octet is missing or exceeds the remaining payload — a
/// connection PROTOCOL_ERROR — so the caller can tear down instead of
/// delivering a corrupt body.
fn stripDataPadding(fh: p2.ParsedHeader, payload: []const u8) ?[]const u8 {
    if (fh.flags & p2.flag_padded == 0) return payload;
    if (payload.len == 0) return null; // PADDED set but no pad-length octet
    const pad = payload[0];
    const rest = payload[1..];
    if (pad > rest.len) return null; // padding longer than what remains
    return rest[0 .. rest.len - pad];
}

/// Strips a HEADERS frame's PADDED/PRIORITY prefixes (RFC 9113 §6.2). Returns
/// null when a prefix does not fit the payload — a connection PROTOCOL_ERROR —
/// so the caller tears down instead of decoding what is left.
///
/// Trimming silently and decoding the remainder anyway is the same desync the
/// server side had: HPACK's dynamic table is connection-wide state, so one
/// mis-framed block leaves our table out of step with the peer's and every
/// later indexed reference resolves to the wrong field, with no error anywhere.
fn stripHeaderPadding(fh: p2.ParsedHeader, payload: []const u8) ?[]const u8 {
    var frag = payload;
    if (fh.flags & p2.flag_padded != 0) {
        if (frag.len == 0) return null; // PADDED set but no pad-length octet
        const pad = frag[0];
        frag = frag[1..];
        if (pad > frag.len) return null; // padding longer than what remains
        frag = frag[0 .. frag.len - pad];
    }
    if (fh.flags & p2.flag_priority != 0) {
        if (frag.len < 5) return null; // PRIORITY set but no room for its fields
        frag = frag[5..];
    }
    return frag;
}

// --- tests ---

const testing = std.testing;
const net = std.Io.net;

/// Accepts one connection, drains whatever the client sends, and never replies —
/// so a client with keepalive must eventually declare the peer dead.
const SilentServer = struct {
    io: Io,
    srv: *net.Server,
    stop: std.atomic.Value(bool) = .init(false),

    fn run(self: *SilentServer) void {
        var stream = self.srv.accept(self.io) catch return;
        defer stream.close(self.io);
        var rbuf: [4096]u8 = undefined;
        var sr = stream.reader(self.io, &rbuf);
        while (!self.stop.load(.acquire)) {
            var tmp: [1024]u8 = undefined;
            _ = sr.interface.readSliceShort(&tmp) catch return;
        }
    }
};

const OpenCtx = struct {
    client: *Client,
    ok: bool = false,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
};
fn openThread(ctx: *OpenCtx) void {
    if (ctx.client.openStream(.{ .path = "/2" }, true)) |_| {
        ctx.ok = true;
    } else |e| {
        ctx.err = e;
    }
    ctx.done.store(true, .release);
}

const ReaderCtx = struct {
    s: *Stream,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
};
fn blockedReader(ctx: *ReaderCtx) void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    if (ctx.s.readEvent(arena.allocator())) |_| {} else |e| {
        ctx.err = e;
    }
    ctx.done.store(true, .release);
}

const SenderCtx = struct {
    s: *Stream,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
};
fn blockedSender(ctx: *SenderCtx) void {
    const payload = @as([200]u8, @splat('x'));
    if (ctx.s.send(&payload, false)) |_| {} else |e| {
        ctx.err = e;
    }
    ctx.done.store(true, .release);
}

const CtFrame = struct {
    hdr: p2.ParsedHeader,
    payload: []u8,
    fn deinit(self: *CtFrame, a: std.mem.Allocator) void {
        a.free(self.payload);
    }
};
fn ctRead(a: std.mem.Allocator, r: *Io.Reader) !CtFrame {
    var hb: [9]u8 = undefined;
    try r.readSliceAll(&hb);
    const hdr = p2.parseHeader(&hb);
    const payload = try a.alloc(u8, hdr.length);
    errdefer a.free(payload);
    if (payload.len > 0) try r.readSliceAll(payload);
    return .{ .hdr = hdr, .payload = payload };
}
/// Reads frames until a GOAWAY, returns its error code (payload[4..8]).
fn ctReadGoawayCode(a: std.mem.Allocator, r: *Io.Reader) !u32 {
    while (true) {
        var f = try ctRead(a, r);
        defer f.deinit(a);
        if (f.hdr.ftype == .goaway) return std.mem.readInt(u32, f.payload[0..][4..8], .big);
    }
}
fn ctWrite(w: *Io.Writer, ftype: p2.FrameType, flags: u8, sid: u31, payload: []const u8) !void {
    var hb: [9]u8 = undefined;
    p2.putHeader(&hb, payload.len, ftype, flags, sid);
    try w.writeAll(&hb);
    if (payload.len > 0) try w.writeAll(payload);
    try w.flush();
}
/// Writes only a 9-byte frame header declaring `length` (no payload) — used to
/// trigger the client's size check before it allocates/reads the body.
fn ctWriteHeaderOnly(w: *Io.Writer, ftype: p2.FrameType, sid: u31, length: usize) !void {
    var hb: [9]u8 = undefined;
    p2.putHeader(&hb, length, ftype, 0, sid);
    try w.writeAll(&hb);
    try w.flush();
}
// Common setup: loopback client + raw "server" side; consumes the client's
// preface+SETTINGS and sends SETTINGS+ack. Returns nothing; caller uses the
// captured streams. (Kept inline in each test for clarity — see below.)

test "deinit waits for an in-flight readEvent before freeing the stream (no UAF)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    // A receive thread blocks in readEvent (the peer sends no stream frames).
    const s = try client.openStream(.{ .path = "/x" }, true);
    var ctx = ReaderCtx{ .s = s };
    const rt = try std.Thread.spawn(.{}, blockedReader, .{&ctx});
    // Let it get inside readEvent (past beginOp) and block on recv_cond.
    Io.sleep(io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .awake) catch {};

    // deinit must wake the blocked reader and wait for it to return before
    // freeing `s`; otherwise the reader touches freed memory. Driven inline
    // (not deferred) so we can join the reader after it returns.
    client.deinit();
    rt.join();

    try testing.expect(ctx.done.load(.acquire));
    try testing.expectEqual(error.ConnectionClosed, ctx.err.?);
}

test "a blocked send() is released with error when the stream is reset" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    // Advertise SETTINGS_INITIAL_WINDOW_SIZE=0, then wait for the client's ack
    // so we know it is applied before we open a stream — the stream is then
    // born with a 0 send window and any send() blocks immediately.
    var iw0: [6]u8 = undefined;
    p2.putSetting(&iw0, p2.set_initial_window_size, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &iw0);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s = try client.openStream(.{ .path = "/x" }, false);

    // A send now blocks on the empty window. Reset the stream; the sender must
    // be released with an error rather than deadlocking forever.
    var ctx = SenderCtx{ .s = s };
    const sender = try std.Thread.spawn(.{}, blockedSender, .{&ctx});
    var rst: [4]u8 = undefined;
    std.mem.writeInt(u32, &rst, @backingInt(p2.ErrorCode.cancel), .big);
    ctWrite(&asw.interface, .rst_stream, 0, 1, &rst) catch {};

    var signaled = false;
    var waited: u64 = 0;
    while (waited < 2000) : (waited += 20) {
        if (ctx.done.load(.acquire)) {
            signaled = true;
            break;
        }
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Cleanup: deinit releases the sender if the reset did not (and, via op
    // draining, only frees the stream once the sender has left send()).
    client.deinit();
    sender.join();

    try testing.expect(signaled); // fails (deadlock) before the fix
    try testing.expectEqual(error.StreamReset, ctx.err.?);
}

test "cancel() wakes a blocked readEvent locally with error.StreamCancelled" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    // A receive thread blocks in readEvent (the peer sends no stream frames).
    const s = try client.openStream(.{ .path = "/x" }, true);
    var ctx = ReaderCtx{ .s = s };
    const rt = try std.Thread.spawn(.{}, blockedReader, .{&ctx});
    Io.sleep(io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .awake) catch {};

    // A cancel() from this thread must wake the blocked reader promptly —
    // sending RST to the peer alone does not (the peer just stops sending).
    try s.cancel();
    var woke = false;
    var waited: u64 = 0;
    while (waited < 2000) : (waited += 20) {
        if (ctx.done.load(.acquire)) {
            woke = true;
            break;
        }
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Cleanup inline: if cancel() failed to wake the reader, deinit does (with
    // error.ConnectionClosed), so join never hangs — the assertion below is
    // what reports the failure.
    client.deinit();
    rt.join();

    try testing.expect(woke); // false before the fix (reader stays blocked)
    try testing.expectEqual(error.StreamCancelled, ctx.err.?);
}

test "cancel() releases a blocked send() with error.StreamReset" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    // Advertise a zero initial send window and wait for the ack, so the stream
    // is born unable to send and the sender blocks immediately.
    var iw0: [6]u8 = undefined;
    p2.putSetting(&iw0, p2.set_initial_window_size, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &iw0);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s = try client.openStream(.{ .path = "/x" }, false);
    var ctx = SenderCtx{ .s = s };
    const sender = try std.Thread.spawn(.{}, blockedSender, .{&ctx});
    Io.sleep(io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .awake) catch {};

    // A local cancel() from this thread must release the blocked sender —
    // not just notify the peer.
    try s.cancel();
    var released = false;
    var waited: u64 = 0;
    while (waited < 2000) : (waited += 20) {
        if (ctx.done.load(.acquire)) {
            released = true;
            break;
        }
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }

    client.deinit();
    sender.join();

    try testing.expect(released); // false before the fix (sender stays blocked)
    try testing.expectEqual(error.StreamReset, ctx.err.?);
}

test "client defers WINDOW_UPDATE until DATA is consumed (backpressure)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    // Pin to the RFC floor so handshake emits no startup stream-0 WINDOW_UPDATE
    // and half-window batching triggers on 32768+ consumed bytes.
    try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
        .connection_window_size = @intCast(p2.default_window),
        .initial_window_size = @intCast(p2.default_window),
    });
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [70000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    const s = try client.openStream(.{ .path = "/x" }, true);

    // Response: HEADERS(:status 200), 3 × 12000 B DATA (36000 B > 32767 half-window
    // threshold), then a PING. The client processes frames in order, so any
    // WINDOW_UPDATE emitted before consumption arrives before the PING ack.
    var henc = std.heap.ArenaAllocator.init(testing.allocator);
    defer henc.deinit();
    var blk: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(henc.allocator(), &blk, 200, &.{});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, blk.items);
    var chunk: [12000]u8 = @splat('h');
    for (0..3) |_| try ctWrite(&asw.interface, .data, 0, 1, &chunk);
    const ping = @as([8]u8, @splat(0));
    try ctWrite(&asw.interface, .ping, 0, 0, &ping);

    // Drain client output up to the PING ack; no WINDOW_UPDATE may appear yet,
    // because we have not consumed the DATA.
    var saw_wu_before_consume = false;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_wu = f.hdr.ftype == .window_update;
        const is_ping_ack = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_wu) saw_wu_before_consume = true;
        if (is_ping_ack) break;
    }
    try testing.expect(!saw_wu_before_consume); // fails before the fix

    // Consume the 3 DATA frames (36000 B); crossing the half-window threshold
    // must emit batched WINDOW_UPDATEs totaling 36000 bytes for both windows.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const e1 = try s.readEvent(arena.allocator());
    try testing.expect(e1 == .headers);
    for (0..3) |_| {
        const e = try s.readEvent(arena.allocator());
        try testing.expectEqual(@as(usize, chunk.len), e.data.payload.len);
    }

    var conn_credited: u32 = 0;
    var stream_credited: u32 = 0;
    while (conn_credited < 36000 or stream_credited < 36000) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update) {
            const incr = std.mem.readInt(u32, f.payload[0..4], .big);
            if (f.hdr.sid == 0) conn_credited += incr else if (f.hdr.sid == 1) stream_credited += incr;
        }
    }
    try testing.expectEqual(@as(u32, 36000), conn_credited);
    try testing.expectEqual(@as(u32, 36000), stream_credited);
}

test "openStream blocks at MAX_CONCURRENT_STREAMS until a slot frees" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    // Advertise MAX_CONCURRENT_STREAMS = 1, then wait for the client's ack so
    // it is applied before we open streams.
    var mcs: [6]u8 = undefined;
    p2.putSetting(&mcs, p2.set_max_concurrent_streams, 1);
    try ctWrite(&asw.interface, .settings, 0, 0, &mcs);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s1 = try client.openStream(.{ .path = "/1" }, true); // fills the one slot

    // A second open must block on admission.
    var ctx = OpenCtx{ .client = &client };
    const opener = try std.Thread.spawn(.{}, openThread, .{&ctx});

    var waited: u64 = 0;
    while (waited < 500) : (waited += 20) {
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expect(!ctx.done.load(.acquire)); // still blocked (fails before the feature)

    // Free the slot: end s1 with a Trailers-Only (END_STREAM) response. Slot is
    // released on arrival, not on consume, so s2 can now be admitted.
    var henc = std.heap.ArenaAllocator.init(testing.allocator);
    defer henc.deinit();
    var blk: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(henc.allocator(), &blk, 200, &.{});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, blk.items);

    var signaled = false;
    waited = 0;
    while (waited < 2000) : (waited += 20) {
        if (ctx.done.load(.acquire)) {
            signaled = true;
            break;
        }
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }
    opener.join();
    try testing.expect(signaled);
    try testing.expect(ctx.ok);
    _ = s1;
}

test "graceful GOAWAY: streams <= last_id survive, higher ones are refused" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    const s1 = try client.openStream(.{ .path = "/a" }, true); // sid 1
    const s3 = try client.openStream(.{ .path = "/b" }, true); // sid 3

    // GOAWAY(last_stream_id = 1, NO_ERROR), then s1's response.
    var ga: [8]u8 = undefined;
    std.mem.writeInt(u32, ga[0..4], 1, .big);
    std.mem.writeInt(u32, ga[4..8], @backingInt(p2.ErrorCode.no_error), .big);
    try ctWrite(&asw.interface, .goaway, 0, 0, &ga);
    var henc = std.heap.ArenaAllocator.init(testing.allocator);
    defer henc.deinit();
    var blk: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(henc.allocator(), &blk, 200, &.{});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, blk.items);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    // s3 (> last_id) is refused: one .goaway event, then the stream ends.
    const e = try s3.readEvent(arena.allocator());
    try testing.expect(e == .goaway);
    try testing.expectError(error.EndOfStream, s3.readEvent(arena.allocator()));

    // No new streams may be opened after a GOAWAY.
    try testing.expectError(error.GoingAway, client.openStream(.{ .path = "/c" }, true));
    const ga_state = client.goAway().?;
    try testing.expectEqual(@as(u31, 1), ga_state.last_stream_id);

    // s1 (<= last_id) still receives its response — not aborted by the GOAWAY.
    const e1 = try s1.readEvent(arena.allocator());
    try testing.expect(e1 == .headers);
    try testing.expect(e1.headers.end_stream);
}

test "readEvent surfaces a reset once, then ends the stream" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    const s = try client.openStream(.{ .path = "/x" }, true);
    var rst: [4]u8 = undefined;
    std.mem.writeInt(u32, &rst, @backingInt(p2.ErrorCode.cancel), .big);
    try ctWrite(&asw.interface, .rst_stream, 0, 1, &rst);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const e1 = try s.readEvent(arena.allocator());
    try testing.expect(e1 == .rst);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.cancel)), e1.rst.code);
    // Second call must terminate the drain loop, not block forever.
    try testing.expectError(error.EndOfStream, s.readEvent(arena.allocator()));
}

test "client strips padding from a PADDED DATA frame" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    const s = try client.openStream(.{ .path = "/x" }, true);

    // Response: HEADERS(:status 200), then a PADDED DATA frame carrying "hello"
    // plus a 1-byte pad-length octet (3) and 3 pad bytes.
    var henc = std.heap.ArenaAllocator.init(testing.allocator);
    defer henc.deinit();
    var blk: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(henc.allocator(), &blk, 200, &.{});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, blk.items);
    const padded = [_]u8{3} ++ "hello".* ++ [_]u8{ 0, 0, 0 };
    try ctWrite(&asw.interface, .data, p2.flag_padded | p2.flag_end_stream, 1, &padded);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const e1 = try s.readEvent(arena.allocator());
    try testing.expect(e1 == .headers);
    const e2 = try s.readEvent(arena.allocator());
    try testing.expect(e2 == .data);
    try testing.expectEqualStrings("hello", e2.data.payload);
    try testing.expect(e2.data.end_stream);
}

test "client rejects an oversized inbound frame with GOAWAY(FRAME_SIZE_ERROR)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [20000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface); // client SETTINGS
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    const s = try client.openStream(.{ .path = "/x" }, false);
    // A DATA frame declaring length 20000 (> 16384). Header only; the client
    // must reject on the header, before allocating/reading the body.
    try ctWriteHeaderOnly(&asw.interface, .data, 1, 20000);

    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.ConnectionClosed, s.readEvent(arena.allocator()));
}

test "client rejects a CONTINUATION flood with GOAWAY(ENHANCE_YOUR_CALM)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [20000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    // HEADERS (sid 1, END_HEADERS clear) + CONTINUATION frames of 16384 filler
    // bytes each until the accumulated block crosses 256 KiB. 100 + 16*16384 =
    // 262244 > 262144, so the 16th CONTINUATION trips the cap. Content is never
    // decoded (we hit the cap first), so filler is fine.
    var filler: [16384]u8 = @splat('x');
    try ctWrite(&asw.interface, .headers, 0, 1, filler[0..100]);
    var i: usize = 0;
    while (i < 16) : (i += 1) try ctWrite(&asw.interface, .continuation, 0, 1, &filler);

    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.enhance_your_calm)), code);
}

test "client rejects an oversized CONTINUATION with GOAWAY(FRAME_SIZE_ERROR)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    var filler: [100]u8 = @splat('x');
    try ctWrite(&asw.interface, .headers, 0, 1, &filler); // no END_HEADERS
    // A CONTINUATION declaring length 20000 (> 16384). Header only.
    try ctWriteHeaderOnly(&asw.interface, .continuation, 1, 20000);

    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);
}

test "client advertises SETTINGS_ENABLE_PUSH=0 in its initial SETTINGS" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;

    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    // Read what the client emitted: the connection preface, then its SETTINGS.
    var arbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    try testing.expectEqualSlices(u8, p2.preface, &pf);

    var hb: [9]u8 = undefined;
    try asr.interface.readSliceAll(&hb);
    const fh = p2.parseHeader(&hb);
    try testing.expectEqual(p2.FrameType.settings, fh.ftype);
    const payload = try testing.allocator.alloc(u8, fh.length);
    defer testing.allocator.free(payload);
    try asr.interface.readSliceAll(payload);

    var found_push_disabled = false;
    var i: usize = 0;
    while (i + 6 <= payload.len) : (i += 6) {
        const id = std.mem.readInt(u16, payload[i..][0..2], .big);
        const val = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
        if (id == p2.set_enable_push) {
            try testing.expectEqual(@as(u32, 0), val);
            found_push_disabled = true;
        }
    }
    try testing.expect(found_push_disabled);
}

test "keepalive declares a silent peer dead instead of hanging" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;

    var silent: SilentServer = .{ .io = io, .srv = &srv };
    const th = try std.Thread.spawn(.{}, SilentServer.run, .{&silent});
    defer th.join();
    defer silent.stop.store(true, .release);

    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const stream = try caddr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var client: Client = undefined;
    try client.init(io, testing.allocator, &sr.interface, &sw.interface);
    defer client.deinit();
    client.setKeepalive(100, 100);
    const s = try client.openStream(.{ .path = "/svc/M" }, false);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const start = Io.Timestamp.now(io, .awake).nanoseconds;
    // The peer never sends a frame; the reader PINGs, then declares it dead.
    try testing.expectError(error.ConnectionClosed, s.readEvent(arena_state.allocator()));
    const elapsed_ms = @divFloor(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 3000);
}

/// Waits (bounded) for the client's reader to declare the connection dead. A
/// regression test that reads straight for the GOAWAY would block forever on
/// the unfixed code, hanging the suite instead of reporting a failure; this
/// gives it a deadline. The GOAWAY is written and flushed before `kill`, so it
/// is already buffered once this returns.
fn waitDead(io: Io, client: *Client, ms: u64) !void {
    var waited: u64 = 0;
    while (waited < ms) : (waited += 20) {
        if (client.dead.load(.acquire)) return;
        Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }
    return error.ClientStillAlive;
}

test "client rejects a zero-length CONTINUATION flood with GOAWAY(ENHANCE_YOUR_CALM)" {
    // Empty CONTINUATION frames add no bytes, so `max_header_block` never trips
    // on them; without a frame-count cap readContinuations spins forever on a
    // hostile server (CVE-2024-27316 class). The server side has had this cap;
    // the client's mirror of the loop was missing it.
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    // Teardown order matters: `deinit` joins the reader thread, which only
    // leaves its blocking read once the transport closes. Closing the server
    // side first (this defer runs before `deinit`'s) means that on a build
    // without the fix these tests fail on waitDead's deadline instead of
    // hanging the suite in `deinit`.
    defer client.deinit();
    defer accepted.close(io);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [8192]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    // HEADERS (sid 1, END_HEADERS clear), then empty CONTINUATIONs past the cap.
    try ctWrite(&asw.interface, .headers, 0, 1, "");
    var i: usize = 0;
    while (i < 400) : (i += 1) ctWrite(&asw.interface, .continuation, 0, 1, "") catch break;

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.enhance_your_calm)), code);
}

test "client treats a stray CONTINUATION as a connection PROTOCOL_ERROR" {
    // A CONTINUATION with no HEADERS to continue was ignored, dropping a header
    // block fragment and desyncing HPACK for every later frame.
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    // Teardown order matters: `deinit` joins the reader thread, which only
    // leaves its blocking read once the transport closes. Closing the server
    // side first (this defer runs before `deinit`'s) means that on a build
    // without the fix these tests fail on waitDead's deadline instead of
    // hanging the suite in `deinit`.
    defer client.deinit();
    defer accepted.close(io);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");

    try ctWrite(&asw.interface, .continuation, p2.flag_end_headers, 1, "");

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
}

test "client treats a HEADERS whose padding exceeds the payload as a connection PROTOCOL_ERROR" {
    // Symmetric with the server's "padding exceeds payload" test. Trimming a bad
    // prefix and decoding the remainder anyway desyncs HPACK for the rest of the
    // connection, silently — the same class this PR closed on the server.
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();
    defer accepted.close(io);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    try ctWrite(&asw.interface, .settings, 0, 0, "");

    const s = try client.openStream(.{ .path = "/x" }, true);
    _ = s;
    // PADDED response HEADERS declaring 200 bytes of padding over a 1-byte
    // fragment. The fragment alone (0x88 = indexed ":status 200") is a complete,
    // valid block, so on the old silent-trim path the client decodes it happily
    // and stays alive — the test then fails on waitDead's deadline rather than
    // passing for the wrong reason or blocking on a GOAWAY that never comes.
    const padded = [_]u8{ 200, 0x88 };
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_padded, 1, &padded);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
}

test "openStream seeds a new stream's window from the peer's INITIAL_WINDOW_SIZE" {
    // Pins the seeding itself: a stream opened after the peer's SETTINGS must
    // start at the advertised window, not the RFC default. (The lock that makes
    // the seed atomic against a concurrent applyInitialWindow is not directly
    // observable — breaking the atomicity is what a race test would require.)
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();
    defer accepted.close(io);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);

    // Advertise a non-default initial window, then wait for our ack so the
    // setting is known to be applied before the stream is opened.
    var iw: [6]u8 = undefined;
    p2.putSetting(&iw, p2.set_initial_window_size, 4096);
    try ctWrite(&asw.interface, .settings, 0, 0, &iw);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s = try client.openStream(.{ .path = "/x" }, false);
    client.send_mu.lockUncancelable(io);
    const window = s.send_window;
    client.send_mu.unlock(io);
    try testing.expectEqual(@as(i64, 4096), window);
}

// --- framing-validation regression tests (#8): the reader now applies the
// same RFC 7540 §4/§6 rules the server does, via proto.validateInboundFrame. ---

fn ctSetNoDelay(s: net.Stream) void {
    const one: c_int = 1;
    std.posix.setsockopt(s.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

fn ctHandshake(asr: *Io.Reader, asw: *Io.Writer) !void {
    try ctHandshakeEx(asr, asw, true);
}

fn ctHandshakeFloor(asr: *Io.Reader, asw: *Io.Writer) !void {
    try ctHandshakeEx(asr, asw, false);
}

fn ctHandshakeEx(asr: *Io.Reader, asw: *Io.Writer, expect_conn_wu: bool) !void {
    var pf: [p2.preface.len]u8 = undefined;
    try asr.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, asr); // client SETTINGS
    cs.deinit(testing.allocator);
    if (expect_conn_wu) {
        var wu = try ctRead(testing.allocator, asr); // default 1 MiB stream-0 WINDOW_UPDATE
        defer wu.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.window_update, wu.hdr.ftype);
        try testing.expectEqual(@as(u31, 0), wu.hdr.sid);
    }
    try ctWrite(asw, .settings, 0, 0, "");
    try ctWrite(asw, .settings, p2.flag_ack, 0, "");
}

test "client GOAWAYs a SETTINGS frame on a nonzero stream" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // SETTINGS must arrive on stream 0 (RFC 7540 §6.5).
    try ctWrite(&asw.interface, .settings, 0, 1, "");

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
    client.deinit();
}

test "client GOAWAYs a SETTINGS ack carrying a payload" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    var s: [6]u8 = undefined;
    p2.putSetting(&s, p2.set_initial_window_size, 1);
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, &s);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);
    client.deinit();
}

test "client GOAWAYs a PING with a bad length" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // PING must be exactly 8 bytes (RFC 7540 §6.7).
    try ctWrite(&asw.interface, .ping, 0, 0, "123456789");

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);
    client.deinit();
}

test "client GOAWAYs a WINDOW_UPDATE with a bad length" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // WINDOW_UPDATE must be exactly 4 bytes (RFC 7540 §6.9).
    try ctWrite(&asw.interface, .window_update, 0, 0, "abc");

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);
    client.deinit();
}

test "client GOAWAYs a peer MAX_FRAME_SIZE outside the RFC range" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // Below the 2^14 floor (RFC 7540 §6.5.2). The value was previously
    // ignored, leaving the connection running against an illegal setting.
    var s: [6]u8 = undefined;
    p2.putSetting(&s, p2.set_max_frame_size, 16383);
    try ctWrite(&asw.interface, .settings, 0, 0, &s);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
    client.deinit();
}

test "client resets a stream WINDOW_UPDATE with a zero increment" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    _ = try client.openStream(.{ .path = "/x" }, false);
    // A 0 increment on a stream is a stream PROTOCOL_ERROR (RFC 7540 §6.9):
    // RST the stream, keep the connection.
    try ctWrite(&asw.interface, .window_update, 0, 1, &[_]u8{ 0, 0, 0, 0 });

    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .rst_stream) {
            try testing.expectEqual(@as(u31, 1), f.hdr.sid);
            try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), std.mem.readInt(u32, f.payload[0..4], .big));
            break;
        }
    }
    // The connection must survive a stream-level framing mistake.
    Io.sleep(io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!client.dead.load(.acquire));
}

test "client GOAWAYs FLOW_CONTROL_ERROR when INITIAL_WINDOW_SIZE overflows a stream window" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    const s = try client.openStream(.{ .path = "/x" }, false);
    // Raise stream 1's send window to exactly 2^31-1 ...
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff - 65535, .big);
    try ctWrite(&asw.interface, .window_update, 0, 1, &wu);
    // ... then raise the initial window by one: the delta shifts every open
    // stream past the 2^31-1 ceiling (RFC 7540 §6.9.2).
    var st: [6]u8 = undefined;
    p2.putSetting(&st, p2.set_initial_window_size, 65536);
    try ctWrite(&asw.interface, .settings, 0, 0, &st);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), code);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(error.ConnectionClosed, s.readEvent(arena_state.allocator()));
    client.deinit();
}

// --- inbound flow-control regression tests (#3) ---

test "client GOAWAYs DATA beyond the connection receive window" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    // Pinned to the RFC floor so 4 × 16384 = 65536 crosses the 65535 window.
    try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
        .connection_window_size = @intCast(p2.default_window),
        .initial_window_size = @intCast(p2.default_window),
    });

    var arbuf: [8192]u8 = undefined;
    var awbuf: [70000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshakeFloor(&asr.interface, &asw.interface);

    _ = try client.openStream(.{ .path = "/x" }, false);
    const resp_200 = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &resp_200);
    var big: [16384]u8 = @splat('x');
    // 16384 * 4 = 65536 > the 65535-byte connection window: the fourth frame
    // crosses it. Previously all of it was buffered without bound.
    try ctWrite(&asw.interface, .data, 0, 1, &big);
    try ctWrite(&asw.interface, .data, 0, 1, &big);
    try ctWrite(&asw.interface, .data, 0, 1, &big);
    try ctWrite(&asw.interface, .data, 0, 1, &big);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), code);
    client.deinit();
}

test "client keeps receiving after consumed DATA is credited back" {
    // Deduct-on-arrival must pair with credit-on-consumption: after the caller
    // drains three frames and the windows are replenished, a fourth frame is
    // legal again. (Without the ledger growing with the granted credit, the
    // fourth frame would look like an overflow.)
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    // Pin to the RFC floor so 4 × 16 KiB requires replenishment after the first 3 frames.
    try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
        .connection_window_size = @intCast(p2.default_window),
        .initial_window_size = @intCast(p2.default_window),
    });
    defer client.deinit();

    var arbuf: [8192]u8 = undefined;
    var awbuf: [70000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshakeFloor(&asr.interface, &asw.interface);

    const s = try client.openStream(.{ .path = "/x" }, false);
    const resp_200 = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &resp_200);
    var chunk: [16384]u8 = @splat('y');
    try ctWrite(&asw.interface, .data, 0, 1, &chunk);
    try ctWrite(&asw.interface, .data, 0, 1, &chunk);
    try ctWrite(&asw.interface, .data, 0, 1, &chunk);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const ev0 = try s.readEvent(arena);
    try testing.expect(ev0 == .headers);
    var i: usize = 0;
    while (i < 3) : (i += 1) {
        const ev = try s.readEvent(arena);
        try testing.expectEqual(@as(usize, 16384), ev.data.payload.len);
    }

    // Batched replenishment emits one stream WINDOW_UPDATE (>= 32768 B) once
    // half of the 65535-byte window is consumed, making the 4th frame legal.
    var credited_stream: u32 = 0;
    while (credited_stream < 16384) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update and f.hdr.sid == 1) {
            credited_stream += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
        }
    }
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 1, &chunk);

    const ev4 = try s.readEvent(arena);
    try testing.expectEqual(@as(usize, 16384), ev4.data.payload.len);
    try testing.expect(ev4.data.end_stream);
    try testing.expectError(error.EndOfStream, s.readEvent(arena));
    try testing.expect(!client.dead.load(.acquire));
}

// --- outbound header-block splitting regression tests (#4) ---

test "openStream splits a large header block into HEADERS + CONTINUATION" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [25000]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface); // client SETTINGS
    cs.deinit(testing.allocator);

    // The block encodes well past the peer's 16384-byte max frame size: one
    // HEADERS frame used to carry it all (a FRAME_SIZE_ERROR to the peer).
    // 0xff bytes have no huffman compression (8 code bits each), so the value
    // survives encoding at ~full length.
    var big: [20000]u8 = @splat(0xff);
    _ = try client.openStream(.{ .path = "/big", .headers = &.{.{ .name = "x-big", .value = &big }} }, true);

    // Skip the client's SETTINGS ack, then expect HEADERS (exactly max frame
    // size, END_STREAM set, END_HEADERS clear) followed by CONTINUATION(s).
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var block: std.ArrayList(u8) = .empty;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype != .headers) continue; // settings ack
        try testing.expectEqual(@as(u31, 1), f.hdr.sid);
        try testing.expectEqual(@as(u32, 16384), f.hdr.length);
        try testing.expect(f.hdr.flags & p2.flag_end_stream != 0);
        try testing.expect(f.hdr.flags & p2.flag_end_headers == 0);
        try block.appendSlice(arena, f.payload);
        break;
    }
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.continuation, f.hdr.ftype);
        try testing.expectEqual(@as(u31, 1), f.hdr.sid);
        try testing.expect(f.hdr.length <= 16384);
        try block.appendSlice(arena, f.payload);
        if (f.hdr.flags & p2.flag_end_headers != 0) break;
    }

    var dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size);
    defer dec.deinit();
    const hs = try dec.decode(arena, block.items);
    var found = false;
    for (hs) |h| {
        if (std.mem.eql(u8, h.name, "x-big")) {
            found = true;
            try testing.expectEqual(@as(usize, 20000), h.value.len);
        }
    }
    try testing.expect(found);
}

test "openStream rejects a header block above the cap" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    // ~500KB of incompressible value bytes: past the 256KiB cap, rejected
    // before any oversized frame reaches the wire (or overflows putHeader's
    // 24-bit length field).
    const too_big = try testing.allocator.alloc(u8, 500000);
    defer testing.allocator.free(too_big);
    @memset(too_big, 0xff);
    try testing.expectError(
        error.HeadersTooLarge,
        client.openStream(.{ .path = "/huge", .headers = &.{.{ .name = "x-big", .value = too_big }} }, false),
    );
}

test "client GOAWAYs DATA on an idle stream id" {
    // DATA on an id at or above the highest we ever allocated is a connection
    // PROTOCOL_ERROR (RFC 9113 §5.1) — the same rule the server enforces.
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // No stream was ever opened (next_id == 1): sid 1 is idle.
    try ctWrite(&asw.interface, .data, 0, 1, "xxxx");

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
    client.deinit();
}

test "client RSTs DATA on a closed stream and keeps the connection" {
    // An id below the highest allocated that is no longer open was closed:
    // a stream error — RST(STREAM_CLOSED) — with the connection window still
    // returned (RFC 9113 §5.1, RFC 7540 §6.9).
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    const s = try client.openStream(.{ .path = "/x" }, true);
    // Peer resets stream 1 first (so peer knows stream 1 is closed), then caller
    // deregisters it via `s.close()`. Late DATA on a peer-reset closed stream
    // must still elicit RST_STREAM(STREAM_CLOSED) without killing the connection.
    var rst_payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &rst_payload, @backingInt(p2.ErrorCode.cancel), .big);
    try ctWrite(&asw.interface, .rst_stream, 0, 1, &rst_payload);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev = try s.readEvent(arena.allocator());
    try testing.expect(ev == .rst);
    s.close();

    try ctWrite(&asw.interface, .data, 0, 1, "xxxx");
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1 and
            std.mem.readInt(u32, f.payload[0..4], .big) == @backingInt(p2.ErrorCode.stream_closed))
        {
            break;
        }
    }
    // A stream-level mistake must not take the connection down.
    Io.sleep(io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!client.dead.load(.acquire));
}

test "client GOAWAYs a peer PUSH_PROMISE before tearing down" {
    // We advertised ENABLE_PUSH=0: a push is a PROTOCOL_ERROR (RFC 9113 §6.6),
    // and its header block must not be dropped silently (HPACK desync).
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    var pp: [5]u8 = undefined;
    std.mem.writeInt(u32, pp[0..4], 2, .big); // promised stream 2
    pp[4] = 0x88;
    try ctWrite(&asw.interface, .push_promise, p2.flag_end_headers, 0, &pp);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), code);
    client.deinit();
}

test "client survives a frame header split across a >reader_wake_ms gap (#15)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    var ack = try ctRead(testing.allocator, &asr.interface);
    ack.deinit(testing.allocator);

    const s = try client.openStream(.{ .path = "/x" }, true);
    defer s.close();
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    // HEADERS (:status 200) whose 9-byte header is split 4 + 5 across 150 ms (> 50 ms wake).
    const resp = [_]u8{ 0x08, 0x03, '2', '0', '0' };
    var hdr_frame: [9 + resp.len]u8 = undefined;
    p2.putHeader(hdr_frame[0..9], resp.len, .headers, p2.flag_end_headers, 1);
    @memcpy(hdr_frame[9..], &resp);
    try asw.interface.writeAll(hdr_frame[0..4]);
    try asw.interface.flush();
    Io.sleep(io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try asw.interface.writeAll(hdr_frame[4..]);
    try asw.interface.flush();

    // Follow with a DATA frame whose header is split 8 + 1 across 150 ms.
    const body = "hello";
    var data_frame: [9 + body.len]u8 = undefined;
    p2.putHeader(data_frame[0..9], body.len, .data, p2.flag_end_stream, 1);
    @memcpy(data_frame[9..], body);
    try asw.interface.writeAll(data_frame[0..8]);
    try asw.interface.flush();
    Io.sleep(io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try asw.interface.writeAll(data_frame[8..]);
    try asw.interface.flush();

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev1 = try s.readEvent(arena.allocator());
    try testing.expect(ev1 == .headers);
    try testing.expect(!ev1.headers.end_stream);
    const ev2 = try s.readEvent(arena.allocator());
    try testing.expect(ev2 == .data);
    try testing.expect(ev2.data.end_stream);
    try testing.expectEqualStrings(body, ev2.data.payload);
    try testing.expect(!client.dead.load(.acquire));
}

test "client with keepalive does not drop or PING mid-header (#15)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    client.setKeepalive(80, 500);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    var ack = try ctRead(testing.allocator, &asr.interface);
    ack.deinit(testing.allocator);

    const s = try client.openStream(.{ .path = "/ka" }, true);
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    // Split the response header across 200 ms (> keepalive_time_ms, < keepalive_timeout_ms).
    const resp = [_]u8{ 0x08, 0x03, '2', '0', '0' };
    var hdr_frame: [9 + resp.len]u8 = undefined;
    p2.putHeader(hdr_frame[0..9], resp.len, .headers, p2.flag_end_headers | p2.flag_end_stream, 1);
    @memcpy(hdr_frame[9..], &resp);
    try asw.interface.writeAll(hdr_frame[0..4]);
    try asw.interface.flush();
    Io.sleep(io, .{ .nanoseconds = 200 * std.time.ns_per_ms }, .awake) catch {};
    try asw.interface.writeAll(hdr_frame[4..]);
    try asw.interface.flush();

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev = try s.readEvent(arena.allocator());
    try testing.expect(ev == .headers);
    try testing.expect(ev.headers.end_stream);
    try testing.expect(!client.dead.load(.acquire));

    // Tear down cleanly and verify the client emitted no spurious PING or GOAWAY
    // while the frame header was in flight.
    s.close();
    client.deinit();
    cstream.close(io);
    try testing.expectError(error.EndOfStream, ctRead(testing.allocator, &asr.interface));
}

test "client with keepalive kills a peer that stalls mid-header (#15)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();
    client.setKeepalive(5_000, 120);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    var ack = try ctRead(testing.allocator, &asr.interface);
    ack.deinit(testing.allocator);

    const s = try client.openStream(.{ .path = "/stall" }, true);
    defer s.close();
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    // Deliver 4 bytes of a frame header and stall forever: keepalive_timeout_ms
    // must still declare the peer dead instead of spinning indefinitely.
    var partial: [9]u8 = undefined;
    p2.putHeader(&partial, 5, .headers, p2.flag_end_headers | p2.flag_end_stream, 1);
    try asw.interface.writeAll(partial[0..4]);
    try asw.interface.flush();

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const start = Io.Timestamp.now(io, .awake).nanoseconds;
    try testing.expectError(error.ConnectionClosed, s.readEvent(arena.allocator()));
    const elapsed_ms = @divFloor(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

const CancelRaceCtx = struct {
    stop: std.atomic.Value(bool) = .init(false),
    seq: std.atomic.Value(u32) = .init(0),
    send_done: std.atomic.Value(u32) = .init(0),
    cur: *Stream = undefined,
};

fn cancelRaceSender(ctx: *CancelRaceCtx) void {
    const payload = @as([50]u8, @splat('x'));
    var last: u32 = 0;
    while (!ctx.stop.load(.acquire)) {
        const seq = ctx.seq.load(.acquire);
        if (seq == last) {
            std.atomic.spinLoopHint();
            continue;
        }
        last = seq;
        _ = ctx.cur.send(&payload, false) catch {};
        ctx.send_done.store(seq, .release);
    }
}

fn cancelRaceDrain(r: *Io.Reader, stop: *std.atomic.Value(bool)) void {
    var tmp: [65536]u8 = undefined;
    while (!stop.load(.acquire)) {
        _ = r.readSliceShort(&tmp) catch return;
    }
}

test "cancel() never loses a wake-up against a send() entering the window wait (#18)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    var accepted = try srv.accept(io);

    var crbuf: [65536]u8 = undefined;
    var cwbuf: [65536]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    var torn = false;
    defer if (!torn) {
        client.deinit();
        accepted.close(io);
        cstream.close(io);
    };

    var arbuf: [65536]u8 = undefined;
    var awbuf: [65536]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    var ack1 = try ctRead(testing.allocator, &asr.interface);
    ack1.deinit(testing.allocator);

    // Zero initial stream window so every send() enters the send_cond wait.
    var iw: [6]u8 = undefined;
    p2.putSetting(&iw, p2.set_initial_window_size, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &iw);
    var ack2 = try ctRead(testing.allocator, &asr.interface);
    ack2.deinit(testing.allocator);

    var drain_stop = std.atomic.Value(bool).init(false);
    const drain_th = try std.Thread.spawn(.{}, cancelRaceDrain, .{ &asr.interface, &drain_stop });
    var ctx: CancelRaceCtx = .{};
    const sender_th = try std.Thread.spawn(.{}, cancelRaceSender, .{&ctx});

    var rng: u64 = 0x9e3779b97f4a7c15;
    const rounds: u32 = 2_000;
    var stuck: u32 = 0;
    var seq: u32 = 0;
    while (seq < rounds) : (seq += 1) {
        const s = try client.openStream(.{ .path = "/s" }, false);
        ctx.cur = s;
        ctx.seq.store(seq + 1, .release);
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        var spin: u32 = @intCast(rng % 2000);
        while (spin > 0) : (spin -= 1) std.atomic.spinLoopHint();
        try s.cancel();

        var waited: u32 = 0;
        while (ctx.send_done.load(.acquire) != seq + 1 and waited < 50) : (waited += 1) {
            Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
        }
        if (ctx.send_done.load(.acquire) != seq + 1) {
            stuck += 1;
            var wu: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu, 65535, .big);
            try ctWrite(&asw.interface, .window_update, 0, s.id, &wu);
            waited = 0;
            while (ctx.send_done.load(.acquire) != seq + 1 and waited < 200) : (waited += 1) {
                Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
            }
        }
        s.close();
    }

    ctx.stop.store(true, .release);
    sender_th.join();
    drain_stop.store(true, .release);
    client.deinit();
    cstream.close(io);
    drain_th.join();
    accepted.close(io);
    torn = true;
    try testing.expectEqual(@as(u32, 0), stuck);
}

test "stream WINDOW_UPDATE overflow closes the stream locally (#19)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    var ack1 = try ctRead(testing.allocator, &asr.interface);
    ack1.deinit(testing.allocator);

    // Limit to 1 concurrent stream to verify the overflow releases the slot.
    var mcs: [6]u8 = undefined;
    p2.putSetting(&mcs, p2.set_max_concurrent_streams, 1);
    try ctWrite(&asw.interface, .settings, 0, 0, &mcs);
    var ack2 = try ctRead(testing.allocator, &asr.interface);
    ack2.deinit(testing.allocator);

    const s = try client.openStream(.{ .path = "/x" }, false);
    defer s.close();
    var req1 = try ctRead(testing.allocator, &asr.interface);
    req1.deinit(testing.allocator);

    // 65535 + (2^31 - 1) overflows stream 1's send window.
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff, .big);
    try ctWrite(&asw.interface, .window_update, 0, 1, &wu);

    var rst = try ctRead(testing.allocator, &asr.interface);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.rst_stream, rst.hdr.ftype);
    try testing.expectEqual(@as(u31, 1), rst.hdr.sid);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // 1. send() fails immediately with StreamReset instead of blocking on a 0 window.
    try testing.expectError(error.StreamReset, s.send("hello", false));
    try testing.expectError(error.StreamReset, s.send("", true));

    // 2. A later WINDOW_UPDATE must not revive the reset stream.
    std.mem.writeInt(u32, &wu, 1000, .big);
    try ctWrite(&asw.interface, .window_update, 0, 1, &wu);
    // 3. A later HEADERS on the reset stream must not surface as a live .headers event.
    const resp = [_]u8{ 0x08, 0x03, '2', '0', '0' };
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &resp);
    // Sync with the reader via a PING/ACK so both frames above have been processed.
    const ping = @as([8]u8, @splat(0x42));
    try ctWrite(&asw.interface, .ping, 0, 0, &ping);
    var pong = try ctRead(testing.allocator, &asr.interface);
    defer pong.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.ping, pong.hdr.ftype);

    try testing.expectError(error.StreamReset, s.send("more", false));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev = try s.readEvent(arena.allocator());
    try testing.expect(ev == .rst);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), ev.rst.code);
    try testing.expectError(error.EndOfStream, s.readEvent(arena.allocator()));

    // 4. Admission slot was freed (MAX_CONCURRENT_STREAMS = 1), so a new stream opens immediately.
    const s3 = try client.openStream(.{ .path = "/y" }, true);
    defer s3.close();
    var req3 = try ctRead(testing.allocator, &asr.interface);
    defer req3.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.headers, req3.hdr.ftype);
    try testing.expectEqual(@as(u31, 3), req3.hdr.sid);
    try testing.expect(!client.dead.load(.acquire));
}

test "Stream.readEvent does not leak gpa memory or conn window on arena OOM (#23)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    const s = try client.openStream(.{ .path = "/oom" }, true);
    defer s.close();
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    const resp = [_]u8{0x88}; // :status 200
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &resp);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 1, "payload");

    // First attempt with a failing allocator fails with OutOfMemory, keeping
    // the queued items intact (no gpa leak, no lost fc_cost).
    var fail_alloc = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, s.readEvent(fail_alloc.allocator()));

    // Retry with a real arena succeeds and delivers both HEADERS and DATA.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev1 = try s.readEvent(arena.allocator());
    try testing.expect(ev1 == .headers);
    try testing.expectError(error.OutOfMemory, s.readEvent(fail_alloc.allocator()));
    const ev2 = try s.readEvent(arena.allocator());
    try testing.expect(ev2 == .data);
    try testing.expectEqualStrings("payload", ev2.data.payload);
    try testing.expect(ev2.data.end_stream);
}

test "client keepalive with timeout_ms=0 falls back to time_ms and stays alive on PING ACK (#23)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();
    defer accepted.close(io);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // timeout_ms=0 must fall back to time_ms (240ms), not sleep 0ms and kill immediately.
    client.setKeepalive(240, 0);
    var ping: CtFrame = undefined;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        if (f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0)) {
            f.deinit(testing.allocator);
            continue;
        }
        ping = f;
        break;
    }
    defer ping.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.ping, ping.hdr.ftype);
    Io.sleep(io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};
    try ctWrite(&asw.interface, .ping, p2.flag_ack, 0, ping.payload);
    Io.sleep(io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!client.dead.load(.acquire));
}

test "client handles multiple GOAWAY frames safely with non-increasing last_stream_id (#23)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    const s1 = try client.openStream(.{ .path = "/1" }, true);
    defer s1.close();
    const s3 = try client.openStream(.{ .path = "/3" }, true);
    defer s3.close();
    var r1 = try ctRead(testing.allocator, &asr.interface);
    r1.deinit(testing.allocator);
    var r3 = try ctRead(testing.allocator, &asr.interface);
    r3.deinit(testing.allocator);

    // First GOAWAY(2^31-1, NO_ERROR), then second GOAWAY(1, NO_ERROR).
    var ga: [8]u8 = undefined;
    std.mem.writeInt(u32, ga[0..4], 0x7fff_ffff, .big);
    std.mem.writeInt(u32, ga[4..8], @backingInt(p2.ErrorCode.no_error), .big);
    try ctWrite(&asw.interface, .goaway, 0, 0, &ga);
    std.mem.writeInt(u32, ga[0..4], 1, .big);
    try ctWrite(&asw.interface, .goaway, 0, 0, &ga);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev3 = try s3.readEvent(arena.allocator());
    try testing.expect(ev3 == .goaway);
    const g = client.goAway().?;
    try testing.expectEqual(@as(u31, 1), g.last_stream_id);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.no_error)), g.code);
}

test "Stream.close on half-closed(remote) stream sends RST_STREAM(CANCEL) (#23)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // Client opens stream WITHOUT END_STREAM (local half still open).
    const s = try client.openStream(.{ .path = "/bidi" }, false);
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    // Server sends HEADERS(END_STREAM) -> stream is half-closed (remote).
    const resp = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &resp);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ev = try s.readEvent(arena.allocator());
    try testing.expect(ev == .headers and ev.headers.end_stream);

    // Closing must send RST_STREAM(CANCEL) so the server stops waiting for body.
    s.close();
    var rst: CtFrame = undefined;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        if (f.hdr.ftype == .rst_stream) {
            rst = f;
            break;
        }
        f.deinit(testing.allocator);
    }
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.rst_stream, rst.hdr.ftype);
    try testing.expectEqual(@as(u31, 1), rst.hdr.sid);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.cancel)), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "client rejects DATA after END_STREAM with STREAM_CLOSED (#23)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    // Stream 1: half-closed (remote) -> extra DATA triggers RST_STREAM(STREAM_CLOSED).
    const s1 = try client.openStream(.{ .path = "/half" }, false);
    defer s1.close();
    const resp = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &resp);
    try ctWrite(&asw.interface, .data, 0, 1, "junk");

    var rst: CtFrame = undefined;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        if (f.hdr.ftype == .rst_stream) {
            rst = f;
            break;
        }
        f.deinit(testing.allocator);
    }
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.rst_stream, rst.hdr.ftype);
    try testing.expectEqual(@as(u31, 1), rst.hdr.sid);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.stream_closed)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // Stream 3: fully closed (local END_STREAM + remote END_STREAM) -> extra DATA triggers GOAWAY(STREAM_CLOSED).
    const s3 = try client.openStream(.{ .path = "/full" }, true);
    defer s3.close();
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 3, &resp);
    try ctWrite(&asw.interface, .data, 0, 3, "junk");

    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.stream_closed)), code);
}

test "client rejects bad preface, ENABLE_PUSH=1, idle RST/WU/DATA/HEADERS, and bad HPACK (#23)" {
    const io = testing.io;
    const Case = enum { bad_preface, enable_push, idle_rst, idle_wu, even_data, idle_headers, bad_hpack };
    const cases = [_]struct { c: Case, want: p2.ErrorCode }{
        .{ .c = .bad_preface, .want = .protocol_error },
        .{ .c = .enable_push, .want = .protocol_error },
        .{ .c = .idle_rst, .want = .protocol_error },
        .{ .c = .idle_wu, .want = .protocol_error },
        .{ .c = .even_data, .want = .protocol_error },
        .{ .c = .idle_headers, .want = .protocol_error },
        .{ .c = .bad_hpack, .want = .compression_error },
    };

    for (cases) |tc| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();
        defer accepted.close(io);

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        if (tc.c == .bad_preface) {
            var pf: [p2.preface.len]u8 = undefined;
            try asr.interface.readSliceAll(&pf);
            var cs = try ctRead(testing.allocator, &asr.interface);
            cs.deinit(testing.allocator);
            const ping = @as([8]u8, @splat(0));
            try ctWrite(&asw.interface, .ping, 0, 0, &ping);
        } else if (tc.c == .enable_push) {
            var pf: [p2.preface.len]u8 = undefined;
            try asr.interface.readSliceAll(&pf);
            var cs = try ctRead(testing.allocator, &asr.interface);
            cs.deinit(testing.allocator);
            var sbuf: [6]u8 = undefined;
            p2.putSetting(&sbuf, p2.set_enable_push, 1);
            try ctWrite(&asw.interface, .settings, 0, 0, &sbuf);
        } else {
            try ctHandshake(&asr.interface, &asw.interface);
            switch (tc.c) {
                .idle_rst => {
                    var rst: [4]u8 = undefined;
                    std.mem.writeInt(u32, &rst, @backingInt(p2.ErrorCode.cancel), .big);
                    try ctWrite(&asw.interface, .rst_stream, 0, 99, &rst);
                },
                .idle_wu => {
                    var wu: [4]u8 = undefined;
                    std.mem.writeInt(u32, &wu, 100, .big);
                    try ctWrite(&asw.interface, .window_update, 0, 99, &wu);
                },
                .even_data => {
                    const s = try client.openStream(.{ .path = "/x" }, true);
                    defer s.close();
                    var r = try ctRead(testing.allocator, &asr.interface);
                    r.deinit(testing.allocator);
                    try ctWrite(&asw.interface, .data, 0, 2, "x");
                },
                .idle_headers => {
                    const resp = [_]u8{0x88};
                    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 2, &resp);
                },
                .bad_hpack => {
                    const s = try client.openStream(.{ .path = "/x" }, true);
                    defer s.close();
                    var r = try ctRead(testing.allocator, &asr.interface);
                    r.deinit(testing.allocator);
                    const bad = [_]u8{ 0x88, 0x20 }; // mid-block dynamic table size update
                    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &bad);
                },
                else => unreachable,
            }
        }

        const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
        try testing.expectEqual(@as(u32, @backingInt(tc.want)), code);
        try waitDead(io, &client, 3000);
    }
}

test "deinit waits for an in-flight openStream blocked on MAX_CONCURRENT_STREAMS (no UAF)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);

    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);
    var st_max: [6]u8 = undefined;
    p2.putSetting(&st_max, p2.set_max_concurrent_streams, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &st_max);
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");
    // Wait until client processes SETTINGS(MAX_CONCURRENT_STREAMS=0), skipping
    // the startup stream-0 WINDOW_UPDATE frame.
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    var ctx: OpenCtx = .{ .client = &client };
    const opener = try std.Thread.spawn(.{}, openThread, .{&ctx});
    Io.sleep(io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

    client.deinit();
    opener.join();
    try testing.expect(!ctx.ok);
    try testing.expectEqual(@as(?anyerror, error.ConnectionClosed), ctx.err);
}

test "client emits HPACK dynamic table size update (0) after peer SETTINGS_HEADER_TABLE_SIZE=0" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);

    var pf: [p2.preface.len]u8 = undefined;
    try asr.interface.readSliceAll(&pf);
    var cs = try ctRead(testing.allocator, &asr.interface);
    cs.deinit(testing.allocator);

    var st_zero: [6]u8 = undefined;
    p2.putSetting(&st_zero, p2.set_header_table_size, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &st_zero);
    try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

    // Wait for client's SETTINGS(ACK).
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s = try client.openStream(.{ .path = "/hpack" }, true);
    defer s.close();
    var req_frame = try ctRead(testing.allocator, &asr.interface);
    defer req_frame.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.headers, req_frame.hdr.ftype);
    try testing.expect(req_frame.payload.len > 0);
    try testing.expectEqual(@as(u8, 0x20), req_frame.payload[0]);

    var dec = hpack.Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    _ = try dec.decode(arena_state.allocator(), req_frame.payload);
    try testing.expectEqual(@as(usize, 0), dec.dyn.max_size);
}

test "client validates response framing, :status, field syntax, 1xx, and Content-Length" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // 1. DATA before initial HEADERS -> RST_STREAM(PROTOCOL_ERROR)
    const s1 = try client.openStream(.{ .path = "/data-first" }, true);
    defer s1.close();
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 1, "oops");
    const ev1 = try s1.readEvent(arena);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev1.rst.code);

    // 2. :status 101 Switching Protocols -> RST_STREAM(PROTOCOL_ERROR) (RFC 9113 §8.3.2)
    const s3 = try client.openStream(.{ .path = "/101" }, true);
    defer s3.close();
    var b101: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponseUnchecked(arena, &b101, 101, &.{});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 3, b101.items);
    const ev3 = try s3.readEvent(arena);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev3.rst.code);

    // 3. Content-Length mismatch (advertises 5, sends 3 + END_STREAM) -> RST_STREAM(PROTOCOL_ERROR)
    const s5 = try client.openStream(.{ .path = "/cl" }, true);
    defer s5.close();
    var bcl: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(arena, &bcl, 200, &.{.{ .name = "content-length", .value = "5" }});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 5, bcl.items);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 5, "abc");
    _ = try s5.readEvent(arena); // .headers
    const ev5 = try s5.readEvent(arena);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev5.rst.code);

    // 4. Valid 100 Continue (no END_STREAM) followed by 200 OK + matching body succeeds.
    const s7 = try client.openStream(.{ .path = "/100" }, true);
    defer s7.close();
    var b100: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(arena, &b100, 100, &.{});
    var b200: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponse(arena, &b200, 200, &.{.{ .name = "content-length", .value = "2" }});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 7, b100.items);
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 7, b200.items);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 7, "ok");
    const e7_1 = try s7.readEvent(arena);
    try testing.expect(e7_1 == .headers);
    const e7_2 = try s7.readEvent(arena);
    try testing.expect(e7_2 == .headers);
    const e7_3 = try s7.readEvent(arena);
    try testing.expectEqualStrings("ok", e7_3.data.payload);

    // 5. 204 No Content + non-zero content-length with END_STREAM is allowed (RFC 9113 §8.1.1),
    // while 204 followed by non-empty DATA is rejected with RST_STREAM(PROTOCOL_ERROR).
    const s9 = try client.openStream(.{ .path = "/204-ok" }, true);
    defer s9.close();
    var b204: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeResponseUnchecked(arena, &b204, 204, &.{.{ .name = "content-length", .value = "5" }});
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 9, b204.items);
    const e9 = try s9.readEvent(arena);
    try testing.expect(e9 == .headers and e9.headers.end_stream);

    const s11 = try client.openStream(.{ .path = "/204-bad-data" }, true);
    defer s11.close();
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 11, b204.items);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 11, "x");
    _ = try s11.readEvent(arena); // .headers
    const e11 = try s11.readEvent(arena);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), e11.rst.code);
    try testing.expect(!client.dead.load(.acquire));
}

test "replenish skips stream WINDOW_UPDATE after END_STREAM and send rejects post-END_STREAM writes" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    // Pin to the RFC floor so 3 × 12000 = 36000 B crosses the half-window
    // connection replenishment threshold while still verifying stream WU is skipped.
    try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
        .connection_window_size = @intCast(p2.default_window),
        .initial_window_size = @intCast(p2.default_window),
    });
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [70000]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshakeFloor(&asr.interface, &asw.interface);
    var ack = try ctRead(testing.allocator, &asr.interface);
    ack.deinit(testing.allocator);

    const s = try client.openStream(.{ .method = "POST", .path = "/up" }, false);
    defer s.close();
    var req = try ctRead(testing.allocator, &asr.interface);
    req.deinit(testing.allocator);

    try s.send("done", true);
    var d1 = try ctRead(testing.allocator, &asr.interface);
    d1.deinit(testing.allocator);
    try testing.expectError(error.StreamClosed, s.send("extra", false));
    try testing.expectError(error.StreamClosed, s.send("", true));

    // Peer sends 200 OK + 36000 B across 3 DATA frames (END_STREAM on last);
    // consuming all DATA crosses the half-window threshold and must emit conn
    // WINDOW_UPDATE(0) ONLY (no stream WINDOW_UPDATE on sid 1), followed by PING.
    const resp = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &resp);
    var reply_chunk: [12000]u8 = @splat('r');
    try ctWrite(&asw.interface, .data, 0, 1, &reply_chunk);
    try ctWrite(&asw.interface, .data, 0, 1, &reply_chunk);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, 1, &reply_chunk);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    _ = try s.readEvent(arena_state.allocator());
    for (0..3) |_| _ = try s.readEvent(arena_state.allocator());

    const ping: [8]u8 = @splat(0x42);
    try ctWrite(&asw.interface, .ping, 0, 0, &ping);

    var saw_conn_wu = false;
    var saw_stream_wu = false;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update) {
            if (f.hdr.sid == 0) saw_conn_wu = true else saw_stream_wu = true;
        }
        if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0)) break;
    }
    try testing.expect(saw_conn_wu);
    try testing.expect(!saw_stream_wu);
}

test "keepalive bounds mid-payload stall and deinit wakes promptly under long keepalive" {
    const io = testing.io;
    {
        // Part A: mid-payload stall is killed by keepalive_timeout_ms.
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();
        client.setKeepalive(5_000, 120);

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s = try client.openStream(.{ .path = "/stall-body" }, true);
        defer s.close();
        const resp = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &resp);
        // Announce a 10-byte DATA frame, send only 2 bytes of payload, then stall.
        var hdr: [11]u8 = undefined;
        p2.putHeader(hdr[0..9], 10, .data, p2.flag_end_stream, 1);
        hdr[9] = 'a';
        hdr[10] = 'b';
        try asw.interface.writeAll(&hdr);
        try asw.interface.flush();

        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        _ = try s.readEvent(arena_state.allocator()); // .headers
        const start = Io.Timestamp.now(io, .awake).nanoseconds;
        try testing.expectError(error.ConnectionClosed, s.readEvent(arena_state.allocator()));
        const elapsed_ms = @divFloor(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 2_000);
    }
    {
        // Part B: deinit wakes within reader_wake_ms (~50ms) even when keepalive_time_ms is 60s
        // and the socket was NOT closed beforehand.
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        client.setKeepalive(60_000, 60_000);

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);
        Io.sleep(io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};

        const start = Io.Timestamp.now(io, .awake).nanoseconds;
        client.deinit();
        const elapsed_ms = @divFloor(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }
}

test "Client.writeFrame poisons subsequent writes after a partial write failure" {
    const FailAfter5 = struct {
        written: usize = 0,
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            _ = splat;
            const self: *@This() = @fieldParentPtr("writer", w);
            const chunk = data[0];
            if (self.written + chunk.len > 5) return error.WriteFailed;
            self.written += chunk.len;
            return chunk.len;
        }
    };
    var sink: FailAfter5 = .{
        .writer = .{
            .buffer = &.{},
            .vtable = &.{ .drain = FailAfter5.drain },
        },
    };
    var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
    var client: Client = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .r = &dummy_r,
        .w = &sink.writer,
        .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
    };
    defer client.dec.deinit();

    const zero_ping: [8]u8 = @splat(0);
    try testing.expectError(error.WriteFailed, client.writeFrame(.ping, 0, 0, &zero_ping));
    try testing.expect(client.fw.broken);
    try testing.expectError(error.WriteFailed, client.writeFrame(.settings, p2.flag_ack, 0, ""));
}

test "client rejects te in response headers/trailers and non-tchar header names (#37)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Stream 1: response headers containing `te: trailers` -> RST(PROTOCOL_ERROR).
    {
        const s = try client.openStream(.{ .path = "/te-resp" }, true);
        defer s.close();
        var blk: std.ArrayList(u8) = .empty;
        try blk.append(arena, 0x88); // :status 200
        try hpack.Encoder.encodeTrailersUnchecked(arena, &blk, &.{.{ .name = "te", .value = "trailers" }});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, blk.items);
        const ev = try s.readEvent(arena);
        try testing.expect(ev == .rst);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev.rst.code);
    }

    // Stream 3: response trailers containing `te: trailers` -> RST(PROTOCOL_ERROR).
    {
        const s = try client.openStream(.{ .path = "/te-trailer" }, true);
        defer s.close();
        const ok200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s.id, &ok200);
        const ev1 = try s.readEvent(arena);
        try testing.expect(ev1 == .headers);

        var tblk: std.ArrayList(u8) = .empty;
        try hpack.Encoder.encodeTrailersUnchecked(arena, &tblk, &.{.{ .name = "te", .value = "trailers" }});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, tblk.items);
        const ev2 = try s.readEvent(arena);
        try testing.expect(ev2 == .rst);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev2.rst.code);
    }

    // Stream 5: response header name containing delimiter `;` -> RST(PROTOCOL_ERROR).
    {
        const s = try client.openStream(.{ .path = "/bad-tchar" }, true);
        defer s.close();
        var blk: std.ArrayList(u8) = .empty;
        try blk.append(arena, 0x88); // :status 200
        try hpack.Encoder.encodeTrailersUnchecked(arena, &blk, &.{.{ .name = "bad;hdr", .value = "x" }});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, blk.items);
        const ev = try s.readEvent(arena);
        try testing.expect(ev == .rst);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.protocol_error)), ev.rst.code);
    }
}

test "client catches intermediate SETTINGS_INITIAL_WINDOW_SIZE overflow in one frame (#38)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);

    const s = try client.openStream(.{ .path = "/order" }, false);
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff - 65535, .big);
    try ctWrite(&asw.interface, .window_update, 0, 1, &wu);

    // One SETTINGS frame: raise to 65536 (overflows stream 1 past 2^31-1!), then
    // immediately lower back to 65535. RFC 9113 §6.5 requires in-order application.
    var st: [12]u8 = undefined;
    p2.putSetting(st[0..6], p2.set_initial_window_size, 65536);
    p2.putSetting(st[6..12], p2.set_initial_window_size, 65535);
    try ctWrite(&asw.interface, .settings, 0, 0, &st);

    try waitDead(io, &client, 3000);
    const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), code);
    s.close();
    client.deinit();
}

test "client initWithConfig advertises receive windows, accepts >64KiB in flight, and batches/coalesces WINDOW_UPDATE (#39)" {
    const io = testing.io;
    // Part A: handshake advertises INITIAL_WINDOW_SIZE, MAX_HEADER_LIST_SIZE, and stream-0 WINDOW_UPDATE.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .connection_window_size = 1 << 20,
            .initial_window_size = 512 * 1024,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [65536]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);

        var settings = try ctRead(testing.allocator, &asr.interface);
        defer settings.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.settings, settings.hdr.ftype);
        var adv_iw: ?u32 = null;
        var adv_mhls: ?u32 = null;
        var i: usize = 0;
        while (i + 6 <= settings.payload.len) : (i += 6) {
            const id = std.mem.readInt(u16, settings.payload[i..][0..2], .big);
            const val = std.mem.readInt(u32, settings.payload[i + 2 ..][0..4], .big);
            if (id == p2.set_initial_window_size) adv_iw = val;
            if (id == p2.set_max_header_list_size) adv_mhls = val;
        }
        try testing.expectEqual(@as(?u32, 512 * 1024), adv_iw);
        try testing.expectEqual(@as(?u32, @intCast(hpack.default_max_header_list_size)), adv_mhls);

        try ctWrite(&asw.interface, .settings, 0, 0, "");
        var conn_incr: ?u32 = null;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
                conn_incr = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
            }
            if (f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0)) break;
        }
        try testing.expectEqual(@as(?u32, (1 << 20) - 65535), conn_incr);

        // Push 6 × 16 KiB = 96 KiB BEFORE the caller consumes anything: must succeed.
        const s = try client.openStream(.{ .path = "/big" }, true);
        defer s.close();
        var hf = try ctRead(testing.allocator, &asr.interface);
        defer hf.deinit(testing.allocator);
        const resp = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, hf.hdr.sid, &resp);
        var chunk: [16384]u8 = @splat('z');
        for (0..6) |_| try ctWrite(&asw.interface, .data, 0, hf.hdr.sid, &chunk);
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, hf.hdr.sid, "");
        Io.sleep(io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch {};

        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var got: usize = 0;
        while (true) {
            switch (try s.readEvent(arena_state.allocator())) {
                .data => |d| {
                    got += d.payload.len;
                    if (d.end_stream) break;
                },
                .headers => |h| if (h.end_stream) break,
                .rst, .goaway => return error.UnexpectedStreamEnd,
            }
            _ = arena_state.reset(.retain_capacity);
        }
        try testing.expectEqual(@as(usize, 6 * 16384), got);
    }

    // Part B: writeWindowUpdates coalesces conn + stream WINDOW_UPDATE into 1 flush.
    {
        const FlushCounter = struct {
            flushes: usize = 0,
            bytes: std.ArrayList(u8) = .empty,
            writer: Io.Writer,

            fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
                const self: *@This() = @fieldParentPtr("writer", w);
                var total: usize = 0;
                if (w.end > 0) {
                    self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                    w.end = 0;
                }
                if (data.len > 0) {
                    for (data[0 .. data.len - 1]) |s| {
                        self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                        total += s.len;
                    }
                    const last = data[data.len - 1];
                    for (0..splat) |_| {
                        self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                        total += last.len;
                    }
                }
                self.flushes += 1;
                return total;
            }
        };
        var buf: [256]u8 = undefined;
        var fc: FlushCounter = .{
            .writer = .{ .buffer = &buf, .vtable = &.{ .drain = FlushCounter.drain } },
        };
        defer fc.bytes.deinit(testing.allocator);
        var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
        var client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &fc.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .cfg = .{ .connection_window_size = 65535, .initial_window_size = 65535 },
            .conn_recv_window = 65535,
        };
        defer client.dec.deinit();
        defer client.streams.deinit(testing.allocator);

        const st = try testing.allocator.create(Stream);
        defer testing.allocator.destroy(st);
        st.* = .{ .client = &client, .id = 1, .send_window = 65535, .recv_window = 65535 };
        try client.streams.put(testing.allocator, 1, st);
        defer _ = client.streams.remove(1);

        // Consuming 10000 B (< 32767 half-window) emits 0 flushes / 0 WINDOW_UPDATEs.
        client.conn_recv_window -= 40000;
        st.recv_window -= 40000;
        client.replenish(1, 10000);
        try testing.expectEqual(@as(usize, 0), fc.flushes);
        client.replenish(1, 10000);
        try testing.expectEqual(@as(usize, 0), fc.flushes);

        // Consuming another 20000 B (total 40000 B >= 32767) emits BOTH conn + stream
        // WINDOW_UPDATE frames (2 × 13 = 26 bytes) in ONE single flush!
        client.replenish(1, 20000);
        try testing.expectEqual(@as(usize, 1), fc.flushes);
        try testing.expectEqual(@as(usize, 26), fc.bytes.items.len);
        const f1 = p2.parseHeader(fc.bytes.items[0..9]);
        const f2 = p2.parseHeader(fc.bytes.items[13..22]);
        try testing.expectEqual(p2.FrameType.window_update, f1.ftype);
        try testing.expectEqual(@as(u31, 0), f1.sid);
        try testing.expectEqual(@as(u32, 40000), std.mem.readInt(u32, fc.bytes.items[9..13], .big));
        try testing.expectEqual(p2.FrameType.window_update, f2.ftype);
        try testing.expectEqual(@as(u31, 1), f2.sid);
        try testing.expectEqual(@as(u32, 40000), std.mem.readInt(u32, fc.bytes.items[22..26], .big));
    }
}

test "idle client without keepalive does not poll every 50ms and wakes promptly on deinit (#40)" {
    const CountingReader = struct {
        inner: *Io.Reader,
        calls: std.atomic.Value(usize) = .init(0),
        reader: Io.Reader,

        fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            _ = self.calls.fetchAdd(1, .monotonic);
            return self.inner.stream(w, limit);
        }

        fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            _ = self.calls.fetchAdd(1, .monotonic);
            return self.inner.readVec(data);
        }
    };

    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var counting: CountingReader = .{
        .inner = &csr.interface,
        .reader = .{
            .buffer = &.{},
            .seek = 0,
            .end = 0,
            .vtable = &.{ .stream = CountingReader.stream, .readVec = CountingReader.readVec },
        },
    };
    var client: Client = undefined;
    try client.init(io, testing.allocator, &counting.reader, &csw.interface);

    var arbuf: [4096]u8 = undefined;
    var awbuf: [4096]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    // Wait until handshake ack is sent and reader settles into idle wait.
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }
    Io.sleep(io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};
    const calls_before = counting.calls.load(.acquire);

    // Remain idle for 250 ms: old 50 ms polling loop caused ~5 extra readVec calls;
    // event-driven wakeup must cause 0 additional calls!
    Io.sleep(io, .{ .nanoseconds = 250 * std.time.ns_per_ms }, .awake) catch {};
    const calls_after_idle = counting.calls.load(.acquire);
    try testing.expectEqual(calls_before, calls_after_idle);

    // Enabling/reconfiguring keepalive and sending a keepalive PING must ALSO
    // never cancel or re-invoke the live `readVec` (PR #43 review #2).
    client.setKeepalive(60, 500);
    Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    client.setKeepalive(50, 500);
    var ping_frame = try ctRead(testing.allocator, &asr.interface);
    defer ping_frame.deinit(testing.allocator);
    try testing.expectEqual(p2.FrameType.ping, ping_frame.hdr.ftype);
    try testing.expectEqual(@as(u8, 0), ping_frame.hdr.flags & p2.flag_ack);
    try testing.expectEqual(calls_before, counting.calls.load(.acquire));

    // Reply with PING(ACK); the uninterrupted readVec receives it cleanly.
    try ctWrite(&asw.interface, .ping, p2.flag_ack, 0, ping_frame.payload);
    Io.sleep(io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!client.dead.load(.acquire));

    // deinit must still wake and join promptly without closing the socket beforehand.
    const start = Io.Timestamp.now(io, .awake).nanoseconds;
    client.deinit();
    const elapsed_ms = @divFloor(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 500);
}

test "client flushes sub-threshold connection credit on stream end and removeStream" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [8192]u8 = undefined;
    var cwbuf: [8192]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    // Default 1 MiB connection window -> half-window threshold is 512 KiB.
    try client.init(io, testing.allocator, &csr.interface, &csw.interface);
    defer client.deinit();

    var arbuf: [8192]u8 = undefined;
    var awbuf: [65536]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshake(&asr.interface, &asw.interface);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Stream 1: receive 24 KiB (< 512 KiB threshold) with END_STREAM on the 2nd frame.
    const s1 = try client.openStream(.{ .path = "/sub-threshold" }, true);
    var req1 = try ctRead(testing.allocator, &asr.interface);
    req1.deinit(testing.allocator);
    const ok200 = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s1.id, &ok200);
    var chunk: [12000]u8 = @splat('c');
    try ctWrite(&asw.interface, .data, 0, s1.id, &chunk);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, s1.id, &chunk);

    _ = try s1.readEvent(arena); // headers
    _ = try s1.readEvent(arena); // chunk 1 (stream still open -> batched)
    _ = try s1.readEvent(arena); // chunk 2 (remote_closed -> flushes all 24000 B conn credit!)
    s1.close();

    const ping: [8]u8 = @splat(0x55);
    try ctWrite(&asw.interface, .ping, 0, 0, &ping);
    var conn_wu: u32 = 0;
    var stream_wu: u32 = 0;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update) {
            const incr = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
            if (f.hdr.sid == 0) conn_wu += incr else stream_wu += incr;
        }
        if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0)) break;
    }
    try testing.expectEqual(@as(u32, 24000), conn_wu);
    try testing.expectEqual(@as(u32, 0), stream_wu);

    // Stream 3: peer sends 12000 B (not END_STREAM), caller consumes nothing and closes.
    // `removeStream` must flush the 12000 B immediately instead of stranding it.
    const s3 = try client.openStream(.{ .path = "/unconsumed" }, true);
    var req3 = try ctRead(testing.allocator, &asr.interface);
    req3.deinit(testing.allocator);
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s3.id, &ok200);
    try ctWrite(&asw.interface, .data, 0, s3.id, &chunk);
    // Fence via PING so readerLoop definitely queued the 12000 B before s3.close().
    try ctWrite(&asw.interface, .ping, 0, 0, &ping);
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        const is_pong = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_pong) break;
    }
    s3.close();

    try ctWrite(&asw.interface, .ping, 0, 0, &ping);
    var conn_wu2: u32 = 0;
    while (true) {
        var f = try ctRead(testing.allocator, &asr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
            conn_wu2 += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
        }
        if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0)) break;
    }
    try testing.expectEqual(@as(u32, 12000), conn_wu2);
}

test "waitReadChunk prioritizes real transport read errors over concurrent dead wakeup" {
    const ErrReader = struct {
        err: Io.Reader.Error,
        reader: Io.Reader,
        fn stream(r: *Io.Reader, _: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            return self.err;
        }
        fn readVec(r: *Io.Reader, _: [][]u8) Io.Reader.Error!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            return self.err;
        }
    };
    var dummy_w: Io.Writer = .{ .buffer = &.{}, .vtable = undefined };
    var dst: [9]u8 = undefined;
    const now = Io.Timestamp.now(testing.io, .awake).nanoseconds;

    // Case 1: `.work` fails with ReadFailed while connection is live -> ReadFailed.
    {
        var fr: ErrReader = .{
            .err = error.ReadFailed,
            .reader = .{
                .buffer = &.{},
                .seek = 0,
                .end = 0,
                .vtable = &.{ .stream = ErrReader.stream, .readVec = ErrReader.readVec },
            },
        };
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &fr.reader,
            .w = &dummy_w,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        defer client.dec.deinit();
        try testing.expectError(error.ReadFailed, client.waitReadChunk(&dst, false, now));
    }

    // Case 2: `.work` returns EndOfStream even while `dead == true` -> EndOfStream wins.
    {
        var fr: ErrReader = .{
            .err = error.EndOfStream,
            .reader = .{
                .buffer = &.{},
                .seek = 0,
                .end = 0,
                .vtable = &.{ .stream = ErrReader.stream, .readVec = ErrReader.readVec },
            },
        };
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &fr.reader,
            .w = &dummy_w,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .dead = .init(true),
        };
        defer client.dec.deinit();
        try testing.expectError(error.EndOfStream, client.waitReadChunk(&dst, false, now));
    }
}

test "setKeepalive(0, 0) clears stale ping_outstanding before later re-enable" {
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    const c_stream: net.Stream = .{ .socket = .{
        .handle = fds[0],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    const s_stream: net.Stream = .{ .socket = .{
        .handle = fds[1],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var srbuf: [4096]u8 = undefined;
    var swbuf: [4096]u8 = undefined;
    var cr = c_stream.reader(testing.io, &crbuf);
    var cw = c_stream.writer(testing.io, &cwbuf);
    var sr = s_stream.reader(testing.io, &srbuf);
    var sw = s_stream.writer(testing.io, &swbuf);

    var client: Client = undefined;
    try client.initWithConfig(testing.io, testing.allocator, &cr.interface, &cw.interface, .{
        .keepalive_time_ms = 40,
        .keepalive_timeout_ms = 2_000,
    });
    defer client.deinit();

    // Complete server handshake (preface + SETTINGS) and wait for keepalive PING
    // without replying, so `ping_outstanding` becomes true.
    try ctHandshake(&sr.interface, &sw.interface);
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        const is_ping = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack == 0);
        f.deinit(testing.allocator);
        if (is_ping) break;
    }
    try testing.expect(client.ping_outstanding.load(.acquire));

    // Disable keepalive; watcher must clear ping_outstanding.
    client.setKeepalive(0, 0);
    var waited: usize = 0;
    while (client.ping_outstanding.load(.acquire) and waited < 200) : (waited += 1) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expect(!client.ping_outstanding.load(.acquire));

    // Re-enable with a long idle cadence (5s) and tiny timeout (20ms): if
    // ping_outstanding had stayed true, the connection would die in ~20ms.
    client.setKeepalive(5_000, 20);
    Io.sleep(testing.io, .{ .nanoseconds = 80 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!client.dead.load(.acquire));
}

test "openStreamWithBody coalesces HEADERS + DATA (+ END_STREAM) into a single flush (#44)" {
    const CountingWriter = struct {
        flushes: usize = 0,
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            var total: usize = 0;
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            self.flushes += 1;
            return total;
        }
    };

    const parseWireFrames = struct {
        fn check(
            wire: []const u8,
            expect_sid: u31,
            expect_hdr_es: bool,
            expect_body: []const u8,
            expect_data_es: bool,
            expect_data_frames: usize,
        ) !void {
            var pos: usize = 0;
            var hdr_seen = false;
            var data_frames: usize = 0;
            var reassembled: std.ArrayList(u8) = .empty;
            defer reassembled.deinit(testing.allocator);

            while (pos < wire.len) {
                try testing.expect(pos + 9 <= wire.len);
                const fh = p2.parseHeader(wire[pos..][0..9]);
                pos += 9;
                try testing.expect(pos + fh.length <= wire.len);
                const payload = wire[pos .. pos + fh.length];
                pos += fh.length;
                try testing.expectEqual(expect_sid, fh.sid);
                if (!hdr_seen) {
                    try testing.expectEqual(p2.FrameType.headers, fh.ftype);
                    try testing.expect((fh.flags & p2.flag_end_headers) != 0);
                    try testing.expectEqual(expect_hdr_es, (fh.flags & p2.flag_end_stream) != 0);
                    hdr_seen = true;
                } else {
                    try testing.expectEqual(p2.FrameType.data, fh.ftype);
                    try testing.expect(payload.len <= 16384);
                    data_frames += 1;
                    const is_last = pos == wire.len;
                    const has_es = (fh.flags & p2.flag_end_stream) != 0;
                    if (is_last) {
                        try testing.expectEqual(expect_data_es, has_es);
                    } else {
                        try testing.expect(!has_es);
                    }
                    try reassembled.appendSlice(testing.allocator, payload);
                }
            }
            try testing.expect(hdr_seen);
            try testing.expectEqual(expect_data_frames, data_frames);
            try testing.expectEqualSlices(u8, expect_body, reassembled.items);
        }
    }.check;

    const wbuf = try testing.allocator.alloc(u8, 128 * 1024);
    defer testing.allocator.free(wbuf);
    var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };

    // Case 1: empty body + end_stream -> 1 flush, HEADERS(END_STREAM) only.
    {
        var cw: CountingWriter = .{ .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
        defer cw.bytes.deinit(testing.allocator);
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &cw.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        defer client.deinit();

        const st = try client.openStreamWithBody(.{ .method = "GET", .path = "/empty" }, "", true);
        try testing.expectEqual(@as(usize, 1), cw.flushes);
        try testing.expect(st.local_closed.load(.acquire));
        try parseWireFrames(cw.bytes.items, 1, true, "", false, 0);
    }

    // Case 2: small unary body + end_stream -> 1 flush, HEADERS + DATA(END_STREAM).
    {
        var cw: CountingWriter = .{ .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
        defer cw.bytes.deinit(testing.allocator);
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &cw.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        defer client.deinit();

        const payload = "hello grpc";
        const st = try client.openStreamWithBody(.{ .method = "POST", .path = "/svc/Echo" }, payload, true);
        try testing.expectEqual(@as(usize, 1), cw.flushes);
        try testing.expect(st.local_closed.load(.acquire));
        try testing.expectEqual(p2.default_window - @as(i64, payload.len), st.send_window);
        try testing.expectEqual(p2.default_window - @as(i64, payload.len), client.conn_send_window);
        try parseWireFrames(cw.bytes.items, 1, false, payload, true, 1);
    }

    // Case 3: multi-frame body (36000 B <= 64 KiB batch cap & 65535 window) -> 1 flush, 1 HEADERS + 3 DATA.
    {
        var cw: CountingWriter = .{ .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
        defer cw.bytes.deinit(testing.allocator);
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &cw.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        defer client.deinit();

        const body = try testing.allocator.alloc(u8, 36_000);
        defer testing.allocator.free(body);
        for (body, 0..) |*b, idx| b.* = @truncate(idx);

        const st = try client.openStreamWithBody(.{ .method = "POST", .path = "/multi" }, body, true);
        try testing.expectEqual(@as(usize, 1), cw.flushes);
        try testing.expect(st.local_closed.load(.acquire));
        try testing.expectEqual(p2.default_window - @as(i64, @intCast(body.len)), st.send_window);
        try parseWireFrames(cw.bytes.items, 1, false, body, true, 3);
    }

    // Case 4: initial payload with end_stream=false -> 1 flush, stream stays open for later send().
    {
        var cw: CountingWriter = .{ .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
        defer cw.bytes.deinit(testing.allocator);
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &cw.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        defer client.deinit();

        const st = try client.openStreamWithBody(.{ .method = "POST", .path = "/bidi" }, "head", false);
        try testing.expectEqual(@as(usize, 1), cw.flushes);
        try testing.expect(!st.local_closed.load(.acquire));
        try parseWireFrames(cw.bytes.items, 1, false, "head", false, 1);

        try st.send("-tail", true);
        try testing.expectEqual(@as(usize, 2), cw.flushes);
        try testing.expect(st.local_closed.load(.acquire));
        try parseWireFrames(cw.bytes.items, 1, false, "head-tail", true, 2);
    }
}

test "Stream.send batches multi-frame DATA into bounded single-flush writes (#44)" {
    const CountingWriter = struct {
        flushes: usize = 0,
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            var total: usize = 0;
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            self.flushes += 1;
            return total;
        }
    };

    const wbuf = try testing.allocator.alloc(u8, 128 * 1024);
    defer testing.allocator.free(wbuf);
    var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
    var cw: CountingWriter = .{ .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
    defer cw.bytes.deinit(testing.allocator);

    var client: Client = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .r = &dummy_r,
        .w = &cw.writer,
        .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        .conn_send_window = 256 * 1024,
        .peer_initial_window = .init(256 * 1024),
    };
    defer client.deinit();

    const st = try client.openStream(.{ .method = "POST", .path = "/upload" }, false);
    cw.flushes = 0;
    cw.bytes.clearRetainingCapacity();

    // 40000 B fits inside one 64 KiB batch -> 1 flush, 3 DATA frames (16384 + 16384 + 7232).
    const chunk1 = try testing.allocator.alloc(u8, 40_000);
    defer testing.allocator.free(chunk1);
    for (chunk1, 0..) |*b, idx| b.* = @truncate(idx);
    try st.send(chunk1, false);
    try testing.expectEqual(@as(usize, 1), cw.flushes);

    var pos: usize = 0;
    var frames: usize = 0;
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    while (pos < cw.bytes.items.len) {
        const fh = p2.parseHeader(cw.bytes.items[pos..][0..9]);
        pos += 9;
        try testing.expectEqual(p2.FrameType.data, fh.ftype);
        try testing.expect(fh.length <= 16384);
        try testing.expect((fh.flags & p2.flag_end_stream) == 0);
        try got.appendSlice(testing.allocator, cw.bytes.items[pos .. pos + fh.length]);
        pos += fh.length;
        frames += 1;
    }
    try testing.expectEqual(@as(usize, 3), frames);
    try testing.expectEqualSlices(u8, chunk1, got.items);

    // 140000 B splits across 3 bounded 64 KiB batches (65536 + 65536 + 8928) -> 3 flushes, 9 frames.
    cw.flushes = 0;
    cw.bytes.clearRetainingCapacity();
    got.clearRetainingCapacity();
    const chunk2 = try testing.allocator.alloc(u8, 140_000);
    defer testing.allocator.free(chunk2);
    for (chunk2, 0..) |*b, idx| b.* = @truncate(idx *% 3);
    try st.send(chunk2, true);
    try testing.expectEqual(@as(usize, 3), cw.flushes);
    try testing.expect(st.local_closed.load(.acquire));

    pos = 0;
    frames = 0;
    while (pos < cw.bytes.items.len) {
        const fh = p2.parseHeader(cw.bytes.items[pos..][0..9]);
        pos += 9;
        try testing.expectEqual(p2.FrameType.data, fh.ftype);
        try testing.expect(fh.length <= 16384);
        const is_last = pos + fh.length == cw.bytes.items.len;
        try testing.expectEqual(is_last, (fh.flags & p2.flag_end_stream) != 0);
        try got.appendSlice(testing.allocator, cw.bytes.items[pos .. pos + fh.length]);
        pos += fh.length;
        frames += 1;
    }
    try testing.expectEqual(@as(usize, 9), frames);
    try testing.expectEqualSlices(u8, chunk2, got.items);
}

test "openStreamWithBody handles zero/partial initial window and cleans up on remainder reset (#44)" {
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    const c_stream: net.Stream = .{ .socket = .{
        .handle = fds[0],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    const s_stream: net.Stream = .{ .socket = .{
        .handle = fds[1],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    var crbuf: [8192]u8 = undefined;
    var cwbuf: [8192]u8 = undefined;
    var srbuf: [8192]u8 = undefined;
    var swbuf: [8192]u8 = undefined;
    var cr = c_stream.reader(testing.io, &crbuf);
    var cw = c_stream.writer(testing.io, &cwbuf);
    var sr = s_stream.reader(testing.io, &srbuf);
    var sw = s_stream.writer(testing.io, &swbuf);

    var client: Client = undefined;
    try client.init(testing.io, testing.allocator, &cr.interface, &cw.interface);
    defer client.deinit();

    try ctHandshake(&sr.interface, &sw.interface);
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const setPeerInitWin = struct {
        fn send(r: *Io.Reader, w: *Io.Writer, iw: u32) !void {
            var sp: [6]u8 = undefined;
            p2.putSetting(&sp, p2.set_initial_window_size, iw);
            try ctWrite(w, .settings, 0, 0, &sp);
            while (true) {
                var f = try ctRead(testing.allocator, r);
                const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
                f.deinit(testing.allocator);
                if (is_ack) break;
            }
        }
    }.send;

    const Opener = struct {
        client: *Client,
        path: []const u8,
        body: []const u8,
        stream: ?*Stream = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            if (self.client.openStreamWithBody(.{ .method = "POST", .path = self.path }, self.body, true)) |s| {
                self.stream = s;
            } else |e| {
                self.err = e;
            }
        }
    };

    // Part A: initial window == 0 -> HEADERS flushes, DATA waits for WINDOW_UPDATE.
    try setPeerInitWin(&sr.interface, &sw.interface, 0);
    {
        var op: Opener = .{ .client = &client, .path = "/zero-win", .body = "deferred-payload" };
        const th = try std.Thread.spawn(.{}, Opener.run, .{&op});

        var h = try ctRead(testing.allocator, &sr.interface);
        defer h.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.headers, h.hdr.ftype);
        try testing.expect((h.hdr.flags & p2.flag_end_stream) == 0);
        const sid = h.hdr.sid;

        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 1024, .big);
        try ctWrite(&sw.interface, .window_update, 0, sid, &wu);

        var d = try ctRead(testing.allocator, &sr.interface);
        defer d.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.data, d.hdr.ftype);
        try testing.expectEqual(sid, d.hdr.sid);
        try testing.expect((d.hdr.flags & p2.flag_end_stream) != 0);
        try testing.expectEqualStrings("deferred-payload", d.payload);

        th.join();
        try testing.expect(op.err == null);
        const s = op.stream.?;
        try testing.expect(s.local_closed.load(.acquire));
        const ok200 = [_]u8{0x88};
        try ctWrite(&sw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, sid, &ok200);
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        _ = try s.readEvent(arena.allocator());
        s.close();
    }

    // Part B: partial initial window (8 B) -> HEADERS + 8 B coalesced, tail sent after WINDOW_UPDATE.
    try setPeerInitWin(&sr.interface, &sw.interface, 8);
    {
        var op: Opener = .{ .client = &client, .path = "/partial-win", .body = "01234567abcdefgh" };
        const th = try std.Thread.spawn(.{}, Opener.run, .{&op});

        var h = try ctRead(testing.allocator, &sr.interface);
        defer h.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.headers, h.hdr.ftype);
        try testing.expect((h.hdr.flags & p2.flag_end_stream) == 0);
        const sid = h.hdr.sid;

        var d1 = try ctRead(testing.allocator, &sr.interface);
        defer d1.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.data, d1.hdr.ftype);
        try testing.expect((d1.hdr.flags & p2.flag_end_stream) == 0);
        try testing.expectEqualStrings("01234567", d1.payload);

        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 1024, .big);
        try ctWrite(&sw.interface, .window_update, 0, sid, &wu);

        var d2 = try ctRead(testing.allocator, &sr.interface);
        defer d2.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.data, d2.hdr.ftype);
        try testing.expect((d2.hdr.flags & p2.flag_end_stream) != 0);
        try testing.expectEqualStrings("abcdefgh", d2.payload);

        th.join();
        try testing.expect(op.err == null);
        const s = op.stream.?;
        const ok200 = [_]u8{0x88};
        try ctWrite(&sw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, sid, &ok200);
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        _ = try s.readEvent(arena.allocator());
        s.close();
    }

    // Part C: remainder send interrupted by RST_STREAM -> returns StreamReset & reclaims stream + slot.
    try setPeerInitWin(&sr.interface, &sw.interface, 4);
    {
        var op: Opener = .{ .client = &client, .path = "/rst-tail", .body = "0123blocked-tail" };
        const th = try std.Thread.spawn(.{}, Opener.run, .{&op});

        var h = try ctRead(testing.allocator, &sr.interface);
        defer h.deinit(testing.allocator);
        const sid = h.hdr.sid;
        var d1 = try ctRead(testing.allocator, &sr.interface);
        defer d1.deinit(testing.allocator);
        try testing.expectEqualStrings("0123", d1.payload);

        var rst: [4]u8 = undefined;
        std.mem.writeInt(u32, &rst, @backingInt(p2.ErrorCode.cancel), .big);
        try ctWrite(&sw.interface, .rst_stream, 0, sid, &rst);

        th.join();
        try testing.expectEqual(@as(?anyerror, error.StreamReset), op.err);
        try testing.expect(op.stream == null);

        client.streams_mu.lockUncancelable(testing.io);
        const remaining_streams = client.streams.count();
        client.streams_mu.unlock(testing.io);
        try testing.expectEqual(@as(usize, 0), remaining_streams);

        client.admit_mu.lockUncancelable(testing.io);
        const active = client.active_streams;
        client.admit_mu.unlock(testing.io);
        try testing.expectEqual(@as(u32, 0), active);
    }
}

const GateAlloc = struct {
    child: std.mem.Allocator,
    io: Io,
    armed: std.atomic.Value(bool) = .init(false),
    gate_open: std.atomic.Value(bool) = .init(false),
    closed_count: std.atomic.Value(u32) = .init(0),
    expect_closed: u32 = 0,
    deinit_tid: std.Thread.Id = undefined,
    mu: Io.Mutex = .init,
    freed: std.AutoHashMapUnmanaged(usize, void) = .empty,
    gate_hits: std.atomic.Value(u32) = .init(0),

    fn allocator(self: *GateAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *GateAlloc = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, alignment, ret_addr);
        if (p) |ptr| {
            if (len == @sizeOf(Stream)) {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                _ = self.freed.remove(@intFromPtr(ptr));
            }
        }
        return p;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *GateAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *GateAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *GateAlloc = @ptrCast(@alignCast(ctx));
        const is_stream = memory.len == @sizeOf(Stream);
        if (is_stream) {
            const addr = @intFromPtr(memory.ptr);
            {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                if (self.freed.contains(addr)) {
                    @panic("double free of *Stream (Client.deinit free loop raced Stream.close)");
                }
                self.freed.put(std.heap.page_allocator, addr, {}) catch @panic("oom");
            }
        }
        if (is_stream and self.armed.load(.acquire) and std.Thread.getCurrentId() == self.deinit_tid and self.gate_hits.load(.acquire) == 0) {
            self.gate_hits.store(1, .release);
            self.gate_open.store(true, .release);
            var spins: u32 = 0;
            while (self.closed_count.load(.acquire) < self.expect_closed and spins < 300) : (spins += 1) {
                Io.sleep(self.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
            }
        }
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

const ReproCtx = struct { s: *Stream, g: *GateAlloc, err: ?anyerror = null };

fn reproCloser(ctx: *ReproCtx) void {
    const payload = @as([16]u8, @splat('x'));
    ctx.s.send(&payload, false) catch |e| {
        ctx.err = e;
    };
    while (!ctx.g.gate_open.load(.acquire)) std.atomic.spinLoopHint();
    ctx.s.close();
    _ = ctx.g.closed_count.fetchAdd(1, .release);
}

test "Client.deinit stream free loop does not double-free or race Stream.close (#46)" {
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    var accepted = try srv.accept(io);

    var gate = GateAlloc{ .child = testing.allocator, .io = io };
    var crbuf: [65536]u8 = undefined;
    var cwbuf: [65536]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.initWithConfig(io, gate.allocator(), &csr.interface, &csw.interface, .{ .connection_window_size = 65535 });

    var arbuf: [65536]u8 = undefined;
    var awbuf: [65536]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshakeFloor(&asr.interface, &asw.interface);
    var ack1 = try ctRead(testing.allocator, &asr.interface);
    ack1.deinit(testing.allocator);

    // Zero initial stream window so every send() parks in send_cond.
    var iw: [6]u8 = undefined;
    p2.putSetting(&iw, p2.set_initial_window_size, 0);
    try ctWrite(&asw.interface, .settings, 0, 0, &iw);
    var ack2 = try ctRead(testing.allocator, &asr.interface);
    ack2.deinit(testing.allocator);

    const m = 6;
    var ctxs: [m]ReproCtx = undefined;
    var ths: [m]std.Thread = undefined;
    for (0..m) |i| {
        const s = try client.openStream(.{ .path = "/x" }, false);
        ctxs[i] = .{ .s = s, .g = &gate };
    }
    for (0..m) |i| ths[i] = try std.Thread.spawn(.{}, reproCloser, .{&ctxs[i]});
    Io.sleep(io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch {};

    gate.armed.store(true, .release);
    gate.deinit_tid = std.Thread.getCurrentId();
    gate.expect_closed = m;
    client.deinit();
    for (0..m) |i| ths[i].join();
    for (0..m) |i| try testing.expectEqual(@as(?anyerror, error.ConnectionClosed), ctxs[i].err);

    cstream.close(io);
    accepted.close(io);
    gate.freed.deinit(std.heap.page_allocator);
}

test "Client.deinit waits for an already in-flight Stream.close before returning (#46)" {
    const PauseFreeAlloc = struct {
        child: std.mem.Allocator,
        io: Io,
        armed: std.atomic.Value(bool) = .init(false),
        in_free: std.atomic.Value(bool) = .init(false),

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawAlloc(len, alignment, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawResize(memory, alignment, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawRemap(memory, alignment, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (memory.len == @sizeOf(Stream) and self.armed.swap(false, .acq_rel)) {
                self.in_free.store(true, .release);
                Io.sleep(self.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};
            }
            self.child.rawFree(memory, alignment, ret_addr);
        }
    };

    const Closer = struct {
        s: *Stream,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.s.close();
            self.done.store(true, .release);
        }
    };

    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var palloc = PauseFreeAlloc{ .child = testing.allocator, .io = io };
    var crbuf: [16384]u8 = undefined;
    var cwbuf: [16384]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var csw = cstream.writer(io, &cwbuf);
    var client: Client = undefined;
    try client.initWithConfig(io, palloc.allocator(), &csr.interface, &csw.interface, .{ .connection_window_size = 65535 });

    var arbuf: [16384]u8 = undefined;
    var awbuf: [16384]u8 = undefined;
    var asr = accepted.reader(io, &arbuf);
    var asw = accepted.writer(io, &awbuf);
    try ctHandshakeFloor(&asr.interface, &asw.interface);
    var ack1 = try ctRead(testing.allocator, &asr.interface);
    ack1.deinit(testing.allocator);

    const s = try client.openStream(.{ .path = "/in-flight-close" }, true);
    var req_hdr = try ctRead(testing.allocator, &asr.interface);
    req_hdr.deinit(testing.allocator);

    // Queue an unconsumed response with DATA so `removeStream` has post-destroy
    // credit accounting work left after freeing `*Stream`.
    const ok200 = [_]u8{0x88};
    try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s.id, &ok200);
    try ctWrite(&asw.interface, .data, p2.flag_end_stream, s.id, "unconsumed");
    Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};

    palloc.armed.store(true, .release);
    var closer = Closer{ .s = s };
    const th = try std.Thread.spawn(.{}, Closer.run, .{&closer});
    while (!palloc.in_free.load(.acquire)) std.atomic.spinLoopHint();

    // `s.close()` was started legally BEFORE `deinit()` began and is currently
    // mid-flight inside `removeStream`; `deinit()` must wait for it to finish.
    client.deinit();
    try testing.expect(closer.done.load(.acquire));
    th.join();
}

test "Client.Config.max_frame_size advertises larger inbound limit, accepts >16KiB DATA, and rejects oversize" {
    const io = testing.io;
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    const c_stream: net.Stream = .{ .socket = .{
        .handle = fds[0],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    const s_stream: net.Stream = .{ .socket = .{
        .handle = fds[1],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    var crbuf: [65536]u8 = undefined;
    var cwbuf: [16384]u8 = undefined;
    var srbuf: [16384]u8 = undefined;
    var swbuf: [65536]u8 = undefined;
    var cr = c_stream.reader(io, &crbuf);
    var cw = c_stream.writer(io, &cwbuf);
    var sr = s_stream.reader(io, &srbuf);
    var sw = s_stream.writer(io, &swbuf);

    var client: Client = undefined;
    try client.initWithConfig(io, testing.allocator, &cr.interface, &cw.interface, .{
        .max_frame_size = 65536,
        .connection_window_size = 1 << 20,
        .initial_window_size = 1 << 20,
    });
    defer client.deinit();

    var pf: [p2.preface.len]u8 = undefined;
    try sr.interface.readSliceAll(&pf);
    var c_settings = try ctRead(testing.allocator, &sr.interface);
    defer c_settings.deinit(testing.allocator);
    var adv_mfs: ?u32 = null;
    var i: usize = 0;
    while (i + 6 <= c_settings.payload.len) : (i += 6) {
        const id = std.mem.readInt(u16, c_settings.payload[i..][0..2], .big);
        const val = std.mem.readInt(u32, c_settings.payload[i + 2 ..][0..4], .big);
        if (id == p2.set_max_frame_size) adv_mfs = val;
    }
    try testing.expectEqual(@as(?u32, 65536), adv_mfs);

    try ctWrite(&sw.interface, .settings, 0, 0, "");
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    // Stream 1: single 40,000-byte DATA frame (> 16384 default) succeeds cleanly.
    const s1 = try client.openStream(.{ .path = "/large-frame" }, true);
    var req1 = try ctRead(testing.allocator, &sr.interface);
    req1.deinit(testing.allocator);

    const ok200 = [_]u8{0x88};
    try ctWrite(&sw.interface, .headers, p2.flag_end_headers, s1.id, &ok200);
    const big_frame = try testing.allocator.alloc(u8, 40_000);
    defer testing.allocator.free(big_frame);
    for (big_frame, 0..) |*b, idx| b.* = @truncate(idx *% 9);
    try ctWrite(&sw.interface, .data, p2.flag_end_stream, s1.id, big_frame);

    var hdr_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer hdr_arena.deinit();
    const ev = try s1.readEvent(hdr_arena.allocator());
    try testing.expect(ev == .headers);

    const got = try testing.allocator.alloc(u8, 40_000);
    defer testing.allocator.free(got);
    var off: usize = 0;
    while (true) {
        var tmp: [16384]u8 = undefined;
        const n = try s1.readBody(&tmp);
        if (n == 0) break;
        @memcpy(got[off .. off + n], tmp[0..n]);
        off += n;
    }
    try testing.expectEqual(@as(usize, 40_000), off);
    try testing.expectEqualSlices(u8, big_frame, got);
    s1.close();

    // Frame header > 65536 still triggers GOAWAY(FRAME_SIZE_ERROR).
    try ctWriteHeaderOnly(&sw.interface, .data, 1, 70_000);
    const code = try ctReadGoawayCode(testing.allocator, &sr.interface);
    try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.frame_size_error)), code);
}

test "Stream.readBody and bodyReader stream multi-frame, padded, and trailer responses with zero arena growth" {
    const io = testing.io;
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    const c_stream: net.Stream = .{ .socket = .{
        .handle = fds[0],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    const s_stream: net.Stream = .{ .socket = .{
        .handle = fds[1],
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    var crbuf: [8192]u8 = undefined;
    var cwbuf: [8192]u8 = undefined;
    var srbuf: [8192]u8 = undefined;
    var swbuf: [32768]u8 = undefined;
    var cr = c_stream.reader(io, &crbuf);
    var cw = c_stream.writer(io, &cwbuf);
    var sr = s_stream.reader(io, &srbuf);
    var sw = s_stream.writer(io, &swbuf);

    var client: Client = undefined;
    try client.initWithConfig(io, testing.allocator, &cr.interface, &cw.interface, .{
        .connection_window_size = 65535,
        .initial_window_size = 65535,
    });
    defer client.deinit();

    try ctHandshakeFloor(&sr.interface, &sw.interface);
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        const is_ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    const s = try client.openStream(.{ .path = "/stream-body" }, true);
    defer s.close();
    var req = try ctRead(testing.allocator, &sr.interface);
    req.deinit(testing.allocator);

    // Calling readBody before consuming initial response headers returns HeadersPending.
    const ok200 = [_]u8{0x88};
    try ctWrite(&sw.interface, .headers, p2.flag_end_headers, s.id, &ok200);
    // Fence via PING so headers are queued.
    const ping: [8]u8 = @splat(0x33);
    try ctWrite(&sw.interface, .ping, 0, 0, &ping);
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        const is_pong = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_pong) break;
    }

    var probe: [16]u8 = undefined;
    try testing.expectError(error.HeadersPending, s.readBody(&probe));

    // Tiny 256-byte FixedBufferAllocator suffices for headers + trailers, while
    // 36 KiB of body streams with zero arena allocations!
    var hdr_backing: [256]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&hdr_backing);
    const ev_hdr = try s.readEvent(fba.allocator());
    try testing.expect(ev_hdr == .headers);
    const arena_used_after_hdr = fba.end_index;

    // Emit 2 × 16000 B DATA + 1 padded DATA (pad=10, 4000 B data => wire 4011 B) + trailers.
    var expected: std.ArrayList(u8) = .empty;
    defer expected.deinit(testing.allocator);
    var c1: [16000]u8 = undefined;
    for (&c1, 0..) |*b, idx| b.* = @truncate(idx *% 3 +% 1);
    try expected.appendSlice(testing.allocator, &c1);
    try expected.appendSlice(testing.allocator, &c1);
    try ctWrite(&sw.interface, .data, 0, s.id, &c1);
    try ctWrite(&sw.interface, .data, 0, s.id, &c1);

    var padded_wire: [1 + 4000 + 10]u8 = @splat(0);
    padded_wire[0] = 10;
    for (padded_wire[1..4001], 0..) |*b, idx| b.* = @truncate(idx +% 7);
    try expected.appendSlice(testing.allocator, padded_wire[1..4001]);
    try ctWrite(&sw.interface, .data, p2.flag_padded, s.id, &padded_wire);

    var tr_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer tr_arena.deinit();
    var tr_blk: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeTrailers(tr_arena.allocator(), &tr_blk, &.{.{ .name = "grpc-status", .value = "0" }});
    try ctWrite(&sw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, tr_blk.items);

    const br = s.bodyReader();
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(testing.allocator);
    var odd_buf: [3333]u8 = undefined;
    while (true) {
        const n = try br.read(&odd_buf);
        if (n == 0) break;
        try received.appendSlice(testing.allocator, odd_buf[0..n]);
    }
    try testing.expectEqual(arena_used_after_hdr, fba.end_index);
    try testing.expectEqualSlices(u8, expected.items, received.items);

    // Trailing HEADERS remain intact and readable via readEvent.
    const ev_tr = try s.readEvent(fba.allocator());
    try testing.expect(ev_tr == .headers);
    try testing.expect(ev_tr.headers.end_stream);
    try testing.expectEqualStrings("grpc-status", ev_tr.headers.headers[0].name);
    try testing.expectEqualStrings("0", ev_tr.headers.headers[0].value);

    // Total wire DATA cost = 16000 + 16000 + 4011 = 36011 B -> must be replenished in full on stream 0.
    try ctWrite(&sw.interface, .ping, 0, 0, &ping);
    var conn_wu: u32 = 0;
    while (true) {
        var f = try ctRead(testing.allocator, &sr.interface);
        defer f.deinit(testing.allocator);
        if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
            conn_wu += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
        }
        if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0)) break;
    }
    try testing.expectEqual(@as(u32, 36011), conn_wu);
}

test "Client enforces write_timeout_ms on stalled writes and supports non-blocking control piggybacking" {
    // Part A: control frame piggybacks onto ctrl_buf without blocking when write_mu is held.
    {
        const Sink = struct {
            bytes: std.ArrayList(u8) = .empty,
            writer: Io.Writer,
            fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
                const self: *@This() = @fieldParentPtr("writer", w);
                var total: usize = 0;
                if (w.end > 0) {
                    self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                    w.end = 0;
                }
                if (data.len > 0) {
                    for (data[0 .. data.len - 1]) |s| {
                        self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                        total += s.len;
                    }
                    const last = data[data.len - 1];
                    for (0..splat) |_| {
                        self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                        total += last.len;
                    }
                }
                return total;
            }
        };
        var wbuf: [4096]u8 = undefined;
        var sink: Sink = .{ .writer = .{ .buffer = &wbuf, .vtable = &.{ .drain = Sink.drain } } };
        defer sink.bytes.deinit(testing.allocator);
        var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
        var client: Client = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &sink.writer,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        };
        _ = client.writer();
        defer client.deinit();

        const Holder = struct {
            c: *Client,
            locked: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                self.c.fw.lock();
                self.locked.store(true, .release);
                Io.sleep(testing.io, .{ .nanoseconds = 80 * std.time.ns_per_ms }, .awake) catch {};
                self.c.fw.finishAndUnlockEx(null, false) catch {};
            }
        };
        var holder: Holder = .{ .c = &client };
        const th = try std.Thread.spawn(.{}, Holder.run, .{&holder});
        while (!holder.locked.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        const pong: [8]u8 = @splat(0x99);
        try client.writeFrame(.ping, p2.flag_ack, 0, &pong);
        const enqueue_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(enqueue_ms < 50);

        th.join();
        try testing.expectEqual(@as(usize, 17), sink.bytes.items.len);
    }

    // Part B: write_timeout_ms aborts stalled handshake/frame flush.
    {
        const StallSink = struct {
            writer: Io.Writer,
            fn drain(_: *Io.Writer, _: []const []const u8, _: usize) Io.Writer.Error!usize {
                Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_s }, .awake) catch return error.WriteFailed;
                return error.WriteFailed;
            }
        };
        var ss: StallSink = .{ .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = StallSink.drain } } };
        var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
        var client: Client = undefined;
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        try testing.expectError(error.Timeout, client.initWithConfig(testing.io, testing.allocator, &dummy_r, &ss.writer, .{
            .write_timeout_ms = 50,
        }));
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }
}

test "Client.deinit never hangs when Io.Group readerLoop exits immediately on instant EOF (#49)" {
    const NoopSink = struct {
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            w.end = 0;
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| total += s.len;
                total += data[data.len - 1].len * splat;
            }
            return total;
        }
    };

    for (0..40) |i| {
        var er: Io.Reader = .fixed(&.{});
        var wbuf: [256]u8 = undefined;
        var ns: NoopSink = .{ .writer = .{ .buffer = &wbuf, .vtable = &.{ .drain = NoopSink.drain } } };
        var client: Client = undefined;
        try client.init(testing.io, testing.allocator, &er, &ns.writer);
        if (i % 2 == 0) {
            Io.sleep(testing.io, .{ .nanoseconds = 200 * std.time.ns_per_us }, .awake) catch {};
        }
        client.deinit();
    }
}

test "Client.writeWindowUpdates tears down connection on ctrl_buf OOM instead of dropping credit (#49)" {
    const NoopSink = struct {
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            w.end = 0;
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| total += s.len;
                total += data[data.len - 1].len * splat;
            }
            return total;
        }
    };
    var ns: NoopSink = .{ .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = NoopSink.drain } } };
    var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
    var client: Client = .{
        .io = testing.io,
        .gpa = testing.failing_allocator,
        .r = &dummy_r,
        .w = &ns.writer,
        .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
    };
    client.reader_group_started.store(true, .release);
    client.reader_done.set(testing.io);
    _ = client.writer();
    defer client.deinit();

    const Holder = struct {
        c: *Client,
        locked: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.c.fw.lock();
            self.locked.store(true, .release);
            while (!self.release.load(.acquire)) {
                Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
            }
            self.c.fw.finishAndUnlockEx(null, true) catch |e| {
                self.err = e;
            };
        }
    };
    var h: Holder = .{ .c = &client };
    const th = try std.Thread.spawn(.{}, Holder.run, .{&h});
    while (!h.locked.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }

    client.writeWindowUpdates(4096, 1, 4096);
    try testing.expect(client.dead.load(.acquire));

    h.release.store(true, .release);
    th.join();
    try testing.expectEqual(@as(?anyerror, error.WriteFailed), h.err);
    try testing.expect(client.fw.broken);
}

test "client stateful HPACK EncoderContext compresses repeated origin headers and guards HeadersTooLarge" {
    const CountingWriter = struct {
        writer: Io.Writer,
        bytes: std.ArrayList(u8) = .empty,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    if (s.len > 0) self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    if (last.len > 0) self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            return total;
        }
    };

    var wbuf: [4096]u8 = undefined;
    var cw: CountingWriter = .{ .writer = .{ .buffer = &wbuf, .vtable = &.{ .drain = CountingWriter.drain } } };
    defer cw.bytes.deinit(testing.allocator);
    var dummy_r: Io.Reader = .{ .buffer = &.{}, .seek = 0, .end = 0, .vtable = undefined };
    var client: Client = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .r = &dummy_r,
        .w = &cw.writer,
        .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
        .fw = .{
            .io = testing.io,
            .w = &cw.writer,
            .gpa = testing.allocator,
            .enc = hpack.EncoderContext.initWithMaxSize(4096),
        },
        .fw_bound = true,
    };
    _ = client.writer();
    defer client.deinit();

    // Oversized header set (> 256 KiB) must return `HeadersTooLarge` WITHOUT mutating `client.fw.enc.dyn`.
    const huge_val = try testing.allocator.alloc(u8, 300_000);
    defer testing.allocator.free(huge_val);
    @memset(huge_val, 'q');
    try testing.expectError(error.HeadersTooLarge, client.openStream(.{
        .method = "GET",
        .path = "/oversized",
        .authority = "origin.cdn.internal",
        .headers = &.{
            .{ .name = "x-seed-check", .value = "must-not-stick" },
            .{ .name = "x-giant", .value = huge_val },
        },
    }, true));
    try testing.expectEqual(@as(usize, 0), client.fw.enc.dyn.len());

    const origin_headers = [_]Header{
        .{ .name = "user-agent", .value = "zig-cdn-origin-fetcher/2.0" },
        .{ .name = "x-cdn-pop", .value = "fra-02" },
        .{ .name = "authorization", .value = "Bearer origin-secret" },
    };

    const s1 = try client.openStream(.{
        .method = "GET",
        .path = "/asset-1.bin",
        .authority = "origin.cdn.internal",
        .headers = &origin_headers,
    }, true);
    defer s1.close();
    const first_wire_len = cw.bytes.items.len;

    const s2 = try client.openStream(.{
        .method = "GET",
        .path = "/asset-2.bin",
        .authority = "origin.cdn.internal",
        .headers = &origin_headers,
    }, true);
    defer s2.close();
    const second_wire_len = cw.bytes.items.len - first_wire_len;
    try testing.expect(second_wire_len < first_wire_len);

    // Decode both emitted HEADERS frames in wire order and verify all fields.
    var dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size);
    defer dec.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var pos: usize = 0;
    var count: usize = 0;
    while (pos < cw.bytes.items.len) {
        const fh = p2.parseHeader(cw.bytes.items[pos..][0..9]);
        pos += 9;
        const hs = try dec.decode(arena_state.allocator(), cw.bytes.items[pos .. pos + fh.length]);
        pos += fh.length;
        count += 1;
        var saw_auth = false;
        var saw_pop = false;
        for (hs) |h| {
            if (std.mem.eql(u8, h.name, "authorization") and std.mem.eql(u8, h.value, "Bearer origin-secret")) saw_auth = true;
            if (std.mem.eql(u8, h.name, "x-cdn-pop") and std.mem.eql(u8, h.value, "fra-02")) saw_pop = true;
        }
        try testing.expect(saw_auth and saw_pop);
    }
    try testing.expectEqual(@as(usize, 2), count);
}

test "client lock-free op_state drains concurrent operations cleanly on deinit" {
    const NoopSink = struct {
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            w.end = 0;
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| total += s.len;
                total += data[data.len - 1].len * splat;
            }
            return total;
        }
    };
    const io = testing.io;
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.ip4.port;
    const caddr = try net.IpAddress.parse("127.0.0.1", port);
    const cstream = try caddr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);
    var accepted = try srv.accept(io);
    defer accepted.close(io);

    var crbuf: [4096]u8 = undefined;
    var cwbuf: [4096]u8 = undefined;
    var csr = cstream.reader(io, &crbuf);
    var ns: NoopSink = .{ .writer = .{ .buffer = &cwbuf, .vtable = &.{ .drain = NoopSink.drain } } };
    var client: Client = undefined;
    try client.init(io, testing.allocator, &csr.interface, &ns.writer);

    const s1 = try client.openStream(.{ .method = "POST", .path = "/hold1" }, false);
    const s2 = try client.openStream(.{ .method = "POST", .path = "/hold2" }, false);

    const ReaderWorker = struct {
        s: *Stream,
        entered: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var buf: [64]u8 = undefined;
            self.entered.store(true, .release);
            _ = self.s.readBody(&buf) catch {};
        }
    };
    var w1: ReaderWorker = .{ .s = s1 };
    var w2: ReaderWorker = .{ .s = s2 };
    const t1 = try std.Thread.spawn(.{}, ReaderWorker.run, .{&w1});
    const t2 = try std.Thread.spawn(.{}, ReaderWorker.run, .{&w2});
    while (!w1.entered.load(.acquire) or !w2.entered.load(.acquire)) {
        Io.sleep(io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }
    Io.sleep(io, .{ .nanoseconds = 10 * std.time.ns_per_ms }, .awake) catch {};

    // `deinit` must wake both in-flight `readBody` callers, wait on `op_state`
    // futex until both call `endOp()`, seal `op_sealed_bit`, and free streams.
    client.deinit();
    t1.join();
    t2.join();
    try testing.expect(client.isSealed());
}

test "client FloodGuard cuts off hostile origin floods and tryOpenStream enables non-blocking pool spillover" {
    const io = testing.io;
    // 1. Origin PING / 1-byte WINDOW_UPDATE / empty DATA flood triggers GOAWAY(ENHANCE_YOUR_CALM).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 5,
            .control_frame_window_ms = 10_000,
            .max_header_list_size = 512,
        });
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // Send 6 tiny (1-byte) WINDOW_UPDATE(0) frames -> 6th trips GOAWAY(ENHANCE_YOUR_CALM).
        var wu1: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu1, 1, .big);
        for (0..6) |_| ctWrite(&asw.interface, .window_update, 0, 0, &wu1) catch break;

        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                const code = std.mem.readInt(u32, f.payload[4..8], .big);
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), code);
                break;
            }
        }
    }

    // 2. Non-blocking `tryOpenStream`, lock-free pool capacity introspection, and
    // RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` downgrade rejection (1 -> 0).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);

        // Server advertises MAX_CONCURRENT_STREAMS=2, ENABLE_CONNECT_PROTOCOL=1, NO_RFC7540_PRIORITIES=1.
        var srv_st: [18]u8 = undefined;
        p2.putSetting(srv_st[0..6], p2.set_max_concurrent_streams, 2);
        p2.putSetting(srv_st[6..12], p2.set_enable_connect_protocol, 1);
        p2.putSetting(srv_st[12..18], p2.set_no_rfc7540_priorities, 1);
        try ctWrite(&asw.interface, .settings, 0, 0, &srv_st);
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (ack) break;
        }

        try testing.expect(client.peerSupportsExtendedConnect());
        try testing.expect(client.peerDisablesRfc7540Priorities());
        try testing.expectEqual(@as(u32, 2), client.peerMaxStreams());
        try testing.expectEqual(@as(u32, 2), client.availableStreams());
        try testing.expect(client.canOpenStream());

        const s1 = try client.tryOpenStream(.{ .path = "/1" }, true);
        defer s1.close();
        try testing.expectEqual(@as(u32, 1), client.activeStreams());
        try testing.expectEqual(@as(u32, 1), client.availableStreams());

        const s2 = try client.tryOpenStream(.{ .path = "/2" }, true);
        defer s2.close();
        try testing.expectEqual(@as(u32, 0), client.availableStreams());
        try testing.expect(!client.canOpenStream());

        // 3rd stream fails immediately with `error.ConcurrencyLimitReached` instead of blocking!
        try testing.expectError(error.ConcurrencyLimitReached, client.tryOpenStream(.{ .path = "/3" }, true));

        // Illegal RFC 8441 §3 downgrade `SETTINGS_ENABLE_CONNECT_PROTOCOL = 0` -> PROTOCOL_ERROR.
        var bad_st: [6]u8 = undefined;
        p2.putSetting(&bad_st, p2.set_enable_connect_protocol, 0);
        try ctWrite(&asw.interface, .settings, 0, 0, &bad_st);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                const code = std.mem.readInt(u32, f.payload[4..8], .big);
                try testing.expectEqual(@backingInt(p2.ErrorCode.protocol_error), code);
                break;
            }
        }
        try testing.expectEqual(@as(u32, 0), client.availableStreams());
    }

    // 3. [P3] Illegal RFC 9218 §5.1 downgrade `SETTINGS_NO_RFC7540_PRIORITIES = 0` after `1` -> PROTOCOL_ERROR.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);

        var st_on: [6]u8 = undefined;
        p2.putSetting(&st_on, p2.set_no_rfc7540_priorities, 1);
        try ctWrite(&asw.interface, .settings, 0, 0, &st_on);
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const ack = f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (ack) break;
        }
        try testing.expect(client.peerDisablesRfc7540Priorities());

        var st_off: [6]u8 = undefined;
        p2.putSetting(&st_off, p2.set_no_rfc7540_priorities, 0);
        try ctWrite(&asw.interface, .settings, 0, 0, &st_off);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                const code = std.mem.readInt(u32, f.payload[4..8], .big);
                try testing.expectEqual(@backingInt(p2.ErrorCode.protocol_error), code);
                break;
            }
        }
    }
}

test "Phase 4 client: 4 MiB default window, max_decoder_table_size, InvalidHeader guard, startDrain, sendVec, and outbound priority scheduler" {
    const io = testing.io;

    // 1. Default 8 MiB connection window (512 KiB stream window), `max_decoder_table_size = 0`,
    //    outbound `InvalidHeader` pre-flight guard, graceful `startDrain()`, and `ids_exhausted` at `maxInt(u31)`.
    {
        const cfg_def: Config = .{};
        try testing.expectEqual(@as(u32, 8 << 20), cfg_def.connection_window_size);
        try testing.expectEqual(@as(u32, 512 << 10), cfg_def.initial_window_size);

        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_decoder_table_size = 0,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [8192]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        var saw_hts_zero = false;
        var si: usize = 0;
        while (si + 6 <= cs.payload.len) : (si += 6) {
            const id = std.mem.readInt(u16, cs.payload[si..][0..2], .big);
            const val = std.mem.readInt(u32, cs.payload[si + 2 ..][0..4], .big);
            if (id == p2.set_header_table_size and val == 0) saw_hts_zero = true;
        }
        cs.deinit(testing.allocator);
        try testing.expect(saw_hts_zero);

        var wu0 = try ctRead(testing.allocator, &asr.interface);
        try testing.expectEqual(p2.FrameType.window_update, wu0.hdr.ftype);
        try testing.expectEqual(@as(u32, (8 << 20) - 65535), std.mem.readInt(u32, wu0.payload[0..4], .big) & 0x7fff_ffff);
        wu0.deinit(testing.allocator);

        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        // Outbound InvalidHeader guard rejects bad header name/value/path BEFORE consuming `next_id`!
        try testing.expectError(error.InvalidHeader, client.openStream(.{
            .path = "/ok",
            .headers = &.{.{ .name = "bad hdr", .value = "x" }},
        }, true));
        try testing.expectError(error.InvalidHeader, client.openStream(.{
            .path = "/ok",
            .headers = &.{.{ .name = "x-inj", .value = "a\r\nb" }},
        }, true));
        try testing.expectError(error.InvalidHeader, client.openStream(.{
            .path = "/bad path",
        }, true));
        try testing.expectEqual(@as(u32, 1), client.next_id.load(.acquire));
        try testing.expect(client.canOpenStream());

        // Open sid=1, then initiate graceful `startDrain()`: sid=1 keeps streaming via `sendVec`
        // while `canOpenStream()` flips false and new `openStream` returns `error.GoingAway`!
        const s1 = try client.openStream(.{ .path = "/in-flight" }, false);
        defer s1.close();
        try testing.expectEqual(@as(u31, 1), s1.id);

        try client.startDrain();
        try testing.expect(client.isDraining());
        try testing.expect(!client.canOpenStream());
        try testing.expectEqual(@as(u32, 0), client.availableStreams());
        try testing.expectError(error.GoingAway, client.openStream(.{ .path = "/rejected" }, true));

        const vecs = [_][]const u8{ "part1-", "", "part2" };
        try s1.sendVec(&vecs, true);

        var saw_goaway = false;
        var got_req_body: std.ArrayList(u8) = .empty;
        defer got_req_body.deinit(testing.allocator);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) saw_goaway = true;
            if (f.hdr.ftype == .data and f.hdr.sid == 1) {
                try got_req_body.appendSlice(testing.allocator, f.payload);
                if (f.hdr.flags & p2.flag_end_stream != 0) break;
            }
        }
        try testing.expect(saw_goaway);
        try testing.expectEqualStrings("part1-part2", got_req_body.items);

        // Server responds on sid=1 with multi-header block + burst > 64 KiB body
        // (5 × 16_000 B = 80_000 B > `rxRetainCap()` 64 KiB); exercises single-slab
        // `QueuedHeaders` + `RxRing.readWithShrink` releasing oversized bursts!
        var resp_blk: std.ArrayList(u8) = .empty;
        defer resp_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeResponse(testing.allocator, &resp_blk, 200, &.{
            .{ .name = "content-length", .value = "80000" },
            .{ .name = "x-custom-a", .value = "alpha" },
            .{ .name = "x-custom-b", .value = "beta" },
        });
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, resp_blk.items);
        const d_chunk: [16_000]u8 = @splat('m');
        for (0..4) |_| try ctWrite(&asw.interface, .data, 0, 1, &d_chunk);
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, 1, &d_chunk);
        // Wait until all 80_000 bytes are buffered in `s1.rx_buf` (> 64 KiB retain cap)
        // before draining via `readBody`, so slow/loaded hosts cannot start draining at
        // <= 64 KiB and miss the oversized-ring shrink path.
        var wait_iters: usize = 0;
        while (wait_iters < 2000) : (wait_iters += 1) {
            s1.recv_mu.lockUncancelable(io);
            const buffered = s1.rx_buf.len;
            const done = s1.remote_closed;
            s1.recv_mu.unlock(io);
            if (buffered >= 80_000 and done) break;
            if (client.dead.load(.acquire)) break;
            Io.sleep(io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const ev = try s1.readEvent(arena_state.allocator());
        try testing.expect(ev == .headers);
        var rbuf_out: [8192]u8 = undefined;
        var total_out: usize = 0;
        while (true) {
            const n = try s1.readBody(&rbuf_out);
            if (n == 0) break;
            total_out += n;
        }
        try testing.expectEqual(@as(usize, 80_000), total_out);
        try testing.expectEqual(@as(usize, 0), s1.rx_buf.buf.len); // shrunk back to 0 after >64 KiB burst!
    }

    // 2. Client outbound RFC 9218 PriorityScheduler (`u=6` preempted by `u=0`) + early `ids_exhausted`.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [16384]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        var wu = try ctRead(testing.allocator, &asr.interface);
        wu.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        // Drain initial 65535-byte `conn_send_window` on sid=1 so sid=3 (`u=6`) and sid=5 (`u=0`)
        // queue in `client.sched` with per-stream window > 0!
        const drain_body: [65_535]u8 = @splat('d');
        const s_drain = try client.openStreamWithBody(.{ .path = "/drain" }, &drain_body, true);
        defer s_drain.close();
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const done = f.hdr.sid == 1 and f.hdr.ftype == .data and (f.hdr.flags & p2.flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (done) break;
        }

        const s_low = try client.openStream(.{ .path = "/low", .priority = .{ .urgency = 6 } }, false);
        defer s_low.close();
        const s_high = try client.openStream(.{ .path = "/high", .priority = .{ .urgency = 0 } }, false);
        defer s_high.close();

        const Uploader = struct {
            st: *Stream,
            ch: u8,
            fn run(self: *@This()) void {
                const payload: [16_384]u8 = @splat(self.ch);
                self.st.send(&payload, true) catch {};
            }
        };
        var up_low: Uploader = .{ .st = s_low, .ch = 'L' };
        var up_high: Uploader = .{ .st = s_high, .ch = 'H' };
        const t_low = try std.Thread.spawn(.{}, Uploader.run, .{&up_low});
        const t_high = try std.Thread.spawn(.{}, Uploader.run, .{&up_high});
        while (true) {
            client.send_mu.lockUncancelable(io);
            const both = client.sched.count == 2;
            client.send_mu.unlock(io);
            if (both) break;
            Io.sleep(io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        // Grant 32 KiB connection send credit: `s_high` (sid=5, u=0) MUST emit DATA before `s_low` (sid=3, u=6)!
        var cwu: [4]u8 = undefined;
        std.mem.writeInt(u32, &cwu, 32_768, .big);
        try ctWrite(&asw.interface, .window_update, 0, 0, &cwu);

        var first_data_sid: u31 = 0;
        var seen_data: usize = 0;
        while (seen_data < 2) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .data and f.payload.len > 0) {
                if (first_data_sid == 0) first_data_sid = f.hdr.sid;
                seen_data += 1;
            }
        }
        t_high.join();
        t_low.join();
        try testing.expectEqual(@as(u31, 5), first_data_sid);

        // Verify `maxInt(u31)` allocation flips `ids_exhausted` immediately!
        client.fw.lock();
        client.next_id.store(std.math.maxInt(u31), .release);
        client.fw.unlock();
        try testing.expect(client.canOpenStream());
        const s_last = try client.openStream(.{ .path = "/last-id" }, true);
        defer s_last.close();
        try testing.expectEqual(std.math.maxInt(u31), s_last.id);
        try testing.expect(!client.canOpenStream());
        try testing.expectError(error.StreamIdsExhausted, client.openStream(.{ .path = "/overflow" }, true));
    }
}

test "Batch 1 client regressions: 1xx flood cap, Stream.queue coalescing, padded empty DATA readBody, and closed-stream DATA flood" {
    const io = testing.io;

    // 1. 1xx Informational HEADERS flood (>16 frames) resets stream with ENHANCE_YOUR_CALM,
    //    and Stream.queue coalesces 200 consecutive 1-byte DATA frames into O(1) entries.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .initial_window_size = 512,
            .connection_window_size = 65535,
            .max_control_frames_per_window = 10,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        // Stream 1: 17 x 103 Early Hints -> 17th resets stream with ENHANCE_YOUR_CALM.
        const s1 = try client.openStream(.{ .path = "/1xx-flood" }, true);
        defer s1.close();
        var h103_buf: std.ArrayList(u8) = .empty;
        defer h103_buf.deinit(testing.allocator);
        try hpack.Encoder.encodeResponse(testing.allocator, &h103_buf, 103, &.{});
        for (0..17) |_| {
            try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, h103_buf.items);
        }
        var saw_rst_calm = false;
        while (!saw_rst_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) {
                const code = std.mem.readInt(u32, f.payload[0..4], .big);
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), code);
                saw_rst_calm = true;
            }
        }

        // Stream 3: 200 consecutive 1-byte DATA frames coalesce into 1 `.data` queue item!
        const s3 = try client.openStream(.{ .path = "/coalesce" }, true);
        defer s3.close();
        const h200 = [_]u8{0x88}; // :status 200
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 3, &h200);
        for (0..200) |i| {
            const b = [1]u8{@truncate(i)};
            try ctWrite(&asw.interface, .data, if (i == 199) p2.flag_end_stream else 0, 3, &b);
        }
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const ev3 = try s3.readEvent(arena_state.allocator());
        try testing.expect(ev3 == .headers);
        // After headers consumed, all 200 DATA frames must be coalesced into at most a few items.
        s3.recv_mu.lockUncancelable(io);
        const q_len_after = s3.queue.items.len - s3.q_head;
        s3.recv_mu.unlock(io);
        try testing.expect(q_len_after <= 2);
        var out3: [256]u8 = undefined;
        var got3: usize = 0;
        while (true) {
            const n = try s3.readBody(out3[got3..]);
            if (n == 0) break;
            got3 += n;
        }
        try testing.expectEqual(@as(usize, 200), got3);

        // Stream 5: Padded empty DATA frames exhaust 512B initial_window_size; readBody MUST
        // flush WINDOW_UPDATE before sleeping so server can send the real payload without deadlock.
        const s5 = try client.openStream(.{ .path = "/padded-empty" }, true);
        defer s5.close();
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 5, &h200);
        const PaddedSender = struct {
            r: *Io.Reader,
            w: *Io.Writer,
            fn run(self: *@This()) !void {
                // Send 2 x 256B padded empty DATA frames = 512B (exact initial_window_size = 512).
                var pad_frame: [256]u8 = @splat(0);
                pad_frame[0] = 255; // 1B pad_len + 0B data + 255B padding = 256B
                try ctWrite(self.w, .data, p2.flag_padded, 5, &pad_frame);
                try ctWrite(self.w, .data, p2.flag_padded, 5, &pad_frame);
                // Wait for client's stream-5 WINDOW_UPDATE before sending real payload.
                while (true) {
                    var f = try ctRead(testing.allocator, self.r);
                    defer f.deinit(testing.allocator);
                    if (f.hdr.ftype == .window_update and f.hdr.sid == 5) break;
                }
                try ctWrite(self.w, .data, p2.flag_end_stream, 5, "ok");
            }
        };
        var ps: PaddedSender = .{ .r = &asr.interface, .w = &asw.interface };
        const ps_th = try std.Thread.spawn(.{}, PaddedSender.run, .{&ps});
        const ev5 = try s5.readEvent(arena_state.allocator());
        try testing.expect(ev5 == .headers);
        var out5: [16]u8 = undefined;
        var got5: usize = 0;
        while (true) {
            const n = try s5.readBody(out5[got5..]);
            if (n == 0) break;
            got5 += n;
        }
        ps_th.join();
        try testing.expectEqualStrings("ok", out5[0..got5]);
    }
}

test "Batch 2 client regressions: server PRIORITY_UPDATE rejected, plain CONNECT supported, and applyInitialWindow skips local_closed" {
    const io = testing.io;

    // 1. Plain RFC 9113 §8.5 CONNECT omits :scheme/:path, rejects bad authority/non-empty path,
    //    and applyInitialWindow skips local_closed streams without spurious FLOW_CONTROL_ERROR.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        // Bad plain CONNECT inputs rejected locally.
        try testing.expectError(error.InvalidConnectRequest, client.openStream(.{ .method = "CONNECT", .authority = "bad/host" }, false));
        try testing.expectError(error.InvalidConnectRequest, client.openStream(.{ .method = "CONNECT", .path = "/nope", .authority = "tunnel.example:443" }, false));

        // Valid plain CONNECT emits :method CONNECT + :authority only (no :scheme/:path).
        const sc = try client.openStream(.{ .method = "CONNECT", .authority = "tunnel.example:443" }, false);
        defer sc.close();
        var dec = hpack.Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .headers and f.hdr.sid == 1) {
                const hs = try dec.decode(testing.allocator, f.payload);
                defer hpack.freeHeaders(testing.allocator, hs);
                var saw_method = false;
                var saw_auth = false;
                var saw_scheme = false;
                var saw_path = false;
                for (hs) |h| {
                    if (std.mem.eql(u8, h.name, ":method") and std.mem.eql(u8, h.value, "CONNECT")) saw_method = true;
                    if (std.mem.eql(u8, h.name, ":authority") and std.mem.eql(u8, h.value, "tunnel.example:443")) saw_auth = true;
                    if (std.mem.eql(u8, h.name, ":scheme")) saw_scheme = true;
                    if (std.mem.eql(u8, h.name, ":path")) saw_path = true;
                }
                try testing.expect(saw_method);
                try testing.expect(saw_auth);
                try testing.expect(!saw_scheme);
                try testing.expect(!saw_path);
                break;
            }
        }

        // Stream 3: bodyless GET (local_closed=true). Pin send_window near 2^31-1 and send
        // SETTINGS_INITIAL_WINDOW_SIZE increase -> must NOT trigger FLOW_CONTROL_ERROR!
        const s3 = try client.openStream(.{ .method = "GET", .path = "/hc-local" }, true);
        defer s3.close();
        client.send_mu.lockUncancelable(io);
        s3.send_window = 0x7fff_ff00;
        client.send_mu.unlock(io);
        var sw_payload: [6]u8 = undefined;
        p2.putSetting(&sw_payload, p2.set_initial_window_size, 65535 + 1024);
        try ctWrite(&asw.interface, .settings, 0, 0, &sw_payload);
        // Respond 200 OK on stream 3 -> confirms connection stayed alive and healthy!
        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 3, &h200);
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const ev = try s3.readEvent(arena_state.allocator());
        try testing.expect(ev == .headers);
        try testing.expect(!client.dead.load(.acquire));

        // 2. Server-sent PRIORITY_UPDATE MUST trigger GOAWAY(PROTOCOL_ERROR) (RFC 9218 §7.1).
        const bad_pu = [_]u8{ 0, 0, 0, 1, 'u', '=', '0' };
        try ctWrite(&asw.interface, .priority_update, 0, 0, &bad_pu);
        var saw_ga = false;
        while (!saw_ga) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                const code = std.mem.readInt(u32, f.payload[4..8], .big);
                try testing.expectEqual(@backingInt(p2.ErrorCode.protocol_error), code);
                saw_ga = true;
            }
        }
    }
}

test "Batch 3 client regressions: Stream.cancel immediate reclaim, unknown/unsolicited-ACK flood, and non-zero keepalive PING" {
    const io = testing.io;

    // 1. Stream.cancel() immediately frees buffered rx_buf/queue and returns connection-level
    //    WINDOW_UPDATE credit BEFORE Stream.close() is called; non-zero keepalive PING emitted.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .connection_window_size = 65535,
            .initial_window_size = 65535,
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);

        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        const s1 = try client.openStream(.{ .method = "GET", .path = "/cancel-reclaim" }, true);
        defer s1.close();
        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &h200);
        const big_data: [4096]u8 = @splat('Z');
        try ctWrite(&asw.interface, .data, 0, 1, &big_data);

        // Wait until the reader has queued the 4096 B DATA on s1.
        while (true) {
            s1.recv_mu.lockUncancelable(io);
            const buffered = s1.rx_buf.len;
            s1.recv_mu.unlock(io);
            if (buffered == 4096) break;
            Io.sleep(io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        // cancel() without close() must immediately free rx_buf/queue AND emit conn WINDOW_UPDATE(4096) + RST_STREAM(CANCEL).
        try s1.cancel();
        s1.recv_mu.lockUncancelable(io);
        try testing.expectEqual(@as(usize, 0), s1.rx_buf.len);
        try testing.expectEqual(@as(usize, 0), s1.queue.items.len);
        s1.recv_mu.unlock(io);

        var saw_wu_4096 = false;
        var saw_rst_1 = false;
        while (!(saw_wu_4096 and saw_rst_1)) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
                if (std.mem.readInt(u32, f.payload[0..4], .big) == 4096) saw_wu_4096 = true;
            } else if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) {
                saw_rst_1 = true;
            }
        }

        // Enable keepalive and verify client emits non-zero keepalive PING payload.
        client.setKeepalive(25, 200);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) == 0) {
                try testing.expectEqualSlices(u8, &Client.keepalive_ping_payload, f.payload);
                try ctWrite(&asw.interface, .ping, p2.flag_ack, 0, f.payload);
                break;
            }
        }
        client.setKeepalive(0, 0);

        // Unsolicited PING(ACK) + unknown extension frame flood MUST trigger GOAWAY(ENHANCE_YOUR_CALM).
        const bogus_ack = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
        const ext_type: p2.FrameType = @fromBackingInt(0xfe);
        for (0..6) |i| {
            if (i % 2 == 0) {
                ctWrite(&asw.interface, .ping, p2.flag_ack, 0, &bogus_ack) catch break;
            } else {
                ctWrite(&asw.interface, ext_type, 0, 0, "ext") catch break;
            }
        }
        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
    }
}

test "R2 Batch 1 client regressions: DATA precedes queued SETTINGS(ACK), trailers abort after drained RST_STREAM, and cancelled/closed floods bounded without 1B WU amplification" {
    const io = testing.io;

    // 1. Wire order: queued SETTINGS(ACK) in fw.ctrl_buf lands AFTER pre-reserved DATA,
    //    and queued RST_STREAM(sid) + st.aborted aborts writeTrailersForStream cleanly.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var dummy_r_buf: [16]u8 = undefined;
        var dummy_r = Io.Reader.fixed(&dummy_r_buf);
        var client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &fixed_w,
            .dec = hpack.Decoder.init(testing.allocator, 4096),
            .fw = .{ .io = io, .w = &fixed_w, .gpa = testing.allocator },
            .fw_bound = true,
        };
        defer {
            client.fw.deinitWithAllocator(testing.allocator);
            client.dec.deinit();
        }
        var st: Stream = .{ .client = &client, .id = 1, .send_window = 65535 };

        var ack_hdr: [9]u8 = undefined;
        p2.putHeader(&ack_hdr, 0, .settings, p2.flag_ack, 0);
        try client.fw.ctrl_buf.appendSlice(testing.allocator, &ack_hdr);

        const slices = [_][]const u8{"xyz"};
        var idx: usize = 0;
        var off: usize = 0;
        try testing.expect(try client.writeDataVecWindowForStream(&st, &slices, &idx, &off, 3, false, 0));

        const written = fixed_w.buffered();
        try testing.expectEqual(@as(usize, 9 + 3 + 9), written.len);
        try testing.expectEqual(p2.FrameType.data, p2.parseHeader(written[0..9]).ftype);
        try testing.expectEqual(p2.FrameType.settings, p2.parseHeader(written[12..21]).ftype);

        fixed_w.end = 0;
        var rst_frame: [13]u8 = undefined;
        p2.putHeader(rst_frame[0..9], 4, .rst_stream, 0, 1);
        std.mem.writeInt(u32, rst_frame[9..13], @backingInt(p2.ErrorCode.cancel), .big);
        try client.fw.ctrl_buf.appendSlice(testing.allocator, &rst_frame);
        st.aborted.store(true, .release);
        try testing.expectError(error.StreamReset, client.writeTrailersForStream(&st, &.{.{ .name = "x-tr", .value = "1" }}));
        const written2 = fixed_w.buffered();
        try testing.expectEqual(@as(usize, 13), written2.len);
        try testing.expectEqual(p2.FrameType.rst_stream, p2.parseHeader(written2[0..9]).ftype);
    }

    // 2. Cancelled stream DATA: in-flight frames within advertised stream window
    //    are silently discarded without per-frame WU amplification or tripping
    //    FloodGuard; frames past recv_window emit FLOW_CONTROL_ERROR and trip GOAWAY.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .connection_window_size = 65535,
            .initial_window_size = 6,
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        const s1 = try client.openStream(.{ .method = "GET", .path = "/cancel-flood" }, true);
        defer s1.close();
        try s1.cancel();

        // 6 in-flight 1-byte DATA frames (== initial_window_size, > max_control_frames_per_window=4):
        // must NOT trip FloodGuard or emit per-frame stream-0 WINDOW_UPDATEs.
        const one_b = [_]u8{'z'};
        for (0..6) |_| try ctWrite(&asw.interface, .data, 0, 1, &one_b);
        const ping_fence = [_]u8{ 'c', 'a', 'n', 'c', 'e', 'l', 'o', 'k' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_fence);

        var wu_count: usize = 0;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) wu_count += 1;
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_fence)) break;
        }
        try testing.expectEqual(@as(usize, 0), wu_count);
        try testing.expect(!client.dead.load(.acquire));

        // Next 6 over-window 1-byte DATA frames MUST trip GOAWAY(ENHANCE_YOUR_CALM)
        // without emitting a redundant second RST_STREAM or per-frame WINDOW_UPDATEs.
        for (0..6) |_| ctWrite(&asw.interface, .data, 0, 1, &one_b) catch break;

        var extra_rst_count: usize = 0;
        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) wu_count += 1;
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) extra_rst_count += 1;
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
        try testing.expectEqual(@as(usize, 0), extra_rst_count);
        try testing.expectEqual(@as(usize, 0), wu_count);
    }

    // 3. Closed-stream HEADERS flood triggers GOAWAY(ENHANCE_YOUR_CALM).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        const s1 = try client.openStream(.{ .method = "GET", .path = "/closed-hdrs" }, true);
        s1.close();

        const h200 = [_]u8{0x88};
        for (0..6) |_| ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &h200) catch break;

        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
    }
}

test "R2 Batch 2 client regressions: idempotent cancel, cancel+close ring, RST/GOAWAY flood, CONNECT port, and keepalive anchors" {
    const io = testing.io;

    // 1. Duplicate `Stream.cancel()` emits at most one RST_STREAM(CANCEL) and plain CONNECT requires port.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // Plain CONNECT without port is rejected locally; with port succeeds.
        try testing.expectError(error.InvalidConnectRequest, client.openStream(.{
            .method = "CONNECT",
            .authority = "proxy.example",
            .path = "",
        }, false));
        const sc = try client.openStream(.{
            .method = "CONNECT",
            .authority = "proxy.example:443",
            .path = "",
        }, false);
        defer sc.close();

        // Duplicate cancel() must only emit 1 RST_STREAM(CANCEL) for stream 1.
        try sc.cancel();
        try sc.cancel();
        const fence = [_]u8{ 'c', 'a', 'n', 'c', 'e', 'l', '2', 'x' };
        try ctWrite(&asw.interface, .ping, 0, 0, &fence);
        var rst_count: usize = 0;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) rst_count += 1;
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &fence)) break;
        }
        try testing.expectEqual(@as(usize, 1), rst_count);
    }

    // 2. `s.cancel(); s.close();` ring silently ignores in-window DATA (0 STREAM_CLOSED RSTs,
    //    0 FloodGuard charges) and trips GOAWAY(ENHANCE_YOUR_CALM) on over-window DATA flood.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .initial_window_size = 6,
            .connection_window_size = 65535,
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        const s1 = try client.openStream(.{ .method = "GET", .path = "/cancel-close" }, true);
        try s1.cancel();
        s1.close();

        // 6 in-window 1-byte DATA frames after close() -> 0 STREAM_CLOSED RSTs, 0 WUs, stays alive.
        const one_b = [_]u8{'k'};
        for (0..6) |_| try ctWrite(&asw.interface, .data, 0, 1, &one_b);
        const ping_fence = [_]u8{ 'r', 'i', 'n', 'g', 'o', 'k', '0', '1' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_fence);

        var rst_cancel_count: usize = 0;
        var rst_other_count: usize = 0;
        var wu_count: usize = 0;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) wu_count += 1;
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) {
                const code = std.mem.readInt(u32, f.payload[0..4], .big);
                if (code == @backingInt(p2.ErrorCode.cancel)) rst_cancel_count += 1 else rst_other_count += 1;
            }
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_fence)) break;
        }
        try testing.expectEqual(@as(usize, 1), rst_cancel_count);
        try testing.expectEqual(@as(usize, 0), rst_other_count);
        try testing.expectEqual(@as(usize, 0), wu_count);
        try testing.expect(!client.dead.load(.acquire));

        // 6 over-window DATA frames trip GOAWAY(ENHANCE_YOUR_CALM).
        for (0..6) |_| ctWrite(&asw.interface, .data, 0, 1, &one_b) catch break;
        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
    }

    // 3. Duplicate RST_STREAM preserves first error code and floods trip ENHANCE_YOUR_CALM;
    //    repeated GOAWAY floods also trip ENHANCE_YOUR_CALM.
    for ([_]bool{ true, false }) |test_rst| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        if (test_rst) {
            const s1 = try client.openStream(.{ .path = "/dup-rst" }, true);
            defer s1.close();
            var p_refused: [4]u8 = undefined;
            std.mem.writeInt(u32, &p_refused, @backingInt(p2.ErrorCode.refused_stream), .big);
            var p_noerr: [4]u8 = undefined;
            std.mem.writeInt(u32, &p_noerr, @backingInt(p2.ErrorCode.no_error), .big);
            try ctWrite(&asw.interface, .rst_stream, 0, 1, &p_refused);
            for (0..6) |_| ctWrite(&asw.interface, .rst_stream, 0, 1, &p_noerr) catch break;

            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const ev = try s1.readEvent(arena.allocator());
            try testing.expect(ev == .rst);
            try testing.expectEqual(@backingInt(p2.ErrorCode.refused_stream), ev.rst.code);
        } else {
            var ga_p: [8]u8 = @splat(0);
            for (0..7) |_| ctWrite(&asw.interface, .goaway, 0, 0, &ga_p) catch break;
        }

        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
    }

    // 4. Low-frequency PRIORITY frames cannot defeat keepalive idle PING or PING reply timeout.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .keepalive_time_ms = 60,
            .keepalive_timeout_ms = 80,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const Trickler = struct {
            w: *Io.Writer,
            stop: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                const prio_p = [_]u8{ 0, 0, 0, 0, 15 };
                while (!self.stop.load(.acquire)) {
                    ctWrite(self.w, .priority, 0, 1, &prio_p) catch return;
                    Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch return;
                }
            }
        };
        var tr: Trickler = .{ .w = &asw.interface };
        const th = try std.Thread.spawn(.{}, Trickler.run, .{&tr});
        defer {
            tr.stop.store(true, .release);
            th.join();
        }

        // Client MUST still send its keepalive PING despite PRIORITY every 25ms...
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const is_ping = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) == 0;
            f.deinit(testing.allocator);
            if (is_ping) break;
        }
        // ...and MUST still declare peer dead after keepalive_timeout_ms (80ms).
        try waitDead(io, &client, 1_500);
    }

    // 5. 1-byte trickled CONTINUATION sequence hits cumulative keepalive stall deadline.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .keepalive_time_ms = 80,
            .keepalive_timeout_ms = 100,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/slow-cont" }, true);
        defer s1.close();
        // Send HEADERS without END_HEADERS, then trickle 1-byte CONTINUATIONs every 30ms
        // (< 100ms per step, > 100ms cumulative).
        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, 0, 1, &h200);
        const ContTrickler = struct {
            w: *Io.Writer,
            stop: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                const one = [_]u8{0x00};
                for (0..25) |_| {
                    if (self.stop.load(.acquire)) return;
                    Io.sleep(testing.io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch return;
                    ctWrite(self.w, .continuation, 0, 1, &one) catch return;
                }
            }
        };
        var ctr: ContTrickler = .{ .w = &asw.interface };
        const th = try std.Thread.spawn(.{}, ContTrickler.run, .{&ctr});
        defer {
            ctr.stop.store(true, .release);
            th.join();
        }
        try waitDead(io, &client, 1_500);
    }

    // 6. Slow-link DATA frame making steady progress across total duration > keepalive_timeout_ms
    //    must NOT be torn down (per-progress deadline for DATA vs cumulative for HEADERS/CONTINUATION).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);
        ctSetNoDelay(cstream);
        ctSetNoDelay(accepted);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .keepalive_time_ms = 180,
            .keepalive_timeout_ms = 280,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/slow-data" }, true);
        defer s1.close();
        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &h200);

        // Emit one 10-byte DATA frame split into 5 x 2-byte writes spaced 70ms apart
        // (~350ms total > 280ms keepalive_timeout_ms, tolerating macOS background timer coalescing).
        const body = "0123456789";
        var hdr: [9]u8 = undefined;
        p2.putHeader(&hdr, body.len, .data, p2.flag_end_stream, 1);
        try asw.interface.writeAll(&hdr);
        try asw.interface.flush();
        for (0..5) |i| {
            Io.sleep(io, .{ .nanoseconds = 70 * std.time.ns_per_ms }, .awake) catch {};
            try asw.interface.writeAll(body[i * 2 ..][0..2]);
            try asw.interface.flush();
        }

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev1 = try s1.readEvent(arena.allocator());
        try testing.expect(ev1 == .headers);
        const ev2 = try s1.readEvent(arena.allocator());
        try testing.expect(ev2 == .data);
        try testing.expect(ev2.data.end_stream);
        try testing.expectEqualStrings(body, ev2.data.payload);
        try testing.expect(!client.dead.load(.acquire));
    }
}

test "R3 Batch 1 client regressions: cross-thread cancel UAF/cancelStream, receive-window deadlock, SETTINGS wire-order refund, and WINDOW_UPDATE flood" {
    const io = testing.io;

    // 1. P0-1: Cross-thread `Stream.cancel()` + worker `defer s.close()` stress AND `Client.cancelStream(sid)`.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // Background server drain thread so socket buffers never stall writes.
        const Drain = struct {
            r: *Io.Reader,
            fn run(self: *@This()) void {
                while (true) {
                    var f = ctRead(testing.allocator, self.r) catch return;
                    f.deinit(testing.allocator);
                }
            }
        };
        var dr: Drain = .{ .r = &asr.interface };
        const drain_th = try std.Thread.spawn(.{}, Drain.run, .{&dr});
        defer {
            client.deinit();
            cstream.close(io);
            drain_th.join();
        }

        const Worker = struct {
            s: *Stream,
            entered: Io.Event = .unset,
            fn run(self: *@This()) void {
                defer self.s.close();
                var arena = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena.deinit();
                self.entered.set(testing.io);
                _ = self.s.readEvent(arena.allocator()) catch {};
            }
        };

        for (0..32) |i| {
            const s = try client.openStream(.{ .path = "/cancel-race" }, true);
            const sid = s.id;
            var w: Worker = .{ .s = s };
            const wth = try std.Thread.spawn(.{}, Worker.run, .{&w});
            try w.entered.wait(io);
            if (i % 2 == 0) {
                try s.cancel();
            } else {
                try client.cancelStream(sid);
            }
            wth.join();
            try testing.expectEqual(@as(u32, 0), client.activeStreams());
            // Cancelling an already-closed stream ID is a safe no-op.
            try client.cancelStream(sid);
        }
    }
}

test "R3 Batch 1 client regressions (part 2): receive-window deadlock, SETTINGS wire-order refund, and WINDOW_UPDATE flood" {
    const io = testing.io;

    // 2. P1-1: Connection receive flow-control must NOT deadlock when unread streams pin > cwnd / 2.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [16384]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .connection_window_size = 65535,
            .initial_window_size = 40000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [16384]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");

        const s1 = try client.openStream(.{ .path = "/unread" }, true);
        defer s1.close();
        const s2 = try client.openStream(.{ .path = "/active" }, true);
        defer s2.close();

        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 1, &h200);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 3, &h200);

        // Pin 35,000 bytes (> 65535/2 = 32767) unread on stream 1 (split into <=16384B frames).
        const chunk16k: [16000]u8 = @splat('u');
        const chunk3k: [3000]u8 = @splat('u');
        try ctWrite(&asw.interface, .data, 0, 1, &chunk16k);
        try ctWrite(&asw.interface, .data, 0, 1, &chunk16k);
        try ctWrite(&asw.interface, .data, 0, 1, &chunk3k);

        // Send 30,000 bytes on stream 3 (leaving only 535 bytes of conn_recv_window).
        const chunk15k: [15000]u8 = @splat('a');
        try ctWrite(&asw.interface, .data, 0, 3, &chunk15k);
        try ctWrite(&asw.interface, .data, 0, 3, &chunk15k);
        var peer_conn_win: usize = 65535 - 35_000 - 30_000;
        var peer_stream_win: usize = 40_000 - 30_000;

        // Read headers + 30,000 bytes on stream 3: adaptive low-water MUST emit stream-0 WINDOW_UPDATE
        // even though 35,000 > cwnd/2 bytes remain pinned unread on stream 1.
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev_h = try s2.readEvent(arena.allocator());
        try testing.expect(ev_h == .headers);
        var rbuf: [8192]u8 = undefined;
        var got_s2: usize = 0;
        while (got_s2 < 30_000) {
            const n = try s2.readBody(&rbuf);
            try testing.expect(n > 0);
            got_s2 += n;
        }

        // Send 30,000 more bytes (END_STREAM) in chunks bounded by real replenished windows.
        var rem_send: usize = 30_000;
        var saw_conn_wu = false;
        while (rem_send > 0) {
            while (peer_conn_win == 0 or peer_stream_win == 0) {
                var f = try ctRead(testing.allocator, &asr.interface);
                defer f.deinit(testing.allocator);
                if (f.hdr.ftype == .window_update) {
                    const inc = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
                    if (f.hdr.sid == 0) {
                        peer_conn_win += inc;
                        saw_conn_wu = true;
                    } else if (f.hdr.sid == 3) {
                        peer_stream_win += inc;
                    }
                }
            }
            const send_n = @min(@min(rem_send, @min(peer_conn_win, peer_stream_win)), chunk15k.len);
            const flags: u8 = if (send_n == rem_send) p2.flag_end_stream else 0;
            try ctWrite(&asw.interface, .data, flags, 3, chunk15k[0..send_n]);
            peer_conn_win -= send_n;
            peer_stream_win -= send_n;
            rem_send -= send_n;
            while (got_s2 < 60_000 - rem_send) {
                const n = try s2.readBody(&rbuf);
                try testing.expect(n > 0);
                got_s2 += n;
            }
        }
        try testing.expect(saw_conn_wu);
        try testing.expectEqual(@as(usize, 0), try s2.readBody(&rbuf));
        try testing.expectEqual(@as(usize, 60_000), got_s2);
    }

    // 3. P1-2: `writeDataVecWindowForStream` detects unlocked-gap SETTINGS_INITIAL_WINDOW_SIZE
    //    reduction, refunds credit, and emits 0 over-window DATA bytes.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var dummy_r_buf: [16]u8 = undefined;
        var dummy_r = Io.Reader.fixed(&dummy_r_buf);
        var client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &fixed_w,
            .dec = hpack.Decoder.init(testing.allocator, 4096),
            .fw = .{ .io = io, .w = &fixed_w, .gpa = testing.allocator },
            .fw_bound = true,
        };
        defer {
            client.fw.deinitWithAllocator(testing.allocator);
            client.dec.deinit();
            client.streams.deinit(testing.allocator);
        }
        var st: Stream = .{ .client = &client, .id = 1, .send_window = 65535 - 16384 };
        client.conn_send_window = 65535 - 16384;
        try client.streams.put(testing.allocator, 1, &st);

        const iw_gen = client.peer_iw_reduce_gen.load(.monotonic);
        // Peer shrinks INITIAL_WINDOW_SIZE to 0 -> st.send_window drops to -16384, iw_gen increments.
        try client.applyInitialWindow(0);
        try testing.expectEqual(@as(i64, -16384), st.send_window);

        const payload: [16384]u8 = @splat('d');
        const slices = [_][]const u8{&payload};
        var idx: usize = 0;
        var off: usize = 0;
        const wrote = try client.writeDataVecWindowForStream(&st, &slices, &idx, &off, payload.len, false, iw_gen);
        try testing.expect(!wrote);
        try testing.expectEqual(@as(usize, 0), fixed_w.buffered().len);
        try testing.expectEqual(@as(i64, 0), st.send_window);
        try testing.expectEqual(@as(i64, 65535), client.conn_send_window);
    }

    // 4. P1-3: `handleWindowUpdate` ignores completed streams awaiting `close()` (no spurious RST)
    //    and charges FloodGuard on closed-stream WINDOW_UPDATE(incr >= 1024).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 4,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/done-wu" }, true);
        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &h200);
        // Send WU(0) and overflowing WU(max) while s1 is fully closed but still awaiting close().
        var wu0: [4]u8 = @splat(0);
        var wu_max: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu_max, 0x7fff_ffff, .big);
        try ctWrite(&asw.interface, .window_update, 0, 1, &wu0);
        try ctWrite(&asw.interface, .window_update, 0, 1, &wu_max);
        const fence = [_]u8{ 'w', 'u', 'd', 'o', 'n', 'e', '0', '1' };
        try ctWrite(&asw.interface, .ping, 0, 0, &fence);

        var saw_rst1 = false;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == 1) saw_rst1 = true;
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &fence)) break;
        }
        try testing.expect(!saw_rst1);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev1 = try s1.readEvent(arena.allocator());
        try testing.expect(ev1 == .headers);
        try testing.expectError(error.EndOfStream, s1.readEvent(arena.allocator()));
        s1.close();

        // Closed-stream WINDOW_UPDATE(incr = 4096 >= small_window_update_threshold) flood trips ENHANCE_YOUR_CALM.
        var wu4k: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu4k, 4096, .big);
        for (0..6) |_| ctWrite(&asw.interface, .window_update, 0, 1, &wu4k) catch break;

        var saw_calm = false;
        while (!saw_calm) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_calm = true;
            }
        }
    }
}

test "R3 Batch 2 client regressions: remote_closed EOF after peer close, host/:path checks, SETTINGS deferral, and mid-header keepalive enable" {
    const io = testing.io;

    // 1. P2-4: Completed response (END_STREAM) followed immediately by peer TCP close must yield
    //    clean `0` in `readBody` and `error.EndOfStream` in `readEvent` (not `error.ConnectionClosed`).
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        var accepted_closed = false;
        defer if (!accepted_closed) accepted.close(io);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // P2-9 outbound host/:path validation on Client.openStream.
        try testing.expectError(error.InvalidHeader, client.openStream(.{
            .method = "GET",
            .path = "*",
            .authority = "example.com",
        }, true));
        try testing.expectError(error.InvalidHeader, client.openStream(.{
            .method = "GET",
            .path = "/",
            .authority = "good.example",
            .headers = &.{.{ .name = "Host", .value = "evil.example" }},
        }, true));

        const s1 = try client.openStream(.{ .method = "OPTIONS", .path = "*", .authority = "example.com" }, true);
        defer s1.close();
        const s2 = try client.openStream(.{ .path = "/body-eof" }, true);
        defer s2.close();

        // Drain the 2 client request HEADERS so `accepted.close()` sends a clean TCP FIN (not RST).
        var req_seen: usize = 0;
        while (req_seen < 2) {
            var rf = try ctRead(testing.allocator, &asr.interface);
            if (rf.hdr.ftype == .headers) req_seen += 1;
            rf.deinit(testing.allocator);
        }

        const h200 = [_]u8{0x88};
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &h200);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, 3, &h200);
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, 3, "hello");
        // Immediately close TCP so client reader hits EOF and sets `client.dead = true`.
        accepted.close(io);
        accepted_closed = true;
        try waitDead(io, &client, 1_500);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev1 = try s1.readEvent(arena.allocator());
        try testing.expect(ev1 == .headers);
        try testing.expectError(error.EndOfStream, s1.readEvent(arena.allocator()));

        const ev2 = try s2.readEvent(arena.allocator());
        try testing.expect(ev2 == .headers);
        var buf: [32]u8 = undefined;
        const n1 = try s2.readBody(&buf);
        try testing.expectEqualStrings("hello", buf[0..n1]);
        try testing.expectEqual(@as(usize, 0), try s2.readBody(&buf));
    }

    // 2. P3-2: Enabling keepalive (`0 -> >0`) mid-header after a pre-enable stall must NOT
    //    falsely kill the connection across subsequent partial header chunks.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const port = srv.socket.address.ip4.port;
        const caddr = try net.IpAddress.parse("127.0.0.1", port);
        const cstream = try caddr.connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);
        ctSetNoDelay(cstream);
        ctSetNoDelay(accepted);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface); // keepalive initially disabled (0)
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = accepted.reader(io, &arbuf);
        var asw = accepted.writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/ka-enable" }, true);
        defer s1.close();

        const h200 = [_]u8{0x88};
        var frame: [10]u8 = undefined;
        p2.putHeader(frame[0..9], 1, .headers, p2.flag_end_headers | p2.flag_end_stream, 1);
        frame[9] = h200[0];

        // Send first 4 header bytes with keepalive disabled, wait 340ms (> upcoming 260ms timeout).
        try asw.interface.writeAll(frame[0..4]);
        try asw.interface.flush();
        Io.sleep(io, .{ .nanoseconds = 340 * std.time.ns_per_ms }, .awake) catch {};

        // Enable keepalive mid-header, then send 2 more bytes + final 4 bytes within 260ms.
        client.setKeepalive(220, 260);
        Io.sleep(io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
        try asw.interface.writeAll(frame[4..6]);
        try asw.interface.flush();
        Io.sleep(io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
        try asw.interface.writeAll(frame[6..10]);
        try asw.interface.flush();

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev = try s1.readEvent(arena.allocator());
        try testing.expect(ev == .headers);
        try testing.expect(ev.headers.end_stream);
        try testing.expect(!client.dead.load(.acquire));
    }

    // 3. P2-7 / P3-1: `applyPeerSettings` preserves `reduced` on raise-then-lower HTS and
    //    defers `peer_max_frame` until the entire SETTINGS frame validates.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var dummy_r_buf: [16]u8 = undefined;
        var dummy_r = Io.Reader.fixed(&dummy_r_buf);
        var client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &dummy_r,
            .w = &fixed_w,
            .dec = hpack.Decoder.init(testing.allocator, 4096),
            .fw = .{ .io = io, .w = &fixed_w, .gpa = testing.allocator },
            .fw_bound = true,
        };
        defer {
            client.fw.deinitWithAllocator(testing.allocator);
            client.dec.deinit();
        }

        var s_hts: [12]u8 = undefined;
        p2.putSetting(s_hts[0..6], p2.set_header_table_size, 8192);
        p2.putSetting(s_hts[6..12], p2.set_header_table_size, 4096);
        const hts = (try client.applyPeerSettings(&s_hts)).?;
        try testing.expect(hts.reduced);
        try testing.expectEqual(@as(u32, 4096), hts.min);
        try testing.expectEqual(@as(u32, 4096), hts.last);

        var s_bad: [12]u8 = undefined;
        p2.putSetting(s_bad[0..6], p2.set_max_frame_size, 65536);
        p2.putSetting(s_bad[6..12], p2.set_enable_push, 1);
        try testing.expectError(error.ProtocolError, client.applyPeerSettings(&s_bad));
        try testing.expectEqual(@as(u32, 16384), client.peer_max_frame.load(.acquire));
    }
}

test "R4: Client.waitPeerSettings, SETTINGS_NO_RFC7540_PRIORITIES, multi-header resolveInitialPriority, and closed-stream decodeDiscard" {
    const io = testing.io;

    // 1. `waitPeerSettings` times out on silent peer, unblocks upon server SETTINGS
    //    (exposing `peerSupportsExtendedConnect()` immediately), and client advertises
    //    `SETTINGS_NO_RFC7540_PRIORITIES = 1`.
    {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var srv = try addr.listen(io, .{ .mode = .stream, .reuse_address = true });
        defer srv.deinit(io);
        const cstream = try (try net.IpAddress.parse("127.0.0.1", srv.socket.address.ip4.port)).connect(io, .{ .mode = .stream });
        defer cstream.close(io);
        var accepted = try srv.accept(io);
        defer accepted.close(io);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var cr = cstream.reader(io, &crbuf);
        var cw = cstream.writer(io, &cwbuf);
        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var ar = accepted.reader(io, &arbuf);
        var aw = accepted.writer(io, &awbuf);

        var client: Client = undefined;
        try client.init(io, testing.allocator, &cr.interface, &cw.interface);
        defer client.deinit();

        // Drain client preface + verify `SETTINGS_NO_RFC7540_PRIORITIES = 1` was advertised.
        var pf: [p2.preface.len]u8 = undefined;
        try ar.interface.readSliceAll(&pf);
        var cset = try ctRead(testing.allocator, &ar.interface);
        defer cset.deinit(testing.allocator);
        try testing.expectEqual(p2.FrameType.settings, cset.hdr.ftype);
        var saw_no_7540 = false;
        var off: usize = 0;
        while (off + 6 <= cset.payload.len) : (off += 6) {
            if (std.mem.readInt(u16, cset.payload[off..][0..2], .big) == p2.set_no_rfc7540_priorities and
                std.mem.readInt(u32, cset.payload[off + 2 ..][0..4], .big) == 1)
            {
                saw_no_7540 = true;
            }
        }
        try testing.expect(saw_no_7540);

        // Before server sends initial SETTINGS, `waitPeerSettings` times out.
        try testing.expectError(error.Timeout, client.waitPeerSettings(20));

        // Server sends initial SETTINGS advertising Extended CONNECT -> `waitPeerSettings` unblocks immediately.
        var srv_set: [6]u8 = undefined;
        p2.putSetting(&srv_set, p2.set_enable_connect_protocol, 1);
        try ctWrite(&aw.interface, .settings, 0, 0, &srv_set);
        try client.waitPeerSettings(1_000);
        try testing.expect(client.peerSupportsExtendedConnect());

        // 2. Closed-stream inbound HEADERS advances HPACK via `decodeDiscard` so subsequent streams stay synced.
        const s1 = try client.openStream(.{ .method = "GET", .path = "/one", .authority = "example.com" }, true);
        s1.close();
        var enc = hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var blk1: std.ArrayList(u8) = .empty;
        defer blk1.deinit(testing.allocator);
        // Inserts `x-dyn-sync: retained-val` into dynamic table on closed stream 1.
        try enc.encodeResponse(testing.allocator, &blk1, 200, &.{
            .{ .name = "x-dyn-sync", .value = "retained-val" },
        }, null);
        try ctWrite(&aw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, blk1.items);

        // Stream 3 references the indexed entry created during stream 1's discarded HEADERS.
        const s3 = try client.openStream(.{ .method = "GET", .path = "/two", .authority = "example.com" }, true);
        defer s3.close();
        var blk3: std.ArrayList(u8) = .empty;
        defer blk3.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &blk3, 200, &.{
            .{ .name = "x-dyn-sync", .value = "retained-val" },
        }, null);
        try ctWrite(&aw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 3, blk3.items);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev = try s3.readEvent(arena.allocator());
        try testing.expect(ev == .headers);
        var saw_dyn = false;
        for (ev.headers.headers) |h| {
            if (std.mem.eql(u8, h.name, "x-dyn-sync") and std.mem.eql(u8, h.value, "retained-val")) saw_dyn = true;
        }
        try testing.expect(saw_dyn);

        // 3. Multi-header `resolveInitialPriority` merges lines per RFC 8941 §4.2.
        const p_merged = try client.resolveInitialPriority(.{
            .headers = &.{
                .{ .name = "priority", .value = "u=1" },
                .{ .name = "Priority", .value = "i" },
            },
        });
        try testing.expectEqual(@as(u3, 1), p_merged.urgency);
        try testing.expect(p_merged.incremental);

        const p_bad = try client.resolveInitialPriority(.{
            .headers = &.{
                .{ .name = "priority", .value = "invalid!!!" },
                .{ .name = "priority", .value = "u=0, i" },
            },
        });
        try testing.expectEqual(p2.StreamPriority.default, p_bad);
    }
}

test "Issues #66, #67, #68 & #70: client SETTINGS coalescing, early RST/GOAWAY preservation, frame_read_timeout_ms, MAX_HEADER_LIST_SIZE, ReadDeadline, and stream_pool" {
    const io = testing.io;
    const mkStream = struct {
        fn wrap(fd: std.posix.fd_t) net.Stream {
            return .{ .socket = .{
                .handle = fd,
                .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
            } };
        }
    }.wrap;

    // 1. Issues #66 & #68(MAX_HEADER_LIST_SIZE): coalesced SETTINGS + pre-flight HeadersTooLarge + wire-order overflow.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [8192]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .method = "POST", .path = "/up", .authority = "origin.test" }, false);
        defer s1.close();
        var req1 = try ctRead(testing.allocator, &asr.interface);
        req1.deinit(testing.allocator);

        var sbuf: [402 * 6]u8 = undefined;
        for (0..200) |i| {
            p2.putSetting(sbuf[(i * 2) * 6 ..][0..6], p2.set_initial_window_size, if (i % 2 == 0) 90_000 else 32_768);
            p2.putSetting(sbuf[(i * 2 + 1) * 6 ..][0..6], p2.set_max_concurrent_streams, @intCast(i + 2));
        }
        p2.putSetting(sbuf[400 * 6 ..][0..6], p2.set_max_concurrent_streams, 7);
        p2.putSetting(sbuf[401 * 6 ..][0..6], p2.set_max_header_list_size, 220);
        try ctWrite(&asw.interface, .settings, 0, 0, &sbuf);
        const ping_fence: [8]u8 = @splat(0x77);
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_fence);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const is_pong = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (is_pong) break;
        }

        try testing.expectEqual(@as(u32, 7), client.peerMaxStreams());
        try testing.expectEqual(@as(?u32, 220), client.peerMaxHeaderListSize());
        client.send_mu.lockUncancelable(io);
        const s1_win = s1.send_window;
        client.send_mu.unlock(io);
        try testing.expectEqual(@as(i64, 32_768), s1_win);
        try testing.expectEqual(@as(u64, 1), client.peer_iw_reduce_gen.load(.acquire));

        // Pre-flight SETTINGS_MAX_HEADER_LIST_SIZE check rejects oversized request & trailers without consuming next_id.
        const id_before = client.next_id.load(.acquire);
        const big_val: [200]u8 = @splat('v');
        try testing.expectError(error.HeadersTooLarge, client.openStream(.{
            .method = "GET",
            .path = "/big",
            .authority = "origin.test",
            .headers = &.{.{ .name = "x-oversized", .value = &big_val }},
        }, true));
        try testing.expectEqual(id_before, client.next_id.load(.acquire));
        try testing.expectError(error.HeadersTooLarge, s1.sendTrailers(&.{.{ .name = "x-tr", .value = &big_val }}));

        // Boost s1 send_window by +40_000, then send intermediate 0x7fff_ffff -> 32_768 -> GOAWAY(FLOW_CONTROL_ERROR).
        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 40_000, .big);
        try ctWrite(&asw.interface, .window_update, 0, s1.id, &wu);
        const ping_f: [8]u8 = @splat(0x11);
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_f);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const done = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (done) break;
        }

        var ovf: [12]u8 = undefined;
        p2.putSetting(ovf[0..6], p2.set_initial_window_size, 0x7fff_ffff);
        p2.putSetting(ovf[6..12], p2.set_initial_window_size, 32_768);
        try ctWrite(&asw.interface, .settings, 0, 0, &ovf);
        try waitDead(io, &client, 2_000);
        try testing.expect(client.isDead());
        const ga_code = try ctReadGoawayCode(testing.allocator, &asr.interface);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.flow_control_error)), ga_code);
    }

    // 2. Issue #67 & #70: early response + RST_STREAM(NO_ERROR), lagging GOAWAY semantics, and stream_pool reuse.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [8192]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // #70: sequential clean stream reuse from client.stream_pool.
        var first_ptr: ?*const Stream = null;
        for (0..6) |_| {
            const sp = try client.openStream(.{ .method = "GET", .path = "/pool", .authority = "origin.test" }, true);
            if (first_ptr == null) {
                first_ptr = sp;
            } else {
                try testing.expectEqual(first_ptr.?, sp);
            }
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
            try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, sp.id, &[_]u8{0x88});
            var ar = std.heap.ArenaAllocator.init(testing.allocator);
            defer ar.deinit();
            const ev = try sp.readEvent(ar.allocator());
            try testing.expect(ev == .headers and ev.headers.end_stream);
            sp.close();
            try testing.expectEqual(@as(usize, 1), client.stream_pool_len);
        }

        // #67a: complete response (END_STREAM) + RST_STREAM(NO_ERROR) while local upload is still open.
        const s_up = try client.openStream(.{ .method = "POST", .path = "/waf", .authority = "origin.test" }, false);
        var r_up = try ctRead(testing.allocator, &asr.interface);
        r_up.deinit(testing.allocator);

        var h403: std.ArrayList(u8) = .empty;
        defer h403.deinit(testing.allocator);
        try hpack.Encoder.encodeResponse(testing.allocator, &h403, 403, &.{});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s_up.id, h403.items);
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, s_up.id, "denied!");
        var rst_noerr: [4]u8 = undefined;
        std.mem.writeInt(u32, &rst_noerr, @backingInt(p2.ErrorCode.no_error), .big);
        try ctWrite(&asw.interface, .rst_stream, 0, s_up.id, &rst_noerr);
        const ping_sync: [8]u8 = @splat(0x22);
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_sync);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const done = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (done) break;
        }

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev_h = try s_up.readEvent(arena.allocator());
        try testing.expect(ev_h == .headers);
        var bbuf: [32]u8 = undefined;
        const bn1 = try s_up.readBody(&bbuf);
        try testing.expectEqualStrings("denied!", bbuf[0..bn1]);
        try testing.expectEqual(@as(usize, 0), try s_up.readBody(&bbuf));
        try testing.expectError(error.EndOfStream, s_up.readEvent(arena.allocator()));
        try testing.expectError(error.StreamReset, s_up.send("late-chunk", true));
        s_up.close();

        // Verify close() did NOT emit a redundant RST_STREAM(CANCEL).
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_sync);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.hdr.ftype != .rst_stream);
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0)) break;
        }

        // #67b: lagging GOAWAY(last_stream_id = 0) preserves completed stream, resets partial response stream,
        // and marks only untouched stream as retryable goaway_refused.
        const sa = try client.openStream(.{ .method = "GET", .path = "/done", .authority = "origin.test" }, true);
        defer sa.close();
        const sb = try client.openStream(.{ .method = "GET", .path = "/partial", .authority = "origin.test" }, true);
        defer sb.close();
        const sc = try client.openStream(.{ .method = "GET", .path = "/unprocessed", .authority = "origin.test" }, true);
        defer sc.close();
        for (0..3) |_| {
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
        }

        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, sa.id, &[_]u8{0x88});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, sb.id, &[_]u8{0x88});
        var ga0: [8]u8 = @splat(0);
        try ctWrite(&asw.interface, .goaway, 0, 0, &ga0);
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_sync);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            const done = f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack != 0);
            f.deinit(testing.allocator);
            if (done) break;
        }

        const eva = try sa.readEvent(arena.allocator());
        try testing.expect(eva == .headers and eva.headers.end_stream);
        try testing.expectError(error.EndOfStream, sa.readEvent(arena.allocator()));

        const evb = try sb.readEvent(arena.allocator());
        try testing.expect(evb == .headers and !evb.headers.end_stream);
        try testing.expectError(error.StreamReset, sb.readBody(&bbuf));

        const evc = try sc.readEvent(arena.allocator());
        try testing.expect(evc == .goaway);
    }

    // 3. Issue #68: frame_read_timeout_ms (keepalive=0), slow-DATA 1B trickle cap, and ReadDeadline hooks.
    {
        // 3a. Mid-header stall with keepalive_time_ms == 0 trips frame_read_timeout_ms.
        {
            var fds: [2]c_int = undefined;
            if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
            defer _ = std.c.close(fds[0]);
            defer _ = std.c.close(fds[1]);

            var crbuf: [4096]u8 = undefined;
            var cwbuf: [4096]u8 = undefined;
            var csr = mkStream(fds[0]).reader(io, &crbuf);
            var csw = mkStream(fds[0]).writer(io, &cwbuf);
            var client: Client = undefined;
            try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
                .keepalive_time_ms = 0,
                .frame_read_timeout_ms = 80,
            });
            defer client.deinit();

            var arbuf: [4096]u8 = undefined;
            var awbuf: [4096]u8 = undefined;
            var asr = mkStream(fds[1]).reader(io, &arbuf);
            var asw = mkStream(fds[1]).writer(io, &awbuf);
            try ctHandshake(&asr.interface, &asw.interface);

            try asw.interface.writeAll(&[_]u8{ 0x00, 0x00, 0x04 });
            try asw.interface.flush();
            try waitDead(io, &client, 2_000);
            try testing.expect(client.isDead());
            try testing.expect(!client.canOpenStream());
        }

        // 3b. Slow-DATA 1-byte trickle exceeding frame_read_timeout_ms terminates connection.
        {
            var fds: [2]c_int = undefined;
            if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
            defer _ = std.c.close(fds[0]);
            defer _ = std.c.close(fds[1]);

            var crbuf: [4096]u8 = undefined;
            var cwbuf: [4096]u8 = undefined;
            var csr = mkStream(fds[0]).reader(io, &crbuf);
            var csw = mkStream(fds[0]).writer(io, &cwbuf);
            var client: Client = undefined;
            try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
                .keepalive_time_ms = 300,
                .keepalive_timeout_ms = 350,
                .frame_read_timeout_ms = 90,
            });
            defer client.deinit();

            var arbuf: [4096]u8 = undefined;
            var awbuf: [4096]u8 = undefined;
            var asr = mkStream(fds[1]).reader(io, &arbuf);
            var asw = mkStream(fds[1]).writer(io, &awbuf);
            try ctHandshake(&asr.interface, &asw.interface);

            const s = try client.openStream(.{ .method = "GET", .path = "/tarpit", .authority = "origin.test" }, true);
            defer s.close();
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
            try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s.id, &[_]u8{0x88});

            var dhdr: [9]u8 = undefined;
            p2.putHeader(&dhdr, 40, .data, p2.flag_end_stream, s.id);
            try asw.interface.writeAll(&dhdr);
            try asw.interface.flush();
            for (0..20) |_| {
                if (client.isDead()) break;
                Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
                asw.interface.writeAll("x") catch break;
                asw.interface.flush() catch break;
            }
            try waitDead(io, &client, 2_000);
            try testing.expect(client.isDead());
        }

        // 3c. Client.Config.read_deadline over non-blocking poll() + wake_read pipe.
        {
            const ClientPollReader = struct {
                io: Io,
                fd: std.posix.fd_t,
                wake_r: std.posix.fd_t,
                wake_w: std.posix.fd_t,
                deadline_ns: ?i96 = null,
                timed_out: bool = false,
                in_poll: std.atomic.Value(bool) = .init(false),
                interface: Io.Reader,

                fn init(r_io: Io, fd: std.posix.fd_t, buf: []u8) !@This() {
                    const o_nb: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
                    const fl = std.c.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
                    if (fl < 0 or std.c.fcntl(fd, std.posix.F.SETFL, fl | o_nb) < 0) return error.FcntlFailed;
                    var p: [2]c_int = undefined;
                    if (std.c.pipe(&p) != 0) return error.PipeFailed;
                    for (p) |pfd| {
                        const pf = std.c.fcntl(pfd, std.posix.F.GETFL, @as(c_int, 0));
                        if (pf >= 0) _ = std.c.fcntl(pfd, std.posix.F.SETFL, pf | o_nb);
                    }
                    return .{
                        .io = r_io,
                        .fd = fd,
                        .wake_r = p[0],
                        .wake_w = p[1],
                        .interface = .{
                            .vtable = &.{ .stream = streamImpl },
                            .buffer = buf,
                            .seek = 0,
                            .end = 0,
                        },
                    };
                }
                fn deinit(self: *@This()) void {
                    _ = std.c.close(self.wake_r);
                    _ = std.c.close(self.wake_w);
                }
                fn hooks(self: *@This(), slice_ms: u64) ReadDeadline {
                    return .{
                        .ctx = self,
                        .set_deadline_ns = setDeadlineNs,
                        .take_timeout = takeTimeout,
                        .wake_read = wakeRead,
                        .poll_slice_ms = slice_ms,
                    };
                }
                fn setDeadlineNs(raw: *anyopaque, duration_ns: u64) void {
                    const self: *@This() = @ptrCast(@alignCast(raw));
                    if (duration_ns == 0) {
                        self.deadline_ns = null;
                        return;
                    }
                    const ms = std.math.divCeil(u64, duration_ns, std.time.ns_per_ms) catch std.math.maxInt(u64);
                    self.deadline_ns = Io.Timestamp.now(self.io, .awake).nanoseconds + @as(i96, ms) * std.time.ns_per_ms;
                }
                fn takeTimeout(raw: *anyopaque) bool {
                    const self: *@This() = @ptrCast(@alignCast(raw));
                    const was = self.timed_out;
                    self.timed_out = false;
                    return was;
                }
                fn wakeRead(raw: *anyopaque) void {
                    const self: *@This() = @ptrCast(@alignCast(raw));
                    const b = [1]u8{1};
                    _ = std.c.write(self.wake_w, &b, 1);
                }
                fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
                    const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
                    const dest = limit.slice(try io_w.writableSliceGreedy(1));
                    while (true) {
                        const n = std.c.read(self.fd, dest.ptr, dest.len);
                        if (n > 0) {
                            io_w.advance(@intCast(n));
                            return @intCast(n);
                        }
                        if (n == 0) return error.EndOfStream;
                        const eno: std.posix.E = @fromBackingInt(@as(u16, @intCast(std.c._errno().*)));
                        if (eno == .INTR) continue;
                        if (eno != .AGAIN) return error.ReadFailed;

                        var timeout_ms: c_int = -1;
                        if (self.deadline_ns) |dl| {
                            const rem = dl - Io.Timestamp.now(self.io, .awake).nanoseconds;
                            if (rem <= 0) {
                                self.timed_out = true;
                                return error.ReadFailed;
                            }
                            const rem_ms = std.math.divCeil(u64, @intCast(rem), std.time.ns_per_ms) catch 1;
                            timeout_ms = @intCast(@min(rem_ms, @as(u64, std.math.maxInt(c_int))));
                        }
                        var pfds: [2]std.posix.pollfd = .{
                            .{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 },
                            .{ .fd = self.wake_r, .events = std.posix.POLL.IN, .revents = 0 },
                        };
                        self.in_poll.store(true, .release);
                        const rc = std.c.poll(&pfds, 2, timeout_ms);
                        self.in_poll.store(false, .release);
                        if (rc == 0) {
                            self.timed_out = true;
                            return error.ReadFailed;
                        }
                        if (rc < 0) return error.ReadFailed;
                        if ((pfds[1].revents & std.posix.POLL.IN) != 0) {
                            var tmp: [16]u8 = undefined;
                            while (std.c.read(self.wake_r, &tmp, tmp.len) > 0) {}
                            self.timed_out = true;
                            return error.ReadFailed;
                        }
                    }
                }
            };

            var fds: [2]c_int = undefined;
            if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
            defer _ = std.c.close(fds[0]);
            defer _ = std.c.close(fds[1]);

            var pr_buf: [4096]u8 = undefined;
            var pr = try ClientPollReader.init(io, fds[0], &pr_buf);
            defer pr.deinit();
            var cwbuf: [4096]u8 = undefined;
            var csw = mkStream(fds[0]).writer(io, &cwbuf);

            var client: Client = undefined;
            try client.initWithConfig(io, testing.allocator, &pr.interface, &csw.interface, .{
                .read_deadline = pr.hooks(10_000),
                .frame_read_timeout_ms = 5_000,
                .write_timeout_ms = 0,
                .spawn_reader_thread = true,
            });

            var arbuf: [4096]u8 = undefined;
            var awbuf: [4096]u8 = undefined;
            var asr = mkStream(fds[1]).reader(io, &arbuf);
            var asw = mkStream(fds[1]).writer(io, &awbuf);
            try ctHandshake(&asr.interface, &asw.interface);

            const s = try client.openStream(.{ .method = "GET", .path = "/rd", .authority = "origin.test" }, true);
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
            try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s.id, &[_]u8{0x88});
            try ctWrite(&asw.interface, .data, p2.flag_end_stream, s.id, "rd-ok");

            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            _ = try s.readEvent(arena.allocator());
            var bbuf: [16]u8 = undefined;
            const n = try s.readBody(&bbuf);
            try testing.expectEqualStrings("rd-ok", bbuf[0..n]);
            s.close();

            while (!pr.in_poll.load(.acquire)) {
                Io.sleep(io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
            }
            const t0 = Io.Timestamp.now(io, .awake).nanoseconds;
            client.deinit();
            const dt_ms = @divTrunc(Io.Timestamp.now(io, .awake).nanoseconds - t0, std.time.ns_per_ms);
            try testing.expect(dt_ms < 1_500);
        }
    }
}

test "Client P1/P2/P3 hardening regressions: non-Threaded guard, conn low-water & EOF flush, half-closed WU, openStreamWithBody early-close/GOAWAY, 0.5-RTT HPACK, peer_reset, plain CONNECT trailers, P2-8/P2-9" {
    const io = testing.io;
    const mkStream = struct {
        fn wrap(fd: std.posix.fd_t) net.Stream {
            return .{ .socket = .{
                .handle = fd,
                .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
            } };
        }
    }.wrap;

    // 1. P1-2: Client.initWithConfig(.{ .spawn_reader_thread = true }) rejects non-Threaded Io cleanly.
    {
        var non_threaded_vt = io.vtable.*;
        const non_threaded_io: Io = .{
            .userdata = io.userdata,
            .vtable = &non_threaded_vt,
        };
        try testing.expect(!p2.isThreadedIo(non_threaded_io));

        var rbuf: [64]u8 = undefined;
        var wbuf: [64]u8 = undefined;
        var r = Io.Reader.fixed(&rbuf);
        var w = Io.Writer.fixed(&wbuf);
        var client: Client = undefined;
        try testing.expectError(error.SystemResources, client.initWithConfig(non_threaded_io, testing.allocator, &r, &w, .{
            .spawn_reader_thread = true,
        }));
    }

    // 2. P1-3: Client adaptive conn receive-window low-water replenishment + empty DATA(END_STREAM) flush.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .connection_window_size = 65535,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [8192]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshakeFloor(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/s1" }, true);
        defer s1.close();
        const s3 = try client.openStream(.{ .path = "/s3" }, true);
        defer s3.close();
        for (0..2) |_| {
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
        }

        const c15k: [15_000]u8 = @splat('a');
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s1.id, &[_]u8{0x88});
        try ctWrite(&asw.interface, .data, 0, s1.id, &c15k);
        try ctWrite(&asw.interface, .data, 0, s1.id, &c15k);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        _ = try s1.readEvent(arena.allocator());
        var sink_buf: [32_768]u8 = undefined;
        var got_s1: usize = 0;
        while (got_s1 < 30_000) {
            got_s1 += try s1.readBody(sink_buf[got_s1..]);
        }
        // conn_recv_pending = 30000 (< 32767 half-window), so no stream-0 WU yet.
        // Now fill remaining 35535B of conn_recv_window on unread s3 -> conn_recv_window hits 0 <= pending (30000).
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s3.id, &[_]u8{0x88});
        try ctWrite(&asw.interface, .data, 0, s3.id, &c15k);
        try ctWrite(&asw.interface, .data, 0, s3.id, &c15k);
        const c5535: [5535]u8 = @splat('b');
        try ctWrite(&asw.interface, .data, 0, s3.id, &c5535);

        const ping_lw = [_]u8{ 'l', 'o', 'w', 'w', 'a', 't', 'e', 'r' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_lw);
        var conn_wu: u32 = 0;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
                conn_wu += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
            }
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_lw)) break;
        }
        try testing.expectEqual(@as(u32, 30_000), conn_wu);

        // Drain s3 and test empty DATA(END_STREAM) flushes pending credit on s1.
        _ = try s3.readEvent(arena.allocator());
        var got_s3: usize = 0;
        while (got_s3 < 35_535) {
            var chunk: [16384]u8 = undefined;
            got_s3 += try s3.readBody(&chunk);
        }
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, s3.id, "");
        try testing.expectEqual(@as(usize, 0), try s3.readBody(&sink_buf));

        const ping_eof = [_]u8{ 'e', 'o', 'f', 'f', 'l', 'u', 's', 'h' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_eof);
        var wu_after_eof: u32 = 0;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .window_update and f.hdr.sid == 0) {
                wu_after_eof += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
            }
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_eof)) break;
        }
        try testing.expectEqual(@as(u32, 35_535), wu_after_eof);

        // Cleanly finish s1 with empty DATA(END_STREAM) as well.
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, s1.id, "");
        try testing.expectEqual(@as(usize, 0), try s1.readBody(&sink_buf));
    }

    // 3. P1-4: half-closed (local) stream ignores large WINDOW_UPDATE without FLOW_CONTROL_ERROR RST.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/half-closed-wu" }, true); // local_closed = true, !remote_closed
        defer s1.close();
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);

        var wu_max: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu_max, 0x7fff_ffff, .big);
        try ctWrite(&asw.interface, .window_update, 0, s1.id, &wu_max);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s1.id, &[_]u8{0x88});
        const fence = [_]u8{ 'h', 'c', 'w', 'u', '0', '0', '0', '1' };
        try ctWrite(&asw.interface, .ping, 0, 0, &fence);

        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.hdr.ftype != .rst_stream);
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0) break;
        }
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev = try s1.readEvent(arena.allocator());
        try testing.expect(ev == .headers);
    }

    // 4. openStreamWithBody > 64 KiB preserves peer_early_closed (200 + RST NO_ERROR) and surfaces GoingAway.
    for ([_]bool{ true, false }) |test_early_ok| {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [65536]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const body = try testing.allocator.alloc(u8, 80 * 1024);
        defer testing.allocator.free(body);
        @memset(body, 'u');

        const OpResult = struct {
            res: anyerror!*Stream = error.Canceled,
            done: Io.Event = .unset,
            fn run(c_ptr: *Client, payload_bytes: []const u8, out: *@This()) void {
                out.res = c_ptr.openStreamWithBody(.{ .method = "POST", .path = "/big", .authority = "origin.test" }, payload_bytes, true);
                out.done.set(c_ptr.io);
            }
        };
        var op: OpResult = .{};
        const th = try std.Thread.spawn(.{}, OpResult.run, .{ &client, body, &op });
        defer {
            client.kill();
            th.join();
            if (op.res) |st| st.close() else |_| {}
        }

        // Consume opening HEADERS and initial 65535B of DATA so worker is blocked in `st.send`.
        var got_data: usize = 0;
        while (got_data < 65_535) {
            var f = try ctRead(testing.allocator, &asr.interface);
            if (f.hdr.ftype == .data) got_data += f.payload.len;
            f.deinit(testing.allocator);
        }

        if (test_early_ok) {
            try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, 1, &[_]u8{0x88});
            var rst_noerr: [4]u8 = undefined;
            std.mem.writeInt(u32, &rst_noerr, @backingInt(p2.ErrorCode.no_error), .big);
            try ctWrite(&asw.interface, .rst_stream, 0, 1, &rst_noerr);
            op.done.waitUncancelable(io);
            const st = try op.res;
            op.res = error.Canceled; // consumed below
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const ev = try st.readEvent(arena.allocator());
            try testing.expect(ev == .headers and ev.headers.end_stream);
            st.close();
        } else {
            const ga: [8]u8 = @splat(0);
            try ctWrite(&asw.interface, .goaway, 0, 0, &ga);
            op.done.waitUncancelable(io);
            try testing.expectError(error.GoingAway, op.res);
        }
    }

    // 5. P2-2: Client with max_decoder_table_size = 0 decodes 0.5-RTT dynamic entries pre-ACK,
    //    then rejects post-ACK TSU > 0 with GOAWAY(COMPRESSION_ERROR).
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_decoder_table_size = 0,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        var wu = try ctRead(testing.allocator, &asr.interface);
        wu.deinit(testing.allocator);
        try ctWrite(&asw.interface, .settings, 0, 0, "");

        const s1 = try client.openStream(.{ .path = "/p1" }, true);
        defer s1.close();
        const s3 = try client.openStream(.{ .path = "/p3" }, true);
        defer s3.close();
        const s5 = try client.openStream(.{ .path = "/p5" }, true);
        defer s5.close();
        for (0..3) |_| {
            var rf = try ctRead(testing.allocator, &asr.interface);
            rf.deinit(testing.allocator);
        }

        // Send 0.5-RTT responses BEFORE ACKing client's SETTINGS(max_header_table_size = 0).
        var enc = hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var rb1: std.ArrayList(u8) = .empty;
        defer rb1.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &rb1, 200, &.{.{ .name = "x-rtt", .value = "ok" }}, null);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s1.id, rb1.items);

        var rb3: std.ArrayList(u8) = .empty;
        defer rb3.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &rb3, 200, &.{.{ .name = "x-rtt", .value = "ok" }}, null);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s3.id, rb3.items);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const e1 = try s1.readEvent(arena.allocator());
        try testing.expect(e1 == .headers);
        const e3 = try s3.readEvent(arena.allocator());
        try testing.expect(e3 == .headers);
        try testing.expectEqualStrings("ok", e3.headers.headers[1].value);

        // Now ACK client's SETTINGS and emit TSU > 0 on s5 -> GOAWAY(COMPRESSION_ERROR).
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");
        const bad_tsu = [_]u8{ 0x3f, 0x01, 0x88 };
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s5.id, &bad_tsu);
        const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.compression_error)), code);
    }

    // 6. P2-6 & P2-7: peer_reset + DATA -> GOAWAY(STREAM_CLOSED); plain CONNECT rejects trailers.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.init(io, testing.allocator, &csr.interface, &csw.interface);
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // P2-7: plain CONNECT rejects sendTrailers locally, reads tunnel DATA, then resets trailing HEADERS.
        const sc = try client.openStream(.{ .method = "CONNECT", .authority = "tunnel.example:443" }, false);
        defer sc.close();
        try testing.expectError(error.InvalidTrailer, sc.sendTrailers(&.{.{ .name = "x-t", .value = "1" }}));
        var rc = try ctRead(testing.allocator, &asr.interface);
        rc.deinit(testing.allocator);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, sc.id, &[_]u8{0x88});
        try ctWrite(&asw.interface, .data, 0, sc.id, "tun-ok");
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        _ = try sc.readEvent(arena.allocator());
        var tb: [16]u8 = undefined;
        const tn = try sc.readBody(&tb);
        try testing.expectEqualStrings("tun-ok", tb[0..tn]);

        // Trailing HEADERS after 2xx plain CONNECT -> RST_STREAM(PROTOCOL_ERROR).
        var tr_blk: std.ArrayList(u8) = .empty;
        defer tr_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeTrailers(testing.allocator, &tr_blk, &.{.{ .name = "x-tr", .value = "1" }});
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, sc.id, tr_blk.items);
        var saw_proto_rst = false;
        while (!saw_proto_rst) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .rst_stream and f.hdr.sid == sc.id) {
                try testing.expectEqual(@backingInt(p2.ErrorCode.protocol_error), std.mem.readInt(u32, f.payload[0..4], .big));
                saw_proto_rst = true;
            }
        }

        // P2-6: after peer RST_STREAM, subsequent peer DATA -> GOAWAY(STREAM_CLOSED).
        const sr = try client.openStream(.{ .path = "/peer-rst" }, false);
        defer sr.close();
        var rr = try ctRead(testing.allocator, &asr.interface);
        rr.deinit(testing.allocator);
        var rst_cancel: [4]u8 = undefined;
        std.mem.writeInt(u32, &rst_cancel, @backingInt(p2.ErrorCode.cancel), .big);
        try ctWrite(&asw.interface, .rst_stream, 0, sr.id, &rst_cancel);
        try ctWrite(&asw.interface, .data, p2.flag_end_stream, sr.id, "after-rst");
        const ga_code = try ctReadGoawayCode(testing.allocator, &asr.interface);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.stream_closed)), ga_code);
    }

    // 7. P2-8 & P2-9: te OWS accepted, peer_max_header_list TOCTOU, 1B large-frame trickle timeout,
    //    setKeepalive(0, 0) with in-flight PING ACK, and 0B CONTINUATION FloodGuard cap.
    {
        // 7a. `te: trailers ` OWS accepted + peer_max_header_list TOCTOU after MAX_CONCURRENT_STREAMS unblock.
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 2,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        var pf: [p2.preface.len]u8 = undefined;
        try asr.interface.readSliceAll(&pf);
        var cs = try ctRead(testing.allocator, &asr.interface);
        cs.deinit(testing.allocator);
        var wu = try ctRead(testing.allocator, &asr.interface);
        wu.deinit(testing.allocator);
        var s_mcs: [6]u8 = undefined;
        p2.putSetting(&s_mcs, p2.set_max_concurrent_streams, 1);
        try ctWrite(&asw.interface, .settings, 0, 0, &s_mcs);
        try ctWrite(&asw.interface, .settings, p2.flag_ack, 0, "");
        try client.waitPeerSettings(1_000);

        const s1 = try client.openStream(.{
            .path = "/te-ows",
            .headers = &.{.{ .name = "te", .value = " trailers " }},
        }, true);
        defer s1.close();
        var rf1 = try ctRead(testing.allocator, &asr.interface);
        rf1.deinit(testing.allocator);
        // Drain SETTINGS(ACK) from server ACK path.
        var ack1 = try ctRead(testing.allocator, &asr.interface);
        ack1.deinit(testing.allocator);

        const BlockedOpen = struct {
            res: anyerror!*Stream = error.Canceled,
            done: Io.Event = .unset,
            fn run(c_ptr: *Client, out: *@This()) void {
                out.res = c_ptr.openStream(.{
                    .path = "/blocked",
                    .headers = &.{.{ .name = "x-big-header", .value = "12345678901234567890" }},
                }, true);
                out.done.set(c_ptr.io);
            }
        };
        var bo: BlockedOpen = .{};
        const bth = try std.Thread.spawn(.{}, BlockedOpen.run, .{ &client, &bo });
        defer {
            client.kill();
            bth.join();
            if (bo.res) |st| st.close() else |_| {}
        }
        // Let worker park in `admit_cond`.
        Io.sleep(io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

        // Shrink MAX_HEADER_LIST_SIZE to 32 while helper is blocked in admit_cond, then complete s1.
        var s_mhls: [6]u8 = undefined;
        p2.putSetting(&s_mhls, p2.set_max_header_list_size, 32);
        try ctWrite(&asw.interface, .settings, 0, 0, &s_mhls);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s1.id, &[_]u8{0x88});
        bo.done.waitUncancelable(io);
        try testing.expectError(error.HeadersTooLarge, bo.res);

        // Wait for SETTINGS(ACK) and verify NO HEADERS for blocked stream landed on the wire.
        const ping_toctou = [_]u8{ 't', 'o', 'c', 't', 'o', 'u', '0', '1' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_toctou);
        var saw_settings_ack = false;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.hdr.ftype != .headers);
            if (f.hdr.ftype == .settings and (f.hdr.flags & p2.flag_ack) != 0) saw_settings_ack = true;
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_toctou)) break;
        }
        try testing.expect(saw_settings_ack);
    }

    // 7b. P2-9: setKeepalive(0, 0) while keepalive PING is in flight must not count PING(ACK) as flood.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_control_frames_per_window = 2,
            .control_frame_window_ms = 10_000,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        client.setKeepalive(30, 500);
        var ka_ping_payload: [8]u8 = undefined;
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) == 0) {
                @memcpy(&ka_ping_payload, f.payload);
                break;
            }
        }
        client.setKeepalive(0, 0);
        try ctWrite(&asw.interface, .ping, p2.flag_ack, 0, &ka_ping_payload);
        // Send one unknown frame + the non-ACK ping_ok fence (2 control frames <= 2):
        // if KA PING(ACK) had been miscounted, ping_ok would be 3rd (> 2) and trip ENHANCE_YOUR_CALM.
        var unk: [1]u8 = .{0};
        var hb_unk: [9]u8 = undefined;
        std.mem.writeInt(u24, hb_unk[0..3], 1, .big);
        hb_unk[3] = 0xf0;
        hb_unk[4] = 0;
        std.mem.writeInt(u32, hb_unk[5..9], 0, .big);
        try asw.interface.writeAll(&hb_unk);
        try asw.interface.writeAll(&unk);
        try asw.interface.flush();
        const ping_ok = [_]u8{ 'k', 'a', 'o', 'k', '0', '0', '0', '1' };
        try ctWrite(&asw.interface, .ping, 0, 0, &ping_ok);
        while (true) {
            var f = try ctRead(testing.allocator, &asr.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.hdr.ftype != .goaway);
            if (f.hdr.ftype == .ping and (f.hdr.flags & p2.flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_ok)) break;
        }
    }

    // 7c. P2-8 large-frame 1B trickle timeout & P2-9 0B CONTINUATION FloodGuard cap.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_frame_size = 1 << 20,
            .frame_read_timeout_ms = 80,
            .keepalive_time_ms = 0,
        });
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/trickle-big" }, true);
        defer s1.close();
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers, s1.id, &[_]u8{0x88});

        // Claim a 512 KiB DATA payload and trickle just 1 byte: must fail within ~80ms (< 1s), not ~8s+.
        const t0 = Io.Timestamp.now(io, .awake).nanoseconds;
        var dhdr: [9]u8 = undefined;
        p2.putHeader(&dhdr, 512 * 1024, .data, p2.flag_end_stream, s1.id);
        try asw.interface.writeAll(&dhdr);
        try asw.interface.writeAll("x");
        try asw.interface.flush();
        try waitDead(io, &client, 1_000);
        const dt_ms = @divTrunc(Io.Timestamp.now(io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(dt_ms < 1_000);
    }

    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_empty_data_frames = 5,
            .max_control_frames_per_window = 0,
        });
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s1 = try client.openStream(.{ .path = "/empty-cont" }, true);
        defer s1.close();
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);

        try ctWrite(&asw.interface, .headers, 0, s1.id, &[_]u8{0x88});
        for (0..6) |_| ctWrite(&asw.interface, .continuation, 0, s1.id, "") catch break;
        const code = try ctReadGoawayCode(testing.allocator, &asr.interface);
        try testing.expectEqual(@as(u32, @backingInt(p2.ErrorCode.enhance_your_calm)), code);
    }
}

test "CDN audit: Client.endOp/deinit immediate heap destroy (no self.io/futex UAF), setKeepalive lifecycle, stream_pool_cap, and releaseScratch > 64 KiB" {
    const io = testing.io;
    const mkStream = struct {
        fn make(fd: std.posix.fd_t) net.Stream {
            return .{ .socket = .{
                .handle = fd,
                .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
            } };
        }
    }.make;

    // 1. Stress `client.deinit(); gpa.destroy(client);` IMMEDIATELY while an in-flight
    //    `readEvent` + `setKeepalive` thread exits through `endOp()`. Under `testing.allocator`
    //    (`0xaa` free poisoning), touching `self.io` or `&self.op_state` after `deinit` returns
    //    would immediately crash or corrupt freed memory.
    for (0..24) |_| {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);

        const client = try testing.allocator.create(Client);
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .write_timeout_ms = 0,
            .stream_pool_cap = 0,
        });

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s = try client.openStream(.{ .path = "/deinit-race" }, true);
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);

        const RaceReader = struct {
            s: *Stream,
            entered: Io.Event = .unset,
            fn run(self: *@This()) void {
                var arena = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena.deinit();
                self.entered.set(testing.io);
                _ = self.s.readEvent(arena.allocator()) catch {};
            }
        };
        var rr: RaceReader = .{ .s = s };
        const rt = try std.Thread.spawn(.{}, RaceReader.run, .{&rr});
        try rr.entered.wait(io);
        // Yield briefly so `rt` enters `tryBeginOp()` and parks in `readEvent`,
        // then call `setKeepalive` and immediately destroy the heap-allocated `Client`.
        Io.sleep(io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
        client.setKeepalive(10_000, 5_000);
        client.deinit();
        testing.allocator.destroy(client);
        rt.join();
    }

    // 2. Verify `stream_pool_cap = 0` disables pooling and `releaseScratch` retains `max_frame_size = 128 KiB`.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_frame_size = 128 * 1024,
            .stream_pool_cap = 0,
            .write_timeout_ms = 0,
        });
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const s = try client.openStream(.{ .method = "GET", .path = "/no-pool" }, true);
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);
        try ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, &[_]u8{0x88});
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        _ = try s.readEvent(arena.allocator());
        s.close();
        try testing.expectEqual(@as(usize, 0), client.stream_pool_len);

        // Verify `releaseScratch` retains up to configured `max_frame_size = 128 KiB`.
        var fake_buf: [64]u8 = undefined;
        var fake_r = Io.Reader.fixed(&fake_buf);
        var fake_w = Io.Writer.fixed(&fake_buf);
        var scratch_client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &fake_r,
            .w = &fake_w,
            .dec = hpack.Decoder.init(testing.allocator, 4096),
            .cfg = .{ .max_frame_size = 128 * 1024 },
        };
        defer scratch_client.deinit();
        const sl = try scratch_client.borrowScratch(128 * 1024);
        try testing.expectEqual(@as(usize, 128 * 1024), sl.len);
        const cap_before = scratch_client.rx_scratch.capacity;
        scratch_client.releaseScratch();
        try testing.expectEqual(cap_before, scratch_client.rx_scratch.capacity);
    }
}

test "Issue #73: Client timed writes and waitReadChunkEx fail fast on ConcurrencyUnavailable" {
    const mkStream = struct {
        fn wrap(fd: std.posix.fd_t) net.Stream {
            return .{ .socket = .{
                .handle = fd,
                .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
            } };
        }
    }.wrap;

    var no_conc: Io.Threaded = .init(testing.allocator, .{
        .concurrent_limit = .nothing,
        .environ = .empty,
    });
    defer no_conc.deinit();
    const io = no_conc.io();

    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    var crbuf: [64]u8 = undefined;
    var cwbuf: [64]u8 = undefined;
    var csr = mkStream(fds[0]).reader(io, &crbuf);
    var csw = mkStream(fds[0]).writer(io, &cwbuf);

    // 1. initWithConfig with write_timeout_ms > 0 fails fast with ConcurrencyUnavailable.
    {
        var c: Client = undefined;
        try testing.expectError(error.ConcurrencyUnavailable, c.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .write_timeout_ms = 5_000,
        }));
    }

    // 2. waitReadChunkEx with frame_read_timeout_ms > 0, keepalive_time_ms > 0,
    //    or hard_deadline_ns != null fails fast instead of blocking unbounded.
    const now = Io.Timestamp.now(io, .awake).nanoseconds;
    var dst: [16]u8 = undefined;

    {
        var c: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &csr.interface,
            .w = &csw.interface,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .cfg = .{ .frame_read_timeout_ms = 5_000 },
        };
        defer c.deinit();
        try testing.expectError(error.ConcurrencyUnavailable, c.waitReadChunkEx(&dst, false, now, null));
        try testing.expect(c.isDead());
    }
    {
        var c: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &csr.interface,
            .w = &csw.interface,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .cfg = .{ .frame_read_timeout_ms = 0, .keepalive_time_ms = 5_000 },
            .keepalive_time_ms = .init(5_000),
        };
        defer c.deinit();
        try testing.expectError(error.ConcurrencyUnavailable, c.waitReadChunkEx(&dst, false, now, null));
        try testing.expect(c.isDead());
    }
    {
        var c: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &csr.interface,
            .w = &csw.interface,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .cfg = .{ .frame_read_timeout_ms = 0, .keepalive_time_ms = 0 },
        };
        defer c.deinit();
        try testing.expectError(error.ConcurrencyUnavailable, c.waitReadChunkEx(&dst, true, now, now + 5 * std.time.ns_per_s));
        try testing.expect(c.isDead());
    }
    {
        var non_threaded_vt = io.vtable.*;
        const non_threaded_io: Io = .{
            .userdata = io.userdata,
            .vtable = &non_threaded_vt,
        };
        var c: Client = .{
            .io = non_threaded_io,
            .gpa = testing.allocator,
            .r = &csr.interface,
            .w = &csw.interface,
            .dec = hpack.Decoder.init(testing.allocator, p2.our_header_table_size),
            .cfg = .{ .frame_read_timeout_ms = 0, .keepalive_time_ms = 0 },
        };
        defer c.deinit();
        try testing.expectError(error.ConcurrencyUnavailable, c.waitReadChunkEx(&dst, false, now, null));
        try testing.expect(c.isDead());
    }
}

test "Issue #74: Client.Config.max_header_block_bytes configures outbound and inbound wire header block cap" {
    const io = testing.io;
    const mkStream = struct {
        fn wrap(fd: std.posix.fd_t) net.Stream {
            return .{ .socket = .{
                .handle = fd,
                .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
            } };
        }
    }.wrap;

    // 1. Raised `max_header_block_bytes = 512 KiB` permits both >256 KiB outbound request
    //    and >256 KiB inbound response header blocks across HEADERS + CONTINUATION.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_frame_size = 64 * 1024,
            .max_header_list_size = 600 * 1024,
            .max_header_block_bytes = 512 * 1024,
        });
        defer client.deinit();

        var arbuf: [8192]u8 = undefined;
        var awbuf: [8192]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        // `'~'` encodes literally (13-bit Huffman code), guaranteeing > 256 KiB wire block.
        const big_val = try testing.allocator.alloc(u8, 300 * 1024);
        defer testing.allocator.free(big_val);
        @memset(big_val, '~');

        // Spawn reader/responder on the mock peer so large outbound HEADERS+CONTINUATION
        // doesn't stall on the AF_UNIX socket buffer.
        const PeerState = struct {
            asr_ptr: *Io.Reader,
            asw_ptr: *Io.Writer,
            big_val: []const u8,
            req_wire_len: usize = 0,
            err: ?anyerror = null,
            fn run(st: *@This()) void {
                st.runImpl() catch |e| {
                    st.err = e;
                };
            }
            fn runImpl(st: *@This()) !void {
                var sid: u31 = 0;
                while (true) {
                    var f = try ctRead(testing.allocator, st.asr_ptr);
                    defer f.deinit(testing.allocator);
                    if (f.hdr.ftype == .headers) {
                        sid = f.hdr.sid;
                        st.req_wire_len += f.payload.len;
                        if (f.hdr.flags & p2.flag_end_headers != 0) break;
                    } else if (f.hdr.ftype == .continuation and f.hdr.sid == sid) {
                        st.req_wire_len += f.payload.len;
                        if (f.hdr.flags & p2.flag_end_headers != 0) break;
                    }
                }
                var resp_blk: std.ArrayList(u8) = .empty;
                defer resp_blk.deinit(testing.allocator);
                try hpack.Encoder.encodeResponse(testing.allocator, &resp_blk, 200, &.{
                    .{ .name = "x-big-resp", .value = st.big_val },
                });
                const chunk: usize = 64 * 1024;
                var off: usize = 0;
                var first = true;
                while (off < resp_blk.items.len) {
                    const take = @min(chunk, resp_blk.items.len - off);
                    const is_last = off + take == resp_blk.items.len;
                    const flags: u8 = (if (is_last) p2.flag_end_headers else 0) | (if (first) p2.flag_end_stream else 0);
                    try ctWrite(st.asw_ptr, if (first) .headers else .continuation, flags, sid, resp_blk.items[off .. off + take]);
                    off += take;
                    first = false;
                }
            }
        };
        var peer: PeerState = .{ .asr_ptr = &asr.interface, .asw_ptr = &asw.interface, .big_val = big_val };
        const th = try std.Thread.spawn(.{}, PeerState.run, .{&peer});
        var joined = false;
        defer if (!joined) {
            _ = std.c.shutdown(fds[1], std.posix.SHUT.RDWR);
            th.join();
        };

        const s = try client.openStream(.{
            .method = "GET",
            .path = "/big-client",
            .authority = "origin.test",
            .headers = &.{.{ .name = "x-big-req", .value = big_val }},
        }, true);
        defer s.close();

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const ev = try s.readEvent(arena.allocator());
        try testing.expect(ev == .headers);
        var found_len: usize = 0;
        for (ev.headers.headers) |h| {
            if (std.mem.eql(u8, h.name, "x-big-resp")) found_len = h.value.len;
        }
        try testing.expectEqual(@as(usize, 300 * 1024), found_len);
        th.join();
        joined = true;
        if (peer.err) |e| return e;
        try testing.expect(peer.req_wire_len > 256 * 1024);
    }

    // 2. Tightened `max_header_block_bytes` (including tiny `16` without underflow) enforces outbound
    //    `HeadersTooLarge` without mutating `fw.enc.dyn`, and inbound `GOAWAY(ENHANCE_YOUR_CALM)`.
    {
        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var crbuf: [4096]u8 = undefined;
        var cwbuf: [4096]u8 = undefined;
        var csr = mkStream(fds[0]).reader(io, &crbuf);
        var csw = mkStream(fds[0]).writer(io, &cwbuf);
        var client: Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .max_header_block_bytes = 1024,
        });
        defer client.deinit();

        var arbuf: [4096]u8 = undefined;
        var awbuf: [4096]u8 = undefined;
        var asr = mkStream(fds[1]).reader(io, &arbuf);
        var asw = mkStream(fds[1]).writer(io, &awbuf);
        try ctHandshake(&asr.interface, &asw.interface);

        const big: [2048]u8 = @splat('~');
        try testing.expectError(error.HeadersTooLarge, client.openStream(.{
            .method = "GET",
            .path = "/too-big",
            .authority = "origin.test",
            .headers = &.{.{ .name = "x-big", .value = &big }},
        }, true));
        try testing.expectEqual(@as(usize, 0), client.fw.enc.dyn.len());

        // Tiny cap (< 64) must not underflow saturating arithmetic.
        var tiny_buf: [64]u8 = undefined;
        var tiny_r = Io.Reader.fixed(&tiny_buf);
        var tiny_w = Io.Writer.fixed(&tiny_buf);
        var tiny_client: Client = .{
            .io = io,
            .gpa = testing.allocator,
            .r = &tiny_r,
            .w = &tiny_w,
            .dec = hpack.Decoder.init(testing.allocator, 4096),
            .cfg = .{ .max_header_block_bytes = 16 },
        };
        defer tiny_client.deinit();
        try testing.expectError(error.HeadersTooLarge, tiny_client.openStream(.{
            .method = "GET",
            .path = "/aaaaaaaaaaaaaaaaaaaaaaaaaa",
            .authority = "origin.test",
        }, true));

        // Inbound response header block > 1024 B triggers GOAWAY(ENHANCE_YOUR_CALM).
        const s = try client.openStream(.{ .method = "GET", .path = "/ok", .authority = "origin.test" }, true);
        defer s.close();
        var rf = try ctRead(testing.allocator, &asr.interface);
        rf.deinit(testing.allocator);

        var resp_blk: std.ArrayList(u8) = .empty;
        defer resp_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeResponse(testing.allocator, &resp_blk, 200, &.{
            .{ .name = "x-big", .value = &big },
        });
        ctWrite(&asw.interface, .headers, p2.flag_end_headers | p2.flag_end_stream, s.id, resp_blk.items) catch {};

        var got_enhance = false;
        for (0..8) |_| {
            var f = ctRead(testing.allocator, &asr.interface) catch break;
            defer f.deinit(testing.allocator);
            if (f.hdr.ftype == .goaway and f.payload.len >= 8) {
                got_enhance = std.mem.readInt(u32, f.payload[4..8], .big) == @backingInt(p2.ErrorCode.enhance_your_calm);
                break;
            }
        }
        try testing.expect(got_enhance);
    }
}
