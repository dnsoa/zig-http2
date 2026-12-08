//! HTTP/2 server (RFC 9113) over an already-established transport, reached when
//! ALPN negotiates "h2" (or directly over any duplex stream). Transport-agnostic:
//! the caller hands us `*std.Io.Reader`/`*std.Io.Writer` (TLS-wrapped for real
//! connections, or a plain socketpair in tests). Cleartext h2c is not specially
//! handled — the caller decides what transport to wrap.
//!
//! Concurrency: the connection's thread is the single **reader** — it owns frame
//! parsing and the HPACK decoder (HEADERS must be decoded in on-wire order, so
//! no lock is needed there). Each request that completes spawns a **worker
//! thread** running the handler with a `Response` whose sink frames DATA on that
//! stream. Every frame write — control frames from the reader, HEADERS/DATA from
//! workers — is serialized through one `ConnWriter` mutex (one transport permits
//! one concurrent reader + one writer, never two writers). Outbound DATA obeys
//! per-stream and connection flow-control windows; a worker with an exhausted
//! window blocks on a condition until a WINDOW_UPDATE (or teardown) wakes it.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const types = @import("types.zig");
const hpack = @import("hpack.zig");
const frame_writer = @import("frame_writer.zig");
const priority_sched = @import("priority_sched.zig");

const log = std.log.scoped(.http2);

// Shared HTTP/2 wire primitives live in proto.zig so the client reuses them.
// Aliased here so the rest of this file reads against short local names.
const proto2 = @import("proto.zig");
const preface = proto2.preface;
const FrameType = proto2.FrameType;
const flag_ack = proto2.flag_ack;
const flag_end_stream = proto2.flag_end_stream;
const flag_end_headers = proto2.flag_end_headers;
const flag_padded = proto2.flag_padded;
const flag_priority = proto2.flag_priority;
const ErrorCode = proto2.ErrorCode;
const set_header_table_size = proto2.set_header_table_size;
const set_enable_push = proto2.set_enable_push;
const set_max_concurrent_streams = proto2.set_max_concurrent_streams;
const set_initial_window_size = proto2.set_initial_window_size;
const set_max_frame_size = proto2.set_max_frame_size;
const set_max_header_list_size = proto2.set_max_header_list_size;
const set_enable_connect_protocol = proto2.set_enable_connect_protocol;
const set_no_rfc7540_priorities = proto2.set_no_rfc7540_priorities;
const our_max_frame_size = proto2.our_max_frame_size;
const our_header_table_size = proto2.our_header_table_size;
const default_window = proto2.default_window;
const small_window_update_threshold = proto2.small_window_update_threshold;
const clampConnWindow = proto2.clampConnWindow;
const clampInitialWindow = proto2.clampInitialWindow;
const clampMaxFrameSize = proto2.clampMaxFrameSize;
const RxRing = proto2.RxRing;
const StreamPriority = proto2.StreamPriority;
const ParsedHeader = proto2.ParsedHeader;
const putHeader = proto2.putHeader;
const parseHeader = proto2.parseHeader;
const putSetting = proto2.putSetting;

// Server-only limits & batching constants.
const our_max_concurrent: u32 = 128;
/// Max outbound DATA payload bytes coalesced into one `ConnWriter` lock + flush
/// (4 default 16 KiB frames), matching `Client`'s batching bound (#44).
const max_write_batch: usize = 64 * 1024;

const Settings = struct {
    /// Peer's SETTINGS_INITIAL_WINDOW_SIZE. Reader-thread-only (read in
    /// handleHeaders, written in applyInitialWindow), so a plain field.
    initial_window_size: u32 = 65535,
    /// Peer's most recent SETTINGS_HEADER_TABLE_SIZE (reader-thread-only).
    header_table_size: u32 = our_header_table_size,
    /// Peer's SETTINGS_MAX_FRAME_SIZE. Written by the reader thread on SETTINGS
    /// and read by worker threads sizing DATA/HEADERS frames, so it is atomic
    /// rather than a plain field shared across threads.
    max_frame_size: std.atomic.Value(u32) = .init(16384),
    /// Sticky peer boolean SETTINGS flags (reader-thread-only): once set to `1`,
    /// a subsequent transition back to `0` is a `PROTOCOL_ERROR` (RFC 8441 §3 / RFC 9218 §5.1).
    enable_connect_protocol: bool = false,
    no_rfc7540_priorities: bool = false,
};

/// Timeouts and limits for a server connection.
pub const Config = struct {
    /// Bound on reading one request head / h2 frame payload once bytes are
    /// expected (anti-slowloris). 0 = unbounded.
    head_timeout_ms: u64 = 30_000,
    /// Bound on flushing outbound frame batches to the transport (anti-slow-read /
    /// TCP zero-window DoS). 0 = unbounded.
    write_timeout_ms: u64 = 30_000,
    /// Keep-alive: max idle wait for the next frame header before the connection
    /// is closed. 0 = unbounded.
    idle_timeout_ms: u64 = 180_000,
    /// Optional deadline (ms, anchored when graceful drain begins) after which
    /// the drain read loop stops and flips `closing`, aborting any blocked
    /// stream I/O (`body_reader.read` / response writes) before awaiting
    /// handler task exit. Pure CPU/sleep handlers that touch no stream I/O
    /// still run until they return. When 0, bodyless handlers are unbounded
    /// while peer-stalled streams remain bounded by head/idle timeouts.
    drain_timeout_ms: u64 = 0,
    /// Max concurrent streams we serve — advertised as
    /// SETTINGS_MAX_CONCURRENT_STREAMS and enforced on inbound HEADERS.
    max_concurrent_streams: u32 = our_max_concurrent,
    /// SETTINGS_MAX_FRAME_SIZE we advertise and enforce inbound (clamped to the
    /// RFC range 16384..16777215). Larger frames cut per-message overhead.
    max_frame_size: u32 = our_max_frame_size,
    /// SETTINGS_INITIAL_WINDOW_SIZE we advertise for stream-level flow control
    /// on DATA we receive — the peer's initial send window into us (0..2^31-1).
    /// NOTE: values below 65535 can cause a spec-compliant client to be reset:
    /// until it processes our SETTINGS it uses the RFC default 65535-byte stream
    /// window and may overshoot the smaller value we advertise. Keep >= 65535
    /// unless clients are known to wait for SETTINGS before sending body DATA.
    initial_window_size: u32 = @intCast(default_window),
    /// Connection-level inbound flow-control window (aggregate across streams).
    /// RFC's fixed initial is 65535; if larger, we enlarge via a stream-0
    /// WINDOW_UPDATE at startup. Clamped to [65535, 2^31-1].
    connection_window_size: u32 = 1 << 20,
    /// Max non-ACK PING, non-ACK SETTINGS (post-preface), PRIORITY, and empty
    /// non-END_STREAM DATA frames allowed within `control_frame_window_ms`
    /// before tearing down with GOAWAY(ENHANCE_YOUR_CALM) (#36). 0 disables.
    max_control_frames_per_window: u32 = 500,
    /// Sliding window duration (ms) for `max_control_frames_per_window`.
    /// When 0 and `max_control_frames_per_window > 0`, acts as a per-connection cap.
    control_frame_window_ms: u64 = 10_000,
    /// Max consecutive empty (0 unpadded body bytes) non-END_STREAM DATA frames
    /// before tearing down with GOAWAY(ENHANCE_YOUR_CALM) (CVE-2019-9518). 0 disables.
    max_empty_data_frames: u32 = 32,
    /// Upper bound on our outbound HPACK encoder dynamic table size (bytes),
    /// capping per-connection memory even if a peer advertises a massive
    /// `SETTINGS_HEADER_TABLE_SIZE`. Set to 0 to disable dynamic-table encoding.
    max_encoder_table_size: u32 = our_header_table_size,
    /// `SETTINGS_HEADER_TABLE_SIZE` advertised to peers and enforced as the hard
    /// cap on our per-connection inbound HPACK decoder dynamic table (bytes).
    /// Set to `0` to disable inbound dynamic-table indexing (`0` per-conn table RAM).
    max_decoder_table_size: u32 = our_header_table_size,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` advertised and enforced inbound on
    /// decoded header lists (`sum(name.len + value.len + 32)`). Set to `0` to
    /// disable the decoded-list cap and omit `SETTINGS_MAX_HEADER_LIST_SIZE`.
    /// Note that compressed wire header blocks (`HEADERS` + `CONTINUATION`) are
    /// independently bounded by `max_header_block_bytes` (default `256 KiB`).
    max_header_list_size: u32 = @intCast(hpack.default_max_header_list_size),
    /// Hard cap (bytes) on a single inbound compressed `HEADERS` + `CONTINUATION`
    /// wire block (CVE-2024-27316 anti-DoS cap); exceeding it tears down the
    /// connection with `GOAWAY(ENHANCE_YOUR_CALM)`. Defaults to `256 KiB`; `0`
    /// falls back to `256 KiB` so the CONTINUATION memory bound is never silently
    /// disabled. Raise alongside `max_header_list_size` for large header workloads.
    max_header_block_bytes: u32 = proto2.default_max_header_block_bytes,
    /// Max non-excused peer `RST_STREAM` frames and concurrency/closed-stream
    /// `REFUSED_STREAM` / `STREAM_CLOSED` header refusals allowed within
    /// `stream_reset_window_ms` before tearing down with `GOAWAY(ENHANCE_YOUR_CALM)`
    /// (CVE-2023-44487). `0` disables.
    max_stream_resets_per_window: u32 = 100,
    /// Sliding window duration (ms) for `max_stream_resets_per_window`.
    /// When `0` and `max_stream_resets_per_window > 0`, acts as a per-connection cap.
    stream_reset_window_ms: u64 = 10_000,
    /// Advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (RFC 8441) and accept
    /// Extended `CONNECT` requests carrying `:protocol` (e.g. WebSocket over H2).
    enable_connect_protocol: bool = false,
    /// Advertise `SETTINGS_NO_RFC7540_PRIORITIES = 1` (RFC 9218) and schedule
    /// contended outbound `DATA` frames by `Priority` / `PRIORITY_UPDATE` urgency
    /// (`0..7`) and `incremental` round-robin fairness.
    enable_extensible_priorities: bool = true,
    /// Process-wide cap on concurrent active HTTP/2 streams across all connections
    /// served by this `Server` (`0` = unlimited). Excess streams are refused with
    /// `RST_STREAM(REFUSED_STREAM)` while preserving connection health.
    max_global_streams: u32 = 0,
    /// Active keepalive probe interval (ms): when `> 0`, an idle connection with
    /// no inbound frames for `keepalive_time_ms` emits a `PING` frame without
    /// cancelling the pending read (`0` = disabled).
    keepalive_time_ms: u64 = 0,
    /// Max wait (ms) for a `PING(ACK)` (or any inbound frame) after a keepalive
    /// `PING` before closing the dead connection (`0` defaults to `min(keepalive_time_ms, 20_000)`).
    keepalive_timeout_ms: u64 = 0,
    /// When `true`, emits `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1) when a handler
    /// completes its response without reading the request body to EOF, signaling
    /// uploading clients to stop sending remaining body bytes instead of stalling
    /// on the stream receive window.
    reset_early_response_streams: bool = false,
    /// Per-connection warm recycled `H2Stream` + `Arena` pool size (`0..=16`).
    /// Defaults to `4` to bound idle RAM across 100k+ CDN edge connections;
    /// set to `0` to disable per-connection retention or up to `16` for bursty
    /// low-connection-count deployments.
    stream_pool_cap: u16 = 4,
};

/// Effective inbound/advertised MAX_FRAME_SIZE, clamped to the RFC 7540 §6.5.2
/// range so a misconfigured caller can't put invalid values on the wire.
fn effectiveMaxFrameSize(cfg: Config) u32 {
    return clampMaxFrameSize(cfg.max_frame_size);
}

fn effectiveMaxHeaderBlockBytes(cfg: Config) usize {
    return proto2.effectiveMaxHeaderBlockBytes(cfg.max_header_block_bytes);
}

const server_shard_count: usize = 16;

const AlignedStreamCounter = struct {
    count: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0),
};

const ReadWakerNode = struct {
    rd: ReadDeadline,
    prev: ?*ReadWakerNode = null,
    next: ?*ReadWakerNode = null,
    linked: bool = false,
    waking: u32 = 0,
};

const ReadWakerShard = struct {
    mu: Io.Mutex align(std.atomic.cache_line) = .init,
    cond: Io.Condition = .init,
    head: ?*ReadWakerNode = null,
};

inline fn serverShardIndex(ptr_val: usize) u8 {
    const mixed: u64 = @as(u64, ptr_val) *% 0x9e37_79b9_7f4a_7c15;
    return @intCast((mixed >> 56) & (server_shard_count - 1));
}

/// A server value the caller fills in; `serveConn` reads its fields. There is no
/// accept loop and no TLS here — wrap your own transport and call `serveConn`
/// per accepted connection.
pub const Server = struct {
    io: Io,
    gpa: std.mem.Allocator,
    handler: types.Handler,
    /// Optional non-blocking reader-thread fast path for bodyless requests (`!ctx.has_body`).
    inline_handler: ?types.InlineHandler = null,
    config: Config = .{},
    /// Opaque shared state handed to each handler via Context.userdata.
    userdata: ?*anyopaque = null,
    /// Signal-safe stop flag. Placed on its own cache line away from per-request
    /// stream counters to eliminate cross-core false sharing. Prefer
    /// `requestStop()` outside async signal handlers for immediate wakeup.
    stop: std.atomic.Value(bool) align(std.atomic.cache_line) = .init(false),
    /// Signaled by `requestStop()` to wake all idle connections blocked on
    /// `idle_timeout_ms` instantaneously (`Io.Event.set` broadcasts all waiters
    /// and remains set).
    stop_event: Io.Event = .unset,
    /// Single-leader token (0 = none, 1 = one idle connection is polling bare
    /// `stop` at `stop_poll_ns` slices on behalf of all idle connections).
    stop_poller: std.atomic.Value(u32) = .init(0),
    /// Futex word bumped on `requestStop()`, connection write abort, or leader
    /// handoff so `N - 1` idle connections sleep with zero periodic wakeups.
    stop_wake: std.atomic.Value(u32) = .init(0),
    read_wakers_notified: std.atomic.Value(bool) = .init(false),
    /// Live count of active HTTP/2 streams when `max_global_streams > 0`
    /// (isolated on its own cache line to prevent false sharing with `stop`/`config`).
    global_active_streams: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0),
    /// Sharded per-connection active stream counters used when `max_global_streams == 0`
    /// so high-RPS multi-core CDN workloads avoid global atomic cache-line bouncing.
    global_stream_shards: [server_shard_count]AlignedStreamCounter = @splat(.{}),
    /// Sharded active `ReadDeadline` connection lists (`wake_read != null`) so
    /// high-CPS accept/close does not contend on a single global mutex.
    read_waker_shards: [server_shard_count]ReadWakerShard = @splat(.{}),

    /// Returns the live count of active in-flight HTTP/2 streams across all connections.
    pub fn activeStreams(self: *const Server) u32 {
        var total = self.global_active_streams.load(.acquire);
        for (&self.global_stream_shards) |*sh| {
            total +|= sh.count.load(.acquire);
        }
        return total;
    }

    /// Acquires a global stream slot, returning a shard index (`0..15`) when
    /// `max_global_streams == 0`, `maxInt(u8)` when counted in `global_active_streams`,
    /// or `null` when `max_global_streams` is reached.
    fn tryAcquireGlobalStream(self: *Server, conn_addr: usize) ?u8 {
        const cap = self.config.max_global_streams;
        if (cap == 0) {
            const idx = serverShardIndex(conn_addr);
            _ = self.global_stream_shards[idx].count.fetchAdd(1, .acq_rel);
            return idx;
        }
        var cur = self.global_active_streams.load(.monotonic);
        while (true) {
            if (cur >= cap) return null;
            cur = self.global_active_streams.cmpxchgWeak(cur, cur + 1, .acq_rel, .monotonic) orelse return std.math.maxInt(u8);
        }
    }

    fn releaseGlobalStream(self: *Server, shard: u8) void {
        if (shard < server_shard_count) {
            _ = self.global_stream_shards[shard].count.fetchSub(1, .acq_rel);
        } else {
            _ = self.global_active_streams.fetchSub(1, .acq_rel);
        }
    }

    fn registerReadWaker(self: *Server, node: *ReadWakerNode) void {
        const sh = &self.read_waker_shards[serverShardIndex(@intFromPtr(node))];
        sh.mu.lockUncancelable(self.io);
        node.prev = null;
        node.next = sh.head;
        if (sh.head) |h| h.prev = node;
        sh.head = node;
        node.linked = true;
        sh.mu.unlock(self.io);
    }

    fn unregisterReadWaker(self: *Server, node: *ReadWakerNode) void {
        const sh = &self.read_waker_shards[serverShardIndex(@intFromPtr(node))];
        sh.mu.lockUncancelable(self.io);
        while (node.waking > 0) {
            sh.cond.waitUncancelable(self.io, &sh.mu);
        }
        if (node.linked) {
            if (node.prev) |p| {
                p.next = node.next;
            } else {
                sh.head = node.next;
            }
            if (node.next) |n| n.prev = node.prev;
            node.prev = null;
            node.next = null;
            node.linked = false;
        }
        sh.mu.unlock(self.io);
    }

    fn notifyReadWakers(self: *Server) void {
        if (self.read_wakers_notified.swap(true, .acq_rel)) return;
        for (&self.read_waker_shards) |*sh| {
            sh.mu.lockUncancelable(self.io);
            var cur = sh.head;
            while (cur) |node| {
                node.waking += 1;
                const rd = node.rd;
                sh.mu.unlock(self.io);
                rd.wakeRead();
                sh.mu.lockUncancelable(self.io);
                const next = node.next;
                node.waking -= 1;
                if (node.waking == 0) {
                    sh.cond.broadcast(self.io);
                }
                cur = next;
            }
            sh.mu.unlock(self.io);
        }
    }

    /// Requests graceful shutdown: marks `stop = true` and wakes all idle
    /// connections immediately (including `ReadDeadline` connections that supply
    /// `wake_read`) so they send GOAWAY(NO_ERROR) and drain in-flight handlers
    /// without waiting for `idle_timeout_ms` (#42).
    pub fn requestStop(self: *Server) void {
        self.stop.store(true, .release);
        self.stop_event.set(self.io);
        _ = self.stop_wake.fetchAdd(1, .release);
        self.io.futexWake(u32, &self.stop_wake.raw, std.math.maxInt(u32));
        self.notifyReadWakers();
    }
};

/// Transport-managed read deadline hooks (shared with `Client.Config.read_deadline`).
pub const ReadDeadline = proto2.ReadDeadline;

/// Per-connection options for `serveConnWithOptions`.
pub const ConnOptions = struct {
    client_ip: ?[]const u8 = null,
    scheme: []const u8 = "https",
    /// Optional per-connection opaque context forwarded to every stream's
    /// `Context.conn_userdata` (e.g. negotiated TLS fingerprint or mTLS peer info).
    conn_userdata: ?*anyopaque = null,
    /// Optional transport-managed read deadline hooks (see `ReadDeadline`).
    /// Mandatory for readers blocking outside `std.Io` cancellation (e.g.
    /// BoringSSL/OpenSSL C `poll()` shims) so `Server.requestStop()`,
    /// `head_timeout_ms`, `idle_timeout_ms`, `drain_timeout_ms`, and keepalive
    /// probes can interrupt a blocked read.
    read_deadline: ?ReadDeadline = null,
    /// Optional per-connection override for `Server.config.write_timeout_ms`.
    /// Pass `0` when the underlying `Io.Writer` enforces its own write timeout
    /// outside `std.Io` cancellation so `FrameWriter` flushes inline without
    /// wrapping `w.flush()` in `std.Io.Select`. `null` inherits
    /// `srv.config.write_timeout_ms`.
    write_timeout_ms: ?u64 = null,
};

pub const runTimed = proto2.runTimed;

const HtsUpdate = frame_writer.HtsUpdate;
const ConnWriter = frame_writer.FrameWriter;

/// Per-connection anti-flood adapter backed by `proto.FloodGuard` (11-slot
/// sliding time windows for control frames and stream resets/refusals, plus
/// consecutive empty `DATA` tracking). Reader-thread-only.
const FloodGuard = struct {
    inner: proto2.FloodGuard = .{},

    fn recordControl(self: *FloodGuard, now_ns: i96, cfg: Config) bool {
        return self.inner.recordControl(now_ns, cfg.max_control_frames_per_window, cfg.control_frame_window_ms);
    }

    fn recordEmptyData(self: *FloodGuard, now_ns: i96, cfg: Config) bool {
        return self.inner.recordEmptyData(
            now_ns,
            cfg.max_empty_data_frames,
            cfg.max_control_frames_per_window,
            cfg.control_frame_window_ms,
        );
    }

    fn resetEmptyData(self: *FloodGuard) void {
        self.inner.resetEmptyData();
    }

    fn recordReset(self: *FloodGuard, now_ns: i96, cfg: Config) bool {
        return self.inner.recordReset(now_ns, cfg.max_stream_resets_per_window, cfg.stream_reset_window_ms);
    }
};

/// One HTTP/2 stream + its request. Lives on the gpa; freed by its worker.
const H2Stream = struct {
    conn: *Connection,
    id: u31,
    arena_state: std.heap.ArenaAllocator,
    req: types.Request,
    /// Flow-control window for DATA we send, guarded by `conn.send_mu`.
    send_window: i64,
    unreplenished_tx: i64 = 0,
    had_tx_data: std.atomic.Value(bool) = .init(false),
    resize_wu_excused: std.atomic.Value(bool) = .init(false),
    /// Per-stream send wakeup condition (guarded by `conn.send_mu`) so stream-level
    /// `WINDOW_UPDATE`/`RST_STREAM` wakes only the target stream (`O(1)`).
    send_cond: Io.Condition = .init,
    /// True while parked on `conn.send_cond` waiting for connection-level send credit.
    /// Guarded by `conn.send_mu`.
    waiting_conn_window: bool = false,
    /// RFC 9218 Extensible Priority & intrusive 8-bucket outbound `DATA` scheduler
    /// links (all guarded by `conn.send_mu`, zero heap allocation).
    priority: StreamPriority = .{},
    sched_prev: ?*H2Stream = null,
    sched_next: ?*H2Stream = null,
    in_sched: bool = false,
    ever_scheduled: std.atomic.Value(bool) = .init(false),
    sched_bucket: u3 = 3,
    reset: std.atomic.Value(bool) = .init(false),
    /// True when the reset was initiated by a peer `RST_STREAM` frame (distinct
    /// from server-initiated stream resets so RFC 9113 §5.1 can respond with
    /// `RST_STREAM(STREAM_CLOSED)` to post-reset peer frames while unwinding).
    peer_reset: std.atomic.Value(bool) = .init(false),
    /// True once the server has emitted the response's final END_STREAM. Used
    /// to distinguish normal client RST_STREAM cleanup after an early response
    /// (client send half still open) from a rapid-reset flood.
    response_finished: std.atomic.Value(bool) = .init(false),
    /// Whether the request has a body (no END_STREAM on HEADERS). Set on the
    /// reader thread before the worker is spawned; read once by the worker.
    has_body: bool = false,
    /// Bitmask of half-close states (`close_flag_rx` = peer `END_STREAM`
    /// received, `close_flag_tx` = response `END_STREAM` staged on wire).
    /// Updated via atomic `fetchOr(..., .acq_rel)` so concurrent RX and TX
    /// completions observe each other's bit under a single RMW (eliminating
    /// Dekker store-load reordering) and release the RFC 9113 §5.1.2
    /// concurrency slot exactly once.
    close_flags: std.atomic.Value(u8) = .init(0),
    slot_counted: bool = false,
    global_shard: ?u8 = null,
    slot_released: std.atomic.Value(bool) = .init(false),

    /// Request-body channel. The worker is spawned as soon as HEADERS decode;
    /// the reader thread appends request DATA here as it arrives and the worker
    /// drains it via `streamRead` (a `types.BodyReader` exposed as
    /// `ctx.body_reader`). A bodyless request (END_STREAM on HEADERS) has
    /// `rx_eof` preset so the reader returns 0 immediately. One body path for
    /// every request.
    rx_mu: Io.Mutex = .init,
    rx_cond: Io.Condition = .init,
    rx_buf: RxRing = .{}, // gpa-backed circular buffer; freed by the worker
    rx_trailers: []types.Header = &.{}, // gpa-backed request trailers; freed by the worker
    rx_eof: bool = false,
    /// Total unpadded DATA payload bytes received on this stream, checked
    /// against `req.content_length` (RFC 9113 §8.1.1). Guarded by `rx_mu`.
    rx_body_bytes: u64 = 0,

    /// Inbound (receive) flow-control window: bytes the peer may still send on
    /// this stream. Initialized to the advertised SETTINGS_INITIAL_WINDOW_SIZE;
    /// decremented on receipt, credited back as the handler consumes. rx_mu.
    recv_window: i64 = 0,
    /// Consumed-but-not-yet-acknowledged bytes, batched into a WINDOW_UPDATE
    /// once past half the initial window. rx_mu.
    recv_pending: i64 = 0,

    /// Per-RPC deadline (awake-clock ns clamped to `i64`; `deadline_none` = disarmed).
    deadline_ns: std.atomic.Value(i64) = .init(deadline_none),
    io_waiters: std.atomic.Value(u32) = .init(0),
    timed_out: std.atomic.Value(bool) = .init(false),

    /// Total response DATA bytes written to the wire and optional committed
    /// `content-length` header value (`null` when omitted or body forbidden).
    committed_content_length: ?u64 = null,
    tx_body_bytes: u64 = 0,
    /// Per-stream opaque pointer persisted from `InlineHandler` fallback into
    /// `Server.handler` on the same stream; reset to `null` on stream acquire.
    stream_userdata: ?*anyopaque = null,

    const deadline_none: i64 = std.math.maxInt(i64);
    const max_cond_wait_slice_ns: i64 = 24 * std.time.ns_per_hour;
    const close_flag_rx: u8 = 1 << 0;
    const close_flag_tx: u8 = 1 << 1;
    const close_flag_both: u8 = close_flag_rx | close_flag_tx;

    inline fn clampDeadlineNs64(ns: i96) i64 {
        return @intCast(std.math.clamp(ns, std.math.minInt(i64), deadline_none - 1));
    }

    fn armDeadline(self: *H2Stream, deadline: Io.Timestamp) void {
        if (self.timed_out.load(.acquire)) return;
        const conn = self.conn;
        const dl_ns = clampDeadlineNs64(deadline.nanoseconds);
        self.deadline_ns.store(dl_ns, .seq_cst);
        if (Io.Timestamp.now(conn.io, .awake).nanoseconds >= @as(i96, dl_ns)) {
            fireDeadline(self);
            return;
        }
        if (self.io_waiters.load(.seq_cst) > 0) {
            self.rx_mu.lockUncancelable(conn.io);
            self.rx_cond.broadcast(conn.io);
            self.rx_mu.unlock(conn.io);
            conn.wakeStreamSender(self);
        }
    }

    fn isDeadlineExpired(self: *H2Stream) bool {
        if (self.timed_out.load(.acquire)) return true;
        const dl_ns = self.deadline_ns.load(.acquire);
        if (dl_ns != deadline_none) {
            if (Io.Timestamp.now(self.conn.io, .awake).nanoseconds >= @as(i96, dl_ns)) {
                self.timed_out.store(true, .release);
                return true;
            }
        }
        return false;
    }

    fn waitStreamCond(self: *H2Stream, cond: *Io.Condition, mutex: *Io.Mutex) void {
        const conn = self.conn;
        _ = self.io_waiters.fetchAdd(1, .seq_cst);
        defer _ = self.io_waiters.fetchSub(1, .seq_cst);
        const dl_ns = self.deadline_ns.load(.seq_cst);
        if (dl_ns == deadline_none) {
            cond.waitUncancelable(conn.io, mutex);
            return;
        }
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (now_ns >= @as(i96, dl_ns)) {
            self.timed_out.store(true, .release);
            return;
        }
        const rem_ns = @min(@as(i96, dl_ns) - now_ns, @as(i96, max_cond_wait_slice_ns));
        const prev_prot = conn.io.swapCancelProtection(.blocked);
        defer _ = conn.io.swapCancelProtection(prev_prot);
        cond.waitTimeout(conn.io, mutex, .{
            .duration = .{ .raw = .{ .nanoseconds = rem_ns }, .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => {
                if (Io.Timestamp.now(conn.io, .awake).nanoseconds >= @as(i96, self.deadline_ns.load(.acquire))) {
                    self.timed_out.store(true, .release);
                }
            },
            error.Canceled => unreachable,
        };
    }

    fn arena(self: *H2Stream) std.mem.Allocator {
        return self.arena_state.allocator();
    }

    /// rx_mu held. Records `amt` consumed/acknowledged bytes; returns the
    /// WINDOW_UPDATE increment to emit for this stream (0 if below threshold).
    fn creditStreamLocked(self: *H2Stream, amt: i64) i64 {
        self.recv_pending += amt;
        const threshold = @max(@as(i64, 1), @divTrunc(@as(i64, clampInitialWindow(self.conn.srv.config.initial_window_size)), 2));
        if (self.recv_pending >= threshold) {
            const d = self.recv_pending;
            self.recv_window += d;
            self.recv_pending = 0;
            return d;
        }
        return 0;
    }

    /// `types.BodyReader` backend: blocks until request bytes are available,
    /// returns 0 at END_STREAM, errors on reset/teardown.
    fn streamRead(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *H2Stream = @ptrCast(@alignCast(ctx));
        const conn = self.conn;
        var waiting = false;
        defer if (waiting) conn.notePeerWaitEnd();
        self.rx_mu.lockUncancelable(conn.io);
        while (true) {
            if (self.isDeadlineExpired()) {
                self.rx_mu.unlock(conn.io);
                return error.DeadlineExceeded;
            }
            if (self.reset.load(.acquire) or conn.closing.load(.acquire)) {
                self.rx_mu.unlock(conn.io);
                return error.StreamReset;
            }
            if (self.rx_buf.len > 0) {
                const n = self.rx_buf.readWithShrink(buf, conn.gpa, conn.rxRetainCap());
                // Credit the stream flow-control window for consumed bytes unless
                // the peer already half-closed its send side (`rx_eof`).
                const finished_rx = self.rx_eof and self.rx_buf.len == 0;
                const d = if (n > 0 and !self.rx_eof) self.creditStreamLocked(@intCast(n)) else 0;
                self.rx_mu.unlock(conn.io);
                if (waiting) {
                    conn.notePeerWaitEnd();
                    waiting = false;
                }
                const dc = if (n > 0) creditConnEx(conn, @intCast(n), finished_rx, true) else 0;
                sendWindowUpdates(conn, self.id, d, dc);
                return n;
            }
            if (self.rx_eof) {
                self.req.trailers = self.rx_trailers;
                self.rx_mu.unlock(conn.io);
                const dc = creditConnEx(conn, 0, true, false);
                if (dc > 0) sendWindowUpdate(conn, 0, dc);
                return 0;
            }
            if (!waiting) {
                const should_wake = conn.notePeerWaitBegin();
                waiting = true;
                if (should_wake) {
                    self.rx_mu.unlock(conn.io);
                    if (conn.read_deadline) |rd| rd.wakeRead();
                    self.rx_mu.lockUncancelable(conn.io);
                    continue;
                }
            }
            self.waitStreamCond(&self.rx_cond, &self.rx_mu);
        }
    }

    fn bodyReader(self: *H2Stream) types.BodyReader {
        return .{ .ctx = self, .readFn = streamRead };
    }

    /// Sends `data` as flow-controlled DATA frames (never END_STREAM). Blocks
    /// while the send window is empty; errors if the stream/connection tears down.
    fn sendBody(self: *H2Stream, data: []const u8) !void {
        return self.sendBodyImpl(data, false);
    }

    fn sendBodyVec(self: *H2Stream, slices: []const []const u8) !void {
        return self.sendBodyVecImpl(slices, false);
    }

    /// Sends `data` as flow-controlled DATA frames. When `end_stream` is true,
    /// sets `END_STREAM` on the final DATA frame directly (or sends a 0-byte
    /// DATA(END_STREAM) if `data.len == 0`).
    fn sendBodyImpl(self: *H2Stream, data: []const u8, end_stream: bool) !void {
        const one = [_][]const u8{data};
        return self.sendBodyVecImpl(&one, end_stream);
    }

    fn sendBodyVecImpl(self: *H2Stream, slices: []const []const u8, end_stream: bool) !void {
        var total_len: usize = 0;
        for (slices) |s| {
            total_len = std.math.add(usize, total_len, s.len) catch return error.WriteFailed;
        }
        if (total_len == 0) {
            if (end_stream) try self.endStream();
            return;
        }
        const conn = self.conn;
        const prio_enabled = conn.srv.config.enable_extensible_priorities;
        var off: usize = 0;
        var s_idx: usize = 0;
        var s_off: usize = 0;
        var rotate_on_reentry = false;
        while (off < total_len) {
            const max_frame: usize = conn.peer.max_frame_size.load(.acquire);
            const batch_cap: i64 = @intCast(@max(max_write_batch, max_frame));
            var stayed_in_sched = false;
            conn.send_mu.lockUncancelable(conn.io);
            if (rotate_on_reentry) {
                rotate_on_reentry = false;
                conn.sched.rotateTail(self);
                conn.sched.wakeNext(conn.io, conn.send_window);
            }
            const res: struct { n: usize, iw_gen: u64 } = blk: {
                var waiting = false;
                defer if (waiting) conn.notePeerWaitEnd();
                while (true) {
                    if (self.isDeadlineExpired()) {
                        conn.sched.leaveAndWake(conn.io, self, conn.send_window);
                        conn.send_mu.unlock(conn.io);
                        return error.DeadlineExceeded;
                    }
                    if (self.reset.load(.acquire) or conn.closing.load(.acquire)) {
                        conn.sched.leaveAndWake(conn.io, self, conn.send_window);
                        conn.send_mu.unlock(conn.io);
                        return error.StreamReset;
                    }
                    if (self.send_window <= 0) {
                        // Step out of `sched` while stream-window-gated so lower-urgency
                        // ready streams never suffer head-of-line blocking on `conn.send_window`.
                        conn.sched.leaveAndWake(conn.io, self, conn.send_window);
                        if (!waiting) {
                            const should_wake = conn.notePeerWaitBegin();
                            waiting = true;
                            if (should_wake) {
                                conn.send_mu.unlock(conn.io);
                                if (conn.read_deadline) |rd| rd.wakeRead();
                                conn.send_mu.lockUncancelable(conn.io);
                                continue;
                            }
                        }
                        self.waitStreamCond(&self.send_cond, &conn.send_mu);
                        continue;
                    }
                    const remaining = total_len - off;
                    // Single-stream fast path: when no other stream is queued in `sched`
                    // and this chunk finishes `total_len` within the available send window,
                    // claim credit directly with zero linked-list mutations.
                    if (!prio_enabled or (!self.in_sched and conn.sched.count == 0 and conn.send_window > 0 and remaining <= @as(usize, @intCast(@min(@min(self.send_window, conn.send_window), batch_cap))))) {
                        if (conn.send_window <= 0) {
                            if (!waiting) {
                                const should_wake = conn.notePeerWaitBegin();
                                waiting = true;
                                if (should_wake) {
                                    conn.send_mu.unlock(conn.io);
                                    if (conn.read_deadline) |rd| rd.wakeRead();
                                    conn.send_mu.lockUncancelable(conn.io);
                                    continue;
                                }
                            }
                            self.waiting_conn_window = true;
                            defer self.waiting_conn_window = false;
                            self.waitStreamCond(&conn.send_cond, &conn.send_mu);
                            continue;
                        }
                        const avail = @min(self.send_window, conn.send_window);
                        const want: i64 = @intCast(@min(remaining, @as(usize, @intCast(@min(avail, batch_cap)))));
                        self.send_window -= want;
                        conn.send_window -= want;
                        if (want > 0) {
                            self.unreplenished_tx +|= want;
                            self.had_tx_data.store(true, .release);
                        }
                        break :blk .{ .n = @as(usize, @intCast(want)), .iw_gen = conn.peer_iw_reduce_gen.load(.monotonic) };
                    }

                    self.ever_scheduled.store(true, .release);
                    conn.sched.pushTail(self);
                    if (conn.send_window <= 0) {
                        if (!waiting) {
                            const should_wake = conn.notePeerWaitBegin();
                            waiting = true;
                            if (should_wake) {
                                conn.send_mu.unlock(conn.io);
                                if (conn.read_deadline) |rd| rd.wakeRead();
                                conn.send_mu.lockUncancelable(conn.io);
                                continue;
                            }
                        }
                        self.waiting_conn_window = true;
                        defer self.waiting_conn_window = false;
                        self.waitStreamCond(&conn.send_cond, &conn.send_mu);
                        continue;
                    }
                    if (conn.sched.top()) |top| {
                        if (top != self) {
                            // Local priority wait (`conn.send_window > 0`, yielding to a
                            // higher-priority or earlier peer): not a peer stall, so clear
                            // `waiting` so `drainTimerThunk` does not treat our own higher-
                            // priority traffic as a stalled peer.
                            if (waiting) {
                                conn.notePeerWaitEnd();
                                waiting = false;
                            }
                            self.waitStreamCond(&self.send_cond, &conn.send_mu);
                            continue;
                        }
                    }

                    // Keep `self` at `sched.heads[u]` across `writeDataVecBatchForStream`
                    // so lower-priority or next-turn peers cannot barge `cw.mu` ahead
                    // of this frame on the wire; rotate/leave once the write completes.
                    // Only yield per single `max_frame` when sharing this urgency bucket
                    // with an incremental peer; sequential top-priority streams coalesce
                    // up to full `batch_cap` (64 KiB) to avoid 4x flush amplification.
                    const quantum: i64 = if (conn.sched.shouldYieldPerFrame(self)) @intCast(max_frame) else batch_cap;
                    const avail = @min(self.send_window, conn.send_window);
                    const want: i64 = @intCast(@min(remaining, @as(usize, @intCast(@min(avail, quantum)))));
                    self.send_window -= want;
                    conn.send_window -= want;
                    if (want > 0) {
                        self.unreplenished_tx +|= want;
                        self.had_tx_data.store(true, .release);
                    }
                    const got: usize = @intCast(want);
                    stayed_in_sched = true;
                    if (off + got < total_len and self.priority.incremental) {
                        rotate_on_reentry = true;
                    }
                    break :blk .{ .n = got, .iw_gen = conn.peer_iw_reduce_gen.load(.monotonic) };
                }
            };
            conn.send_mu.unlock(conn.io);
            const n = res.n;
            const is_last = off + n == total_len;
            const wrote = conn.writeDataVecBatchForStream(self, slices, &s_idx, &s_off, n, end_stream and is_last, res.iw_gen) catch |err| {
                conn.send_mu.lockUncancelable(conn.io);
                if (err == error.StreamReset) {
                    // Batch was not written on the wire; return both stream and connection send credit
                    // capped to RFC 9113 §6.9.1's 2^31-1 maximum in case a concurrent WINDOW_UPDATE landed.
                    self.send_window = @min(@as(i64, 0x7fff_ffff), self.send_window + @as(i64, @intCast(n)));
                    conn.send_window = @min(@as(i64, 0x7fff_ffff), conn.send_window + @as(i64, @intCast(n)));
                    self.unreplenished_tx = @max(0, self.unreplenished_tx - @as(i64, @intCast(n)));
                    conn.send_cond.broadcast(conn.io);
                }
                conn.sched.remove(self);
                conn.sched.wakeNext(conn.io, conn.send_window);
                conn.send_mu.unlock(conn.io);
                return err;
            };
            if (!wrote) {
                // Peer lowered SETTINGS_INITIAL_WINDOW_SIZE (and SETTINGS(ACK)
                // was flushed) before we entered `cw.lock()`; credit was already
                // refunded — retry reservation against the reduced window.
                rotate_on_reentry = false;
                continue;
            }
            off += n;
            if (is_last and stayed_in_sched) {
                conn.send_mu.lockUncancelable(conn.io);
                conn.sched.leaveAndWake(conn.io, self, conn.send_window);
                conn.send_mu.unlock(conn.io);
            }
        }
    }

    fn endStream(self: *H2Stream) !void {
        try self.conn.frameForStream(self, .data, flag_end_stream, "");
    }
};

/// `types.Context.setDeadline` backend: arms the stream's deadline watchdog.
fn h2SetDeadline(opaque_ctx: *anyopaque, deadline: Io.Timestamp) void {
    const st: *H2Stream = @ptrCast(@alignCast(opaque_ctx));
    st.armDeadline(deadline);
}

/// `types.Context.trailers` backend: returns validated request trailers once EOF is reached.
fn h2Trailers(opaque_ctx: *anyopaque) []const types.Header {
    const st: *H2Stream = @ptrCast(@alignCast(opaque_ctx));
    st.rx_mu.lockUncancelable(st.conn.io);
    defer st.rx_mu.unlock(st.conn.io);
    return if (st.rx_eof) st.rx_trailers else &.{};
}

/// Fires the timeout: flips `timed_out` and wakes any body/response I/O
/// blocked on `rx_cond`/`send_cond`. Kept distinct from `reset` (which means
/// the peer or protocol layer already RST the stream) so `runStream` still
/// closes the stream on the wire when the handler exits unfinished.
fn fireDeadline(st: *H2Stream) void {
    const conn = st.conn;
    st.timed_out.store(true, .release);
    st.rx_mu.lockUncancelable(conn.io);
    st.rx_cond.broadcast(conn.io);
    st.rx_mu.unlock(conn.io);
    conn.wakeStreamSender(st);
}

/// Response sink that frames a handler's output onto an HTTP/2 stream.
const H2Sink = struct {
    stream: *H2Stream,
    inline_mode: bool = false,

    const vtable: types.Sink.Vtable = .{
        .sendHead = sendHead,
        .writeBody = writeBody,
        .writeBodyVec = writeBodyVec,
        .flush = flushSink,
        .finish = finish,
        .sendComplete = sendComplete,
        .sendInformational = sendInformational,
    };

    fn sink(self: *H2Sink) types.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn sendInformational(ctx: *anyopaque, status_code: u16, headers: []const types.Header) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        if (self.inline_mode) return error.WouldBlockInline;
        const st = self.stream;
        if (st.isDeadlineExpired()) return error.DeadlineExceeded;
        if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
        _ = try st.conn.encodeAndWriteResponseEx(st, status_code, headers, null, true, "", false, false, false, true);
    }

    fn isValidFinalStatus(status_code: u16) bool {
        return status_code >= 200 and status_code <= 599;
    }

    fn bodyForbidden(st: *const H2Stream, status_code: u16) bool {
        return std.mem.eql(u8, st.req.method, "HEAD") or status_code == 204 or status_code == 304;
    }

    /// RFC 9110 §8.6: `content-length` MUST NOT be sent on `1xx`, `204`, or any
    /// `2xx` response to a `CONNECT` request.
    fn contentLengthForbidden(st: *const H2Stream, status_code: u16) bool {
        return status_code < 200 or status_code == 204 or
            (std.mem.eql(u8, st.req.method, "CONNECT") and status_code >= 200 and status_code <= 299);
    }

    fn sendHead(ctx: *anyopaque, res: *types.Response) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        if (self.inline_mode and !res.allow_post_deadline_head) return error.WouldBlockInline;
        const st = self.stream;
        if (st.isDeadlineExpired() and !res.allow_post_deadline_head) return error.DeadlineExceeded;
        if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
        if (!isValidFinalStatus(res.status_code)) return error.InvalidHeader;
        const forbid_cl = contentLengthForbidden(st, res.status_code);
        const cl = if (forbid_cl) null else res.content_length;
        _ = try st.conn.encodeAndWriteResponseEx(st, res.status_code, res.extra.items, cl, forbid_cl, "", false, false, self.inline_mode, true);
    }

    fn writeBody(ctx: *anyopaque, res: *types.Response, bytes: []const u8) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        const st = self.stream;
        if (bodyForbidden(st, res.status_code)) {
            if (st.isDeadlineExpired()) return error.DeadlineExceeded;
            if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
            return;
        }
        if (self.inline_mode) return error.WouldBlockInline;
        if (st.committed_content_length) |cl| {
            const next_total = std.math.add(u64, st.tx_body_bytes, bytes.len) catch return error.ContentLengthMismatch;
            if (next_total > cl) return error.ContentLengthMismatch;
        }
        try st.sendBody(bytes);
    }

    fn writeBodyVec(ctx: *anyopaque, res: *types.Response, slices: []const []const u8) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        const st = self.stream;
        if (bodyForbidden(st, res.status_code)) {
            if (st.isDeadlineExpired()) return error.DeadlineExceeded;
            if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
            return;
        }
        if (self.inline_mode) return error.WouldBlockInline;
        if (st.committed_content_length) |cl| {
            var total: u64 = 0;
            for (slices) |s| {
                total = std.math.add(u64, total, s.len) catch return error.ContentLengthMismatch;
            }
            const next_total = std.math.add(u64, st.tx_body_bytes, total) catch return error.ContentLengthMismatch;
            if (next_total > cl) return error.ContentLengthMismatch;
        }
        try st.sendBodyVec(slices);
    }

    fn flushSink(ctx: *anyopaque, _: *types.Response) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        if (self.inline_mode) return error.WouldBlockInline;
        const st = self.stream;
        if (st.isDeadlineExpired()) return error.DeadlineExceeded;
        if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
        try st.conn.cw.flush(true);
    }

    /// Coalesced fast path for known-length / empty responses (#41): encodes
    /// response headers with the connection's stateful `EncoderContext` under
    /// `cw.mu` (after draining queued `SETTINGS(ACK)` / `RST_STREAM`) and emits
    /// `HEADERS(END_STREAM)` (or `HEADERS` + first `DATA` batch) in one flush.
    fn sendComplete(ctx: *anyopaque, res: *types.Response, body: []const u8) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        const st = self.stream;
        const conn = st.conn;
        if (st.reset.load(.acquire) or conn.closing.load(.acquire)) return error.StreamReset;
        if (!isValidFinalStatus(res.status_code)) return error.InvalidHeader;

        const forbid_cl = contentLengthForbidden(st, res.status_code);
        const cl = if (forbid_cl) null else res.content_length;
        const body_forbidden = bodyForbidden(st, res.status_code);
        if (!body_forbidden) {
            if (cl) |expected| {
                if (expected != body.len) return error.ContentLengthMismatch;
            }
        }
        if (body.len == 0 or body_forbidden) {
            // Allow header-only completion (e.g. gRPC Trailers-Only DEADLINE_EXCEEDED
            // or empty 504) after `DeadlineExceeded`, matching `sendHead` + `finish`.
            _ = try conn.encodeAndWriteResponseEx(st, res.status_code, res.extra.items, cl, forbid_cl, "", true, false, self.inline_mode, true);
            st.response_finished.store(true, .release);
            return;
        }
        if (st.isDeadlineExpired()) return error.DeadlineExceeded;

        const first_n = try conn.encodeAndWriteResponseEx(st, res.status_code, res.extra.items, cl, forbid_cl, body, true, true, self.inline_mode, true);
        res.head_sent = true;
        errdefer res.body_bytes +|= @as(u64, first_n);
        if (first_n < body.len) {
            try st.sendBodyImpl(body[first_n..], true);
        }
        st.response_finished.store(true, .release);
    }

    fn finish(ctx: *anyopaque, res: *types.Response) anyerror!void {
        const self: *H2Sink = @ptrCast(@alignCast(ctx));
        const st = self.stream;
        if (st.reset.load(.acquire) or st.conn.closing.load(.acquire)) return error.StreamReset;
        if (!bodyForbidden(st, res.status_code)) {
            if (st.committed_content_length) |cl| {
                if (st.tx_body_bytes != cl) return error.ContentLengthMismatch;
            }
        }
        if (res.trailers.items.len > 0 and res.status_code != 204 and res.status_code != 304) {
            try st.conn.encodeAndWriteTrailersEx(st, res.trailers.items, true);
        } else {
            try st.endStream();
        }
        st.response_finished.store(true, .release);
    }
};

const EarlyClosedSlot = struct {
    sid: u31 = 0,
    recv_window: i64 = 0,
    server_reset: bool = false,
};

const OpenedRange = struct {
    lo: u31 = 0,
    hi: u31 = 0,
};

const PendingPriority = struct {
    sid: u31 = 0,
    prio: StreamPriority = .{},
};

const FallbackThread = struct {
    thread: std.Thread = undefined,
    exited: std.atomic.Value(bool) = .init(false),
};

const stream_pool_cap: usize = 16;

const Connection = struct {
    srv: *Server,
    gpa: std.mem.Allocator,
    io: Io,
    cw: ConnWriter,
    decoder: hpack.Decoder,
    peer: Settings = .{},
    /// Client IP + scheme for X-Forwarded-* (connection-wide, immutable).
    client_ip: ?[]const u8 = null,
    scheme: []const u8 = "http",
    conn_userdata: ?*anyopaque = null,
    read_deadline: ?ReadDeadline = null,

    // Flow control & RFC 9218 priority scheduler for DATA we send (guarded by `send_mu`).
    send_mu: Io.Mutex = .init,
    send_cond: Io.Condition = .init,
    send_window: i64 = default_window,
    closed_wu_credit: i64 = 0,
    closed_wu_tokens: std.atomic.Value(u32) = .init(0),
    /// Incremented under `send_mu` whenever peer `SETTINGS_INITIAL_WINDOW_SIZE`
    /// decreases, so `writeDataVecBatchForStream` detects an unlocked-gap window
    /// reduction after `SETTINGS(ACK)` and retries without emitting over-window DATA.
    peer_iw_reduce_gen: std.atomic.Value(u64) = .init(0),
    sched: priority_sched.PriorityScheduler(H2Stream) = .{},
    /// Bounded cache of `PRIORITY_UPDATE` signals received for not-yet-opened
    /// client streams (RFC 9218 §7.1). Reader-thread-only.
    pending_priorities: [32]PendingPriority = @splat(.{}),
    pending_prio_pos: usize = 0,

    // Stream registry & warm per-connection `H2Stream` + `Arena` pool (guarded by `streams_mu`).
    streams_mu: Io.Mutex = .init,
    streams: std.AutoHashMapUnmanaged(u31, *H2Stream) = .empty,
    /// Live RFC 9113 §5.1.2 open / half-closed stream count (`< max_concurrent_streams`).
    /// Decremented atomically as soon as both directions reach `END_STREAM` (or reset),
    /// before `w.flush()` delivers `END_STREAM` to the peer.
    active_stream_slots: std.atomic.Value(u32) = .init(0),
    stream_pool: [stream_pool_cap]?*H2Stream = @splat(null),
    stream_pool_len: usize = 0,
    /// Highest client-initiated stream ID seen on inbound HEADERS (including
    /// refused streams), used to distinguish idle vs closed stream IDs.
    highest_stream_id: u31 = 0,
    /// Fixed-size ring of contiguous odd client stream-ID ranges actually opened
    /// (`[lo, hi]` inclusive, step 2). A normal sequential client (`1, 3, 5, ...`)
    /// occupies one slot; skipping an ID (e.g. opening 5 without 1 or 3) starts a
    /// new range so subsequent `HEADERS` on never-opened smaller IDs are rejected
    /// with `GOAWAY(PROTOCOL_ERROR)` per RFC 9113 §5.1.1. Reader-thread only.
    opened_ranges: [64]OpenedRange = @splat(.{}),
    opened_range_last: usize = 0,
    opened_range_count: usize = 0,
    opened_evicted_hi: u31 = 0,
    /// Highest client-initiated stream ID accepted for processing (for GOAWAY).
    last_stream_id: u31 = 0,
    /// Last stream ID emitted in any prior GOAWAY, keeping subsequent GOAWAY
    /// frames monotonically non-increasing (RFC 9113 §6.8).
    goaway_last_id: ?u31 = null,
    // Rapid-reset accounting (CVE-2023-44487), guarded by streams_mu.
    streams_opened: u32 = 0,
    streams_reset: u32 = 0,
    // One-shot fixed-size ring (256 slots, 2x the default max_concurrent_streams)
    // of stream IDs whose response completed cleanly (END_STREAM sent) while the
    // client's send half was still open (!rx_eof). A single trailing RST_STREAM
    // from the client closing that half-closed stream is normal HTTP/2 cleanup
    // rather than a rapid-reset attack. Entries evicted past the 256-stream
    // backlog fall back to normal reset counting. Guarded by streams_mu.
    early_closed: [256]EarlyClosedSlot = @splat(.{}),
    early_closed_pos: usize = 0,

    // Worker accounting (for graceful drain).
    workers_mu: Io.Mutex = .init,
    workers_cond: Io.Condition = .init,
    active_workers: std.atomic.Value(u32) = .init(0),
    /// Set to `true` (seq_cst) before any task enters a wait on `active_workers == 0`
    /// (`enterDraining` / `drainWorkers`), allowing steady-state `spawnTask` and
    /// `decrementActiveWorkers` to run completely lock-free without mutex or futex wakes.
    workers_notify: std.atomic.Value(bool) = .init(false),
    /// Fallback OS threads spawned when `Io.Group.concurrent` reports
    /// `error.ConcurrencyUnavailable`; joined before `Connection.deinit()` so
    /// no detached OS thread can ever touch `conn` after `serveConn` returns.
    /// Guarded by `workers_mu`.
    fallback_threads: std.ArrayList(*FallbackThread) = .empty,
    fallback_live: std.atomic.Value(u32) = .init(0),
    /// Count of workers currently blocked on peer frames (rx DATA or send WINDOW_UPDATE).
    peer_waiters: u32 = 0,
    /// Monotonic timestamp (ns, `.awake`) when `peer_waiters` rose from 0 to >0;
    /// cleared when `peer_waiters` returns to 0 so streams making real progress
    /// reset the window while housekeeping frames (PING, SETTINGS) do not.
    peer_wait_since_ns: ?i96 = null,
    /// Monotonic timestamp (ns, `.awake`) when graceful drain started (`enterDraining`).
    drain_started_ns: ?i96 = null,
    /// Wakeup event for `drainTimerThunk` whenever `drain_started_ns`,
    /// `peer_waiters`, `peer_wait_since_ns`, or `active_workers` changes under
    /// `workers_mu`, so a tightened peer-wait deadline never waits behind a
    /// long `drain_timeout_ms` sleep.
    drain_wake: Io.Event = .unset,
    // Worker task group: workers and watchdogs are added as tasks here; drained together via await.
    worker_group: Io.Group = .init,

    // Inbound (receive) flow control, connection-level. recv_mu (leaf lock).
    recv_mu: Io.Mutex = .init,
    conn_recv_window: i64 = 65535,
    conn_recv_pending: i64 = 0,
    /// Atomic mirror of `conn_recv_pending` so bodyless stream exits (`leftover == 0`)
    /// skip acquiring `recv_mu` when no connection-level credit is pending.
    conn_recv_pending_atomic: std.atomic.Value(i64) = .init(0),

    /// Active server keepalive and idle-activity timestamps (awake clock ns clamped to `i64`).
    /// `last_activity_ns` only advances on substantive traffic (not `PING(ACK)`/`SETTINGS(ACK)`
    /// or unknown frames) so active keepalive probes never defeat `idle_timeout_ms`.
    last_activity_ns: std.atomic.Value(i64) = .init(0),
    /// Monotonic timestamp (awake clock ns) of the last genuine stream payload
    /// or stream lifecycle progress (excludes PING/SETTINGS/WINDOW_UPDATE).
    last_stream_progress_ns: std.atomic.Value(i64) = .init(0),
    last_rx_ns: std.atomic.Value(i64) = .init(0),
    ka_ping_sent_ns: std.atomic.Value(i64) = .init(0),
    ka_ping_outstanding: std.atomic.Value(bool) = .init(false),
    /// Count of server-initiated keepalive PINGs awaiting matching `PING(ACK)`,
    /// independent of `ka_ping_outstanding` so an in-flight substantive frame
    /// clearing the timeout probe does not misclassify the peer's RFC 9113 §6.7
    /// `PING(ACK)` as an unsolicited flood frame.
    unacked_ka_pings: std.atomic.Value(u32) = .init(0),

    /// Set on graceful shutdown (peer GOAWAY(NO_ERROR) or Server.stop). Reader-
    /// thread-only: new streams are refused while in-flight workers finish.
    draining: bool = false,
    draining_atomic: std.atomic.Value(bool) = .init(false),
    closing: std.atomic.Value(bool) = .init(false),
    /// Per-connection sticky abort event set by `noteWriteFailure` so this
    /// connection's idle reader wakes immediately (even if it is the `stop_poller`
    /// leader) without thundering-herd waking all other idle connections on `Server`.
    close_event: Io.Event = .unset,
    /// Reusable inbound frame payload scratch buffer (reader-thread-only, #41).
    rx_scratch: std.ArrayList(u8) = .empty,
    /// Reader-thread-only warm `H2Stream` + `Arena` for `Server.inline_handler`
    /// and pipelined batch timestamp cache (`0` outside buffered read batches).
    inline_stream: ?*H2Stream = null,
    has_inline_stream: std.atomic.Value(bool) = .init(false),
    batch_now_ns: i64 = 0,
    /// Unacknowledged server `SETTINGS` frames sent (initialized to 1 for initial
    /// `sendOurSettings`). Unsolicited `SETTINGS(ACK)` frames count toward `flood`.
    unacked_settings_sent: u32 = 1,
    /// Control-frame and empty-DATA flood accounting (reader-thread-only, #36).
    flood: FloodGuard = .{},

    inline fn readerNowNs64(self: *const Connection) i64 {
        if (self.batch_now_ns != 0) return self.batch_now_ns;
        return clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds);
    }

    inline fn flushInlineBatch(self: *Connection, fire_callback: bool) !void {
        self.batch_now_ns = 0;
        return self.cw.flushIfPending(fire_callback);
    }

    inline fn noteStreamProgress(self: *Connection) void {
        if (!self.draining_atomic.load(.acquire)) return;
        self.last_stream_progress_ns.store(clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds), .release);
    }

    inline fn noteOutboundActivity(self: *Connection) void {
        const need_idle = self.srv.config.idle_timeout_ms > 0;
        const need_prog = self.draining_atomic.load(.acquire);
        if (!need_idle and !need_prog) return;
        const now_ns = clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds);
        if (need_prog) self.last_stream_progress_ns.store(now_ns, .release);
        if (need_idle) self.last_activity_ns.store(now_ns, .release);
    }

    inline fn noteOutboundActivityReader(self: *Connection) void {
        const need_idle = self.srv.config.idle_timeout_ms > 0;
        const need_prog = self.draining;
        if (!need_idle and !need_prog) return;
        const now_ns = self.readerNowNs64();
        if (need_prog) self.last_stream_progress_ns.store(now_ns, .release);
        if (need_idle) self.last_activity_ns.store(now_ns, .release);
    }

    inline fn noteInboundRx(self: *Connection, substantive: bool) void {
        const need_ka = self.srv.config.keepalive_time_ms > 0;
        const need_idle = substantive and self.srv.config.idle_timeout_ms > 0;
        if (!need_ka and !need_idle) return;
        const now_ns = self.readerNowNs64();
        if (need_ka) {
            self.last_rx_ns.store(now_ns, .release);
            self.ka_ping_outstanding.store(false, .release);
        }
        if (need_idle) {
            self.last_activity_ns.store(now_ns, .release);
        }
    }

    inline fn noteInboundStreamOpen(self: *Connection) void {
        const need_ka = self.srv.config.keepalive_time_ms > 0;
        const need_idle = self.srv.config.idle_timeout_ms > 0;
        const need_prog = self.draining;
        if (!need_ka and !need_idle and !need_prog) return;
        const now_ns = self.readerNowNs64();
        if (need_ka) {
            self.last_rx_ns.store(now_ns, .release);
            self.ka_ping_outstanding.store(false, .release);
        }
        if (need_idle) self.last_activity_ns.store(now_ns, .release);
        if (need_prog) self.last_stream_progress_ns.store(now_ns, .release);
    }

    fn consumeKaPingAck(self: *Connection, payload: []const u8) bool {
        if (payload.len != keepalive_ping_payload.len or !std.mem.eql(u8, payload, &keepalive_ping_payload)) {
            return false;
        }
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

    fn hasActiveNonPeerBlockedWork(self: *Connection) bool {
        self.workers_mu.lockUncancelable(self.io);
        const pw = self.peer_waiters;
        const slots = self.active_stream_slots.load(.acquire);
        self.workers_mu.unlock(self.io);
        return slots > pw;
    }

    fn bindWriter(self: *Connection) void {
        self.cw.on_broken_ctx = self;
        self.cw.on_broken_fn = onWriterBroken;
    }

    fn onWriterBroken(ctx: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(ctx));
        self.noteWriteFailure();
    }

    fn joinAllFallbackThreads(self: *Connection) void {
        while (true) {
            self.workers_mu.lockUncancelable(self.io);
            const ft_opt: ?*FallbackThread = if (self.fallback_threads.items.len > 0) blk: {
                _ = self.fallback_live.fetchSub(1, .acq_rel);
                break :blk self.fallback_threads.pop();
            } else null;
            self.workers_mu.unlock(self.io);
            const ft = ft_opt orelse break;
            ft.thread.join();
            self.gpa.destroy(ft);
        }
    }

    fn recordOpenedStreamId(self: *Connection, sid: u31) void {
        if (self.opened_range_count > 0) {
            const last = &self.opened_ranges[self.opened_range_last];
            if (@as(u32, last.hi) + 2 == @as(u32, sid)) {
                last.hi = sid;
                return;
            }
            const next = (self.opened_range_last + 1) % self.opened_ranges.len;
            if (self.opened_range_count == self.opened_ranges.len) {
                self.opened_evicted_hi = @max(self.opened_evicted_hi, self.opened_ranges[next].hi);
            }
            self.opened_range_last = next;
        } else {
            self.opened_range_last = 0;
        }
        self.opened_ranges[self.opened_range_last] = .{ .lo = sid, .hi = sid };
        if (self.opened_range_count < self.opened_ranges.len) {
            self.opened_range_count += 1;
        }
    }

    fn wasStreamOpened(self: *const Connection, sid: u31) bool {
        if (sid % 2 == 0) return false;
        if (sid <= self.opened_evicted_hi) return true;
        for (self.opened_ranges[0..self.opened_range_count]) |r| {
            if (sid >= r.lo and sid <= r.hi) return true;
        }
        return false;
    }

    fn recordEarlyClosedLocked(self: *Connection, sid: u31, recv_window: i64, server_reset: bool) void {
        self.early_closed[self.early_closed_pos] = .{
            .sid = sid,
            .recv_window = recv_window,
            .server_reset = server_reset,
        };
        self.early_closed_pos = (self.early_closed_pos + 1) % self.early_closed.len;
    }

    inline fn grantClosedWuToken(self: *Connection) void {
        var cur = self.closed_wu_tokens.load(.monotonic);
        while (cur < proto2.max_closed_window_update_tokens) {
            cur = self.closed_wu_tokens.cmpxchgWeak(cur, cur + 1, .monotonic, .monotonic) orelse return;
        }
    }

    inline fn tryConsumeClosedWuToken(self: *Connection) bool {
        var cur = self.closed_wu_tokens.load(.monotonic);
        while (cur > 0) {
            cur = self.closed_wu_tokens.cmpxchgWeak(cur, cur - 1, .monotonic, .monotonic) orelse return true;
        }
        return false;
    }

    inline fn retireStreamClose(self: *Connection, st: *H2Stream) void {
        if (st.had_tx_data.load(.acquire)) {
            self.send_mu.lockUncancelable(self.io);
            if (st.unreplenished_tx > 0) {
                self.closed_wu_credit = @min(proto2.max_closed_window_update_credit, self.closed_wu_credit +| st.unreplenished_tx);
                st.unreplenished_tx = 0;
            }
            self.send_mu.unlock(self.io);
        }
        if (!st.resize_wu_excused.load(.acquire)) {
            self.grantClosedWuToken();
        }
    }

    inline fn markStreamHalfClosed(self: *Connection, st: *H2Stream, bit: u8) void {
        const prev = st.close_flags.fetchOr(bit, .acq_rel);
        if ((prev | bit) == H2Stream.close_flag_both) self.releaseStreamSlot(st);
    }

    fn releaseStreamSlot(self: *Connection, st: *H2Stream) void {
        if (!st.slot_counted) return;
        if (!st.slot_released.swap(true, .acq_rel)) {
            _ = self.active_stream_slots.fetchSub(1, .acq_rel);
            if (st.global_shard) |shard| {
                self.srv.releaseGlobalStream(shard);
            }
        }
    }

    fn acquireStream(self: *Connection, sid: u31, global_shard: ?u8) ?*H2Stream {
        var pooled: ?*H2Stream = null;
        self.streams_mu.lockUncancelable(self.io);
        if (self.stream_pool_len > 0) {
            self.stream_pool_len -= 1;
            pooled = self.stream_pool[self.stream_pool_len];
            self.stream_pool[self.stream_pool_len] = null;
        }
        self.streams_mu.unlock(self.io);

        const st = pooled orelse (self.gpa.create(H2Stream) catch return null);
        const saved_arena = if (pooled != null) st.arena_state else std.heap.ArenaAllocator.init(self.gpa);
        const saved_rx = if (pooled != null) st.rx_buf else RxRing{};
        st.* = .{
            .conn = self,
            .id = sid,
            .arena_state = saved_arena,
            .req = .{},
            .send_window = self.peer.initial_window_size,
            .recv_window = @intCast(clampInitialWindow(self.srv.config.initial_window_size)),
            .rx_buf = saved_rx,
            .slot_counted = true,
            .global_shard = global_shard,
        };
        return st;
    }

    fn acquireInlineStream(self: *Connection, sid: u31) ?*H2Stream {
        if (self.inline_stream) |st| {
            self.inline_stream = null;
            self.has_inline_stream.store(false, .monotonic);
            const saved_arena = st.arena_state;
            const saved_rx = st.rx_buf;
            st.* = .{
                .conn = self,
                .id = sid,
                .arena_state = saved_arena,
                .req = .{},
                .send_window = self.peer.initial_window_size,
                .recv_window = @intCast(clampInitialWindow(self.srv.config.initial_window_size)),
                .rx_buf = saved_rx,
                .slot_counted = false,
            };
            return st;
        }
        const st = self.acquireStream(sid, null) orelse return null;
        st.slot_counted = false;
        return st;
    }

    fn recycleInlineStream(self: *Connection, st: *H2Stream) void {
        std.debug.assert(!st.slot_counted and st.global_shard == null and st.rx_trailers.len == 0 and st.rx_buf.len == 0);
        if (self.inline_stream == null and self.effectiveStreamPoolCap() > 0 and !self.closing.load(.acquire)) {
            if (!st.arena_state.reset(.{ .retain_with_limit = 2 * 1024 })) {
                _ = st.arena_state.reset(.free_all);
            }
            self.inline_stream = st;
            self.has_inline_stream.store(true, .monotonic);
            return;
        }
        st.rx_buf.deinit(self.gpa);
        st.arena_state.deinit();
        self.gpa.destroy(st);
    }

    inline fn rxRetainCap(self: *const Connection) usize {
        return @max(proto2.rx_ring_retain_cap, @as(usize, effectiveMaxFrameSize(self.srv.config)) * 2);
    }

    inline fn effectiveStreamPoolCap(self: *const Connection) usize {
        return @min(@as(usize, self.srv.config.stream_pool_cap), stream_pool_cap);
    }

    inline fn workerStreamPoolCap(self: *const Connection) usize {
        return self.effectiveStreamPoolCap() -| @intFromBool(self.has_inline_stream.load(.monotonic));
    }

    fn recycleStream(self: *Connection, st: *H2Stream) void {
        if (!st.slot_released.load(.acquire)) {
            self.releaseStreamSlot(st);
            const now_ns = clampAwakeNs64(Io.Timestamp.now(self.io, .awake).nanoseconds);
            self.last_stream_progress_ns.store(now_ns, .release);
            if (self.srv.config.idle_timeout_ms > 0) {
                self.last_activity_ns.store(now_ns, .release);
            }
        }
        st.slot_counted = false;
        st.global_shard = null;
        if (st.rx_trailers.len > 0) {
            hpack.freeHeaders(self.gpa, st.rx_trailers);
            st.rx_trailers = &.{};
        }
        st.rx_buf.head = 0;
        st.rx_buf.len = 0;
        if (st.rx_buf.buf.len > self.rxRetainCap()) {
            st.rx_buf.deinit(self.gpa);
        }
        const pool_limit = self.workerStreamPoolCap();
        if (pool_limit > 0 and !self.closing.load(.acquire)) {
            if (!st.arena_state.reset(.{ .retain_with_limit = 8 * 1024 })) {
                _ = st.arena_state.reset(.free_all);
            }
            self.streams_mu.lockUncancelable(self.io);
            if (self.stream_pool_len < pool_limit) {
                self.stream_pool[self.stream_pool_len] = st;
                self.stream_pool_len += 1;
                self.streams_mu.unlock(self.io);
                return;
            }
            self.streams_mu.unlock(self.io);
        }
        st.rx_buf.deinit(self.gpa);
        st.arena_state.deinit();
        self.gpa.destroy(st);
    }

    fn deinit(self: *Connection) void {
        self.joinAllFallbackThreads();
        self.fallback_threads.deinit(self.gpa);
        if (self.inline_stream) |st| {
            st.rx_buf.deinit(self.gpa);
            st.arena_state.deinit();
            self.gpa.destroy(st);
            self.inline_stream = null;
        }
        for (self.stream_pool[0..self.stream_pool_len]) |st_opt| {
            if (st_opt) |st| {
                st.rx_buf.deinit(self.gpa);
                st.arena_state.deinit();
                self.gpa.destroy(st);
            }
        }
        self.stream_pool_len = 0;
        self.cw.deinitWithAllocator(self.gpa);
        self.rx_scratch.deinit(self.gpa);
        self.streams.deinit(self.gpa);
        self.decoder.deinit();
    }

    fn hasActiveWorkers(self: *Connection) bool {
        return self.active_workers.load(.acquire) > 0;
    }

    fn decrementActiveWorkers(self: *Connection) void {
        const prev = self.active_workers.fetchSub(1, .seq_cst);
        std.debug.assert(prev > 0);
        if (prev == 1 and self.workers_notify.load(.seq_cst)) {
            self.workers_mu.lockUncancelable(self.io);
            const should_wake = self.active_workers.load(.acquire) == 0 and
                (self.drain_started_ns != null or self.srv.stop.load(.acquire));
            self.workers_cond.broadcast(self.io);
            self.drain_wake.set(self.io);
            self.workers_mu.unlock(self.io);
            if (should_wake) {
                if (self.read_deadline) |rd| rd.wakeRead();
            }
        }
    }

    fn noteWriteFailure(self: *Connection) void {
        if (!self.closing.swap(true, .acq_rel)) {
            self.close_event.set(self.io);
            self.workers_mu.lockUncancelable(self.io);
            self.workers_cond.broadcast(self.io);
            self.drain_wake.set(self.io);
            self.workers_mu.unlock(self.io);
            if (self.read_deadline) |rd| rd.wakeRead();
            self.wakeAllSenders();
            self.wakeReceivers();
        }
    }

    /// Borrows a reusable reader-thread scratch slice of length `needed`,
    /// growing on demand (starting at 16 KiB) up to `max_frame_size`.
    fn borrowScratch(self: *Connection, needed: usize) ![]u8 {
        if (needed == 0) return &.{};
        if (self.rx_scratch.capacity < needed) {
            const target = @max(@as(usize, our_max_frame_size), needed);
            const max_f: usize = effectiveMaxFrameSize(self.srv.config);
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
    /// `max(64 KiB, effectiveMaxFrameSize)` so high-throughput frames up to the
    /// configured `max_frame_size` reuse `rx_scratch` without per-frame realloc.
    fn releaseScratch(self: *Connection) void {
        const retain = @max(proto2.rx_ring_retain_cap, @as(usize, effectiveMaxFrameSize(self.srv.config)));
        if (self.rx_scratch.capacity > retain) {
            self.rx_scratch.clearAndFree(self.gpa);
        }
    }

    fn enterDraining(self: *Connection) void {
        if (self.draining) return;
        self.draining = true;
        self.draining_atomic.store(true, .release);
        self.workers_notify.store(true, .seq_cst);
        const now = Io.Timestamp.now(self.io, .awake).nanoseconds;
        self.workers_mu.lockUncancelable(self.io);
        self.drain_started_ns = now;
        self.workers_cond.broadcast(self.io);
        self.drain_wake.set(self.io);
        self.workers_mu.unlock(self.io);
    }

    /// Records that a worker is entering a peer-stalled wait (rx DATA or send
    /// WINDOW_UPDATE). Returns `true` when the caller should invoke
    /// `read_deadline.wakeRead()` AFTER releasing all locks (`rx_mu`/`send_mu`).
    fn notePeerWaitBegin(self: *Connection) bool {
        const now = Io.Timestamp.now(self.io, .awake).nanoseconds;
        var should_wake = false;
        self.workers_mu.lockUncancelable(self.io);
        if (self.peer_waiters == 0) {
            self.peer_wait_since_ns = now;
            if (self.drain_started_ns != null) should_wake = true;
        }
        self.peer_waiters += 1;
        self.workers_cond.broadcast(self.io);
        self.drain_wake.set(self.io);
        self.workers_mu.unlock(self.io);
        return should_wake;
    }

    fn notePeerWaitEnd(self: *Connection) void {
        self.workers_mu.lockUncancelable(self.io);
        self.peer_waiters -= 1;
        if (self.peer_waiters == 0) self.peer_wait_since_ns = null;
        self.workers_cond.broadcast(self.io);
        self.drain_wake.set(self.io);
        self.workers_mu.unlock(self.io);
    }

    fn sendInitialSettingsThunk(cw: *ConnWriter, settings_payload: []const u8, cwnd: i64) anyerror!void {
        try cw.drainCtrlToBufferLocked();
        try cw.frameLocked(.settings, 0, 0, settings_payload);
        if (cwnd > 65535) {
            var wu: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu, @intCast((cwnd - 65535) & 0x7fff_ffff), .big);
            try cw.frameLocked(.window_update, 0, 0, &wu);
        }
        try cw.drainCtrlToBufferLocked();
        try cw.flushLocked();
    }

    fn sendOurSettings(self: *Connection) !void {
        const cfg = self.srv.config;
        const cwnd = clampConnWindow(cfg.connection_window_size);
        self.conn_recv_window = cwnd;
        var p: [48]u8 = undefined; // up to 8 entries * 6 bytes
        var plen: usize = 0;
        putSetting(p[plen..][0..6], set_enable_push, 0);
        plen += 6;
        putSetting(p[plen..][0..6], set_max_concurrent_streams, cfg.max_concurrent_streams);
        plen += 6;
        putSetting(p[plen..][0..6], set_header_table_size, cfg.max_decoder_table_size);
        plen += 6;
        putSetting(p[plen..][0..6], set_max_frame_size, effectiveMaxFrameSize(cfg));
        plen += 6;
        putSetting(p[plen..][0..6], set_initial_window_size, clampInitialWindow(cfg.initial_window_size));
        plen += 6;
        if (self.decoder.max_list_size > 0) {
            putSetting(p[plen..][0..6], set_max_header_list_size, @intCast(@min(self.decoder.max_list_size, std.math.maxInt(u32))));
            plen += 6;
        }
        if (cfg.enable_connect_protocol) {
            putSetting(p[plen..][0..6], set_enable_connect_protocol, 1);
            plen += 6;
        }
        if (cfg.enable_extensible_priorities) {
            putSetting(p[plen..][0..6], set_no_rfc7540_priorities, 1);
            plen += 6;
        }

        // Coalesce initial SETTINGS + stream-0 WINDOW_UPDATE into a single lock + flush.
        self.cw.lock();
        if (self.cw.broken) {
            self.cw.unlock();
            return error.WriteFailed;
        }
        const err_opt: ?anyerror = if (runTimed(self.io, self.cw.write_timeout_ms, sendInitialSettingsThunk, .{ &self.cw, p[0..plen], cwnd })) |_|
            null
        else |e|
            e;
        return self.cw.finishAndUnlock(err_opt);
    }

    fn canSendImmediateLocked(self: *const Connection, st: *const H2Stream) bool {
        return self.sched.canSendImmediate(st, self.srv.config.enable_extensible_priorities);
    }

    fn writeStreamDataVecBatchThunk(
        cw: *ConnWriter,
        peer_max_frame: *const std.atomic.Value(u32),
        sid: u31,
        slices: []const []const u8,
        start_idx: *usize,
        start_off: *usize,
        byte_count: usize,
        end_stream: bool,
    ) anyerror!void {
        // Do NOT drain `ctrl_buf` before writing `DATA`: a concurrently queued
        // `SETTINGS(ACK)` (for a lowered `INITIAL_WINDOW_SIZE`) or `RST_STREAM(sid)`
        // MUST land on the wire AFTER this pre-reserved `DATA` batch (RFC 9113 §5.1 / §6.9.2).
        const max_frame: usize = peer_max_frame.load(.acquire);
        try cw.writeDataVecWindowLocked(sid, slices, start_idx, start_off, byte_count, end_stream, max_frame);
        try cw.drainCtrlToBufferLocked();
        try cw.flushLocked();
    }

    fn writeStreamSingleFrameThunk(
        cw: *ConnWriter,
        ftype: FrameType,
        flags: u8,
        sid: u31,
        payload: []const u8,
    ) anyerror!void {
        // Emit stream frame before draining `ctrl_buf` so a concurrent `RST_STREAM(sid)`
        // or `SETTINGS(ACK)` cannot jump ahead of this frame on the wire.
        try cw.frameLocked(ftype, flags, sid, payload);
        try cw.drainCtrlToBufferLocked();
        try cw.flushLocked();
    }

    fn writeDataVecBatchForStream(
        self: *Connection,
        st: *H2Stream,
        slices: []const []const u8,
        start_idx: *usize,
        start_off: *usize,
        byte_count: usize,
        end_stream: bool,
        expected_iw_gen: u64,
    ) !bool {
        self.cw.lock();
        if (self.cw.broken) {
            self.cw.unlock();
            return error.WriteFailed;
        }
        if (st.reset.load(.acquire) or self.closing.load(.acquire)) {
            try self.cw.finishAndUnlock(null);
            return error.StreamReset;
        }
        if (byte_count > 0 and self.peer_iw_reduce_gen.load(.acquire) != expected_iw_gen) {
            // Lock order: `cw.mu -> send_mu` (matches `encodeAndWriteResponse`).
            // If a concurrent `SETTINGS(INITIAL_WINDOW_SIZE)` reduction drove
            // `st.send_window < 0`, refund the reservation and let `sendBodyVecImpl`
            // retry against the post-ACK window (RFC 9113 §6.9.2).
            self.send_mu.lockUncancelable(self.io);
            const over_window = st.send_window < 0;
            if (over_window) {
                st.send_window = @min(@as(i64, 0x7fff_ffff), st.send_window + @as(i64, @intCast(byte_count)));
                self.send_window = @min(@as(i64, 0x7fff_ffff), self.send_window + @as(i64, @intCast(byte_count)));
                st.unreplenished_tx = @max(0, st.unreplenished_tx - @as(i64, @intCast(byte_count)));
                self.send_cond.broadcast(self.io);
                self.sched.wakeNext(self.io, self.send_window);
            }
            self.send_mu.unlock(self.io);
            if (over_window) {
                try self.cw.finishAndUnlock(null);
                return false;
            }
        }
        if (end_stream) {
            self.noteOutboundActivity();
            self.markStreamHalfClosed(st, H2Stream.close_flag_tx);
        }
        const err_opt: ?anyerror = if (runTimed(self.io, self.cw.write_timeout_ms, writeStreamDataVecBatchThunk, .{ &self.cw, &self.peer.max_frame_size, st.id, slices, start_idx, start_off, byte_count, end_stream })) |_|
            null
        else |e|
            e;
        try self.cw.finishAndUnlock(err_opt);
        st.tx_body_bytes +|= @as(u64, byte_count);
        self.noteOutboundActivity();
        return true;
    }

    fn frameForStream(self: *Connection, st: *H2Stream, ftype: FrameType, flags: u8, payload: []const u8) !void {
        self.cw.lock();
        if (self.cw.broken) {
            self.cw.unlock();
            return error.WriteFailed;
        }
        if (st.reset.load(.acquire) or self.closing.load(.acquire)) {
            try self.cw.finishAndUnlock(null);
            return error.StreamReset;
        }
        if (flags & flag_end_stream != 0) {
            self.noteOutboundActivity();
            self.markStreamHalfClosed(st, H2Stream.close_flag_tx);
        }
        const err_opt: ?anyerror = if (runTimed(self.io, self.cw.write_timeout_ms, writeStreamSingleFrameThunk, .{ &self.cw, ftype, flags, st.id, payload })) |_|
            null
        else |e|
            e;
        try self.cw.finishAndUnlock(err_opt);
        self.noteOutboundActivity();
    }

    fn putPendingPriority(self: *Connection, sid: u31, prio: StreamPriority) void {
        for (&self.pending_priorities) |*slot| {
            if (slot.sid == sid) {
                slot.prio = prio;
                return;
            }
        }
        self.pending_priorities[self.pending_prio_pos] = .{ .sid = sid, .prio = prio };
        self.pending_prio_pos = (self.pending_prio_pos + 1) % self.pending_priorities.len;
    }

    fn takePendingPriority(self: *Connection, sid: u31) ?StreamPriority {
        for (&self.pending_priorities) |*slot| {
            if (slot.sid == sid) {
                const p = slot.prio;
                slot.* = .{};
                return p;
            }
        }
        return null;
    }

    /// Caller holds `self.send_mu`. Wakes `st` whether parked on its per-stream
    /// `send_cond` or on the connection-level `send_cond` (`O(1)` targeted wakeup).
    fn wakeStreamSenderLocked(self: *Connection, st: *H2Stream) void {
        st.send_cond.broadcast(self.io);
        if (st.waiting_conn_window) self.send_cond.broadcast(self.io);
    }

    fn wakeStreamSender(self: *Connection, st: *H2Stream) void {
        self.send_mu.lockUncancelable(self.io);
        self.wakeStreamSenderLocked(st);
        self.send_mu.unlock(self.io);
    }

    /// Wakes every stream sender on connection-wide teardown.
    /// Lock order: `streams_mu -> send_mu`.
    fn wakeAllSenders(self: *Connection) void {
        self.streams_mu.lockUncancelable(self.io);
        self.send_mu.lockUncancelable(self.io);
        self.send_cond.broadcast(self.io);
        var it = self.streams.valueIterator();
        while (it.next()) |stp| {
            stp.*.send_cond.broadcast(self.io);
        }
        self.send_mu.unlock(self.io);
        self.streams_mu.unlock(self.io);
    }

    fn writeHeadersAndDataThunk(
        cw: *ConnWriter,
        sid: u31,
        max: usize,
        block: []const u8,
        data: []const u8,
        end_stream: bool,
    ) anyerror!void {
        const hdr_end_stream = end_stream and data.len == 0;
        try cw.writeHeaderBlockLocked(sid, hdr_end_stream, max, block);
        if (data.len > 0) {
            try cw.writeDataFramesLocked(sid, data, end_stream, max);
        }
        try cw.drainCtrlToBufferLocked();
        try cw.flushLocked();
    }

    /// Encodes response headers with `self.cw.enc` **under `cw.mu`** (after
    /// draining queued control frames and verifying the stream was not reset)
    /// and emits `HEADERS` (+ `CONTINUATION` / first `DATA` batch if
    /// `reserve_body_window` is true) in one flush.
    /// Guarantees `EncoderContext` state, `SETTINGS(ACK)` flow-control updates,
    /// and `RST_STREAM` never diverge from on-wire `HEADERS`/`DATA` order.
    fn encodeAndWriteResponse(
        self: *Connection,
        st: *H2Stream,
        status_code: u16,
        headers: []const types.Header,
        auto_cl: ?u64,
        forbid_cl: bool,
        body: []const u8,
        end_stream: bool,
        reserve_body_window: bool,
    ) !usize {
        return self.encodeAndWriteResponseEx(st, status_code, headers, auto_cl, forbid_cl, body, end_stream, reserve_body_window, false, false);
    }

    fn encodeAndWriteResponseEx(
        self: *Connection,
        st: *H2Stream,
        status_code: u16,
        headers: []const types.Header,
        auto_cl: ?u64,
        forbid_cl: bool,
        body: []const u8,
        end_stream: bool,
        reserve_body_window: bool,
        inline_only: bool,
        prevalidated: bool,
    ) !usize {
        if (inline_only and reserve_body_window and body.len > max_write_batch) {
            return error.WouldBlockInline;
        }
        const sid = st.id;
        const alloc = self.cw.gpa orelse self.gpa;
        self.cw.lockForBatch();
        if (self.cw.broken) {
            self.cw.unlock();
            return error.WriteFailed;
        }
        // Drain queued control frames BEFORE checking `st.reset`/`closing` or
        // reserving `send_window` so a concurrent `RST_STREAM(sid)` or
        // `SETTINGS(ACK)` (lowering `INITIAL_WINDOW_SIZE` / `MAX_FRAME_SIZE`)
        // cannot land ahead of an already-checked or already-sized response.
        self.cw.drainCtrlTimedLocked() catch |err| {
            self.cw.finishAndUnlock(err) catch {};
            return err;
        };
        if (reserve_body_window and st.isDeadlineExpired()) {
            try self.cw.finishAndUnlock(null);
            return error.DeadlineExceeded;
        }
        if (st.reset.load(.acquire) or self.closing.load(.acquire)) {
            try self.cw.finishAndUnlock(null);
            return error.StreamReset;
        }
        // Reload peer `SETTINGS_MAX_FRAME_SIZE` AFTER draining queued `SETTINGS(ACK)`.
        const max: usize = self.peer.max_frame_size.load(.acquire);

        var data_slice: []const u8 = body;
        var chunk_end_stream = end_stream;
        var reserved_n: usize = 0;
        if (reserve_body_window) {
            const batch_cap: i64 = @intCast(@max(max_write_batch, max));
            self.send_mu.lockUncancelable(self.io);
            const avail = @min(st.send_window, self.send_window);
            if (avail > 0 and self.canSendImmediateLocked(st)) {
                const cap: i64 = if (self.sched.count > 0) @intCast(max) else batch_cap;
                const want: i64 = @intCast(@min(body.len, @as(usize, @intCast(@min(avail, cap)))));
                if (!inline_only or @as(usize, @intCast(want)) == body.len) {
                    st.send_window -= want;
                    self.send_window -= want;
                    if (want > 0) {
                        if (inline_only) {
                            self.closed_wu_credit = @min(proto2.max_closed_window_update_credit, self.closed_wu_credit +| want);
                        } else {
                            st.unreplenished_tx +|= want;
                            st.had_tx_data.store(true, .release);
                        }
                    }
                    reserved_n = @intCast(want);
                }
            }
            self.send_mu.unlock(self.io);
            if (inline_only and reserved_n < body.len) {
                try self.cw.finishAndUnlock(null);
                return error.WouldBlockInline;
            }
            data_slice = body[0..reserved_n];
            chunk_end_stream = end_stream and (reserved_n == body.len);
        }

        self.cw.hpack_buf.clearRetainingCapacity();
        const enc_res = if (prevalidated)
            self.cw.enc.encodeResponseExUnchecked(alloc, &self.cw.hpack_buf, status_code, headers, auto_cl, forbid_cl)
        else
            self.cw.enc.encodeResponseEx(alloc, &self.cw.hpack_buf, status_code, headers, auto_cl, forbid_cl);
        enc_res catch |err| {
            if (reserved_n > 0) {
                self.send_mu.lockUncancelable(self.io);
                st.send_window = @min(@as(i64, 0x7fff_ffff), st.send_window + @as(i64, @intCast(reserved_n)));
                self.send_window = @min(@as(i64, 0x7fff_ffff), self.send_window + @as(i64, @intCast(reserved_n)));
                if (inline_only) {
                    self.closed_wu_credit = @max(0, self.closed_wu_credit - @as(i64, @intCast(reserved_n)));
                } else {
                    st.unreplenished_tx = @max(0, st.unreplenished_tx - @as(i64, @intCast(reserved_n)));
                }
                self.send_cond.broadcast(self.io);
                self.sched.wakeNext(self.io, self.send_window);
                self.send_mu.unlock(self.io);
            }
            self.cw.resetHpackBuf(self.gpa);
            if (err == error.InvalidHeader) {
                try self.cw.finishAndUnlock(null);
                return err;
            }
            self.cw.finishAndUnlock(err) catch {};
            return err;
        };

        if (chunk_end_stream) {
            if (inline_only) self.noteOutboundActivityReader() else self.noteOutboundActivity();
            self.markStreamHalfClosed(st, H2Stream.close_flag_tx);
        }
        const hdr_frames = @max(@as(usize, 1), (self.cw.hpack_buf.items.len + max - 1) / max);
        const data_frames = if (data_slice.len == 0) @as(usize, 0) else (data_slice.len + max - 1) / max;
        const wire_bytes = (hdr_frames + data_frames) * 9 + self.cw.hpack_buf.items.len + data_slice.len;
        const err_opt: ?anyerror = if (chunk_end_stream and self.cw.canDeferBatchFlush(wire_bytes)) blk: {
            const hdr_es = data_slice.len == 0;
            self.cw.writeHeaderBlockLocked(sid, hdr_es, max, self.cw.hpack_buf.items) catch |e| break :blk e;
            if (data_slice.len > 0) {
                self.cw.writeDataFramesLocked(sid, data_slice, true, max) catch |e| break :blk e;
            }
            self.cw.noteDeferredFlushLocked();
            break :blk null;
        } else if (runTimed(self.io, self.cw.write_timeout_ms, writeHeadersAndDataThunk, .{ &self.cw, sid, max, self.cw.hpack_buf.items, data_slice, chunk_end_stream })) |_|
            null
        else |e|
            e;
        self.cw.resetHpackBuf(self.gpa);
        try self.cw.finishAndUnlock(err_opt);
        if (status_code >= 200) {
            var resolved_cl: ?u64 = if (forbid_cl) null else auto_cl;
            if (!forbid_cl and resolved_cl == null) {
                for (headers) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                        if (proto2.parseContentLength(h.value)) |pcl| resolved_cl = pcl;
                    }
                }
            }
            st.committed_content_length = resolved_cl;
            st.tx_body_bytes +|= @as(u64, data_slice.len);
        }
        if (!chunk_end_stream) {
            if (inline_only) self.noteOutboundActivityReader() else self.noteOutboundActivity();
        }
        return data_slice.len;
    }

    fn encodeAndWriteTrailers(
        self: *Connection,
        st: *H2Stream,
        trailers: []const types.Header,
    ) !void {
        return self.encodeAndWriteTrailersEx(st, trailers, false);
    }

    fn encodeAndWriteTrailersEx(
        self: *Connection,
        st: *H2Stream,
        trailers: []const types.Header,
        prevalidated: bool,
    ) !void {
        const sid = st.id;
        const alloc = self.cw.gpa orelse self.gpa;
        self.cw.lock();
        if (self.cw.broken) {
            self.cw.unlock();
            return error.WriteFailed;
        }
        // Drain queued control frames BEFORE checking `st.reset`/`closing` so a
        // concurrent `RST_STREAM(sid)` is flushed and aborts trailer emission.
        self.cw.drainCtrlTimedLocked() catch |err| {
            return self.cw.finishAndUnlock(err);
        };
        if (st.reset.load(.acquire) or self.closing.load(.acquire)) {
            try self.cw.finishAndUnlock(null);
            return error.StreamReset;
        }
        const max: usize = self.peer.max_frame_size.load(.acquire);
        self.cw.hpack_buf.clearRetainingCapacity();
        const enc_res = if (prevalidated)
            self.cw.enc.encodeTrailersUnchecked(alloc, &self.cw.hpack_buf, trailers)
        else
            self.cw.enc.encodeTrailers(alloc, &self.cw.hpack_buf, trailers);
        enc_res catch |err| {
            self.cw.resetHpackBuf(self.gpa);
            if (err == error.InvalidHeader) {
                try self.cw.finishAndUnlock(null);
                return err;
            }
            return self.cw.finishAndUnlock(err);
        };
        self.noteOutboundActivity();
        self.markStreamHalfClosed(st, H2Stream.close_flag_tx);
        const err_opt: ?anyerror = if (runTimed(self.io, self.cw.write_timeout_ms, writeHeadersAndDataThunk, .{ &self.cw, sid, max, self.cw.hpack_buf.items, "", true })) |_|
            null
        else |e|
            e;
        self.cw.resetHpackBuf(self.gpa);
        try self.cw.finishAndUnlock(err_opt);
        self.noteOutboundActivity();
    }

    /// Wakes every streaming worker blocked in `streamRead` (after teardown so
    /// they observe `closing` and exit). Safe lock order: streams_mu -> rx_mu.
    fn wakeReceivers(self: *Connection) void {
        self.streams_mu.lockUncancelable(self.io);
        var it = self.streams.valueIterator();
        while (it.next()) |stp| {
            const s = stp.*;
            s.rx_mu.lockUncancelable(self.io);
            s.rx_cond.broadcast(self.io);
            s.rx_mu.unlock(self.io);
        }
        self.streams_mu.unlock(self.io);
    }

    /// Waits for all in-flight workers/watchdogs to exit. On real teardown
    /// (`graceful == false`: EOF, read error, idle timeout, fatal GOAWAY/error),
    /// flips `closing` immediately so blocked workers abort; on graceful
    /// shutdown (`graceful == true`: peer GOAWAY(NO_ERROR) or Server.stop),
    /// leaves `closing` clear until `active_workers` reaches 0 so in-flight
    /// handlers can finish reading buffered bodies and writing responses.
    fn drainWorkers(self: *Connection, graceful: bool) void {
        if (!graceful) {
            self.closing.store(true, .release);
            self.wakeAllSenders(); // release any window-blocked workers
            self.wakeReceivers(); // release any rx-blocked streaming workers
        }
        self.workers_notify.store(true, .seq_cst);
        self.workers_mu.lockUncancelable(self.io);
        while (self.active_workers.load(.seq_cst) > 0) self.workers_cond.waitUncancelable(self.io, &self.workers_mu);
        self.workers_mu.unlock(self.io);
        self.closing.store(true, .release);
        // All tasks have exited (counter hit 0); block external cancellation
        // across `worker_group.await` so a cancelled `serveConn` task never
        // returns and pops stack-local `conn` while a worker's `Io.Group`
        // epilogue is still completing.
        {
            const prev_prot = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(prev_prot);
            self.worker_group.await(self.io) catch {};
        }
        self.joinAllFallbackThreads();
    }
};

fn readSliceThunk(r: *Io.Reader, buf: []u8) anyerror!void {
    return r.readSliceAll(buf);
}

fn readVecThunk(r: *Io.Reader, buf: []u8) anyerror!usize {
    return proto2.readSome(r, buf);
}

/// Transport-managed whole-slice deadline read for readers outside `std.Io`
/// cancellation (`ConnOptions.read_deadline`). Anchors one total deadline across
/// the full `buf` so 1-byte slowloris trickles cannot reset the timer, slices
/// waits by `poll_slice_ms` for cancellation/stop/drain checks, and tolerates
/// spurious `wake_read` interruptions.
fn readSliceTimedTransport(conn: *Connection, rd: ReadDeadline, r: *Io.Reader, buf: []u8, budget_ns: i96) !void {
    const slice_ns = rd.effectivePollSliceNs();
    const total_dl_ns: ?i96 = if (budget_ns > 0)
        Io.Timestamp.now(conn.io, .awake).nanoseconds + budget_ns
    else
        null;
    defer rd.setDeadlineNs(0);
    var got: usize = 0;
    while (got < buf.len) {
        try conn.io.checkCancel();
        if (conn.closing.load(.acquire)) return error.WriteFailed;
        var drain_dl_ns: ?i96 = null;
        if (!conn.draining and broadcastIfStopped(conn.srv)) {
            if (!conn.hasActiveWorkers()) return error.Stopped;
            conn.enterDraining();
            if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
        }
        if (conn.draining) {
            conn.workers_mu.lockUncancelable(conn.io);
            const done_now = conn.active_workers.load(.seq_cst) == 0;
            if (!done_now) drain_dl_ns = nextDrainDeadlineNsLocked(conn);
            conn.workers_mu.unlock(conn.io);
            if (done_now) return error.Drained;
        }

        const avail = r.buffered();
        if (avail.len > 0) {
            const take = @min(avail.len, buf.len - got);
            @memcpy(buf[got..][0..take], avail[0..take]);
            r.toss(take);
            got += take;
            continue;
        }

        var earliest_dl: ?i96 = total_dl_ns;
        if (drain_dl_ns) |ddl| {
            earliest_dl = if (earliest_dl) |edl| @min(edl, ddl) else ddl;
        }
        var wait_ns_opt: ?i96 = slice_ns;
        if (earliest_dl) |dl| {
            const rem_ns = dl - Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (rem_ns <= 0) return error.Timeout;
            wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem_ns) else rem_ns;
        }
        _ = rd.take_timeout(rd.ctx);
        if (wait_ns_opt) |wait_ns| {
            rd.setDeadlineNs(@intCast(@min(wait_ns, @as(i96, std.math.maxInt(u64)))));
        } else {
            rd.setDeadlineNs(0);
        }
        const n = proto2.readSome(r, buf[got..]) catch |err| {
            if (err == error.ReadFailed and rd.take_timeout(rd.ctx)) continue;
            return err;
        };
        got += n;
    }
}

const SliceWait = enum { stopped, drained, timeout, aborted, canceled };
const SliceReadOp = union(enum) { work: anyerror!void, wait: SliceWait, abort: bool };

fn sliceWaitThunk(conn: *Connection, slice_dl_ns: ?i96) SliceWait {
    while (true) {
        conn.io.checkCancel() catch return .canceled;
        if (conn.closing.load(.acquire)) return .aborted;
        if (!conn.draining and broadcastIfStopped(conn.srv)) {
            if (!conn.hasActiveWorkers()) return .stopped;
            conn.enterDraining();
            if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
        }
        if (conn.draining) {
            conn.workers_notify.store(true, .seq_cst);
            conn.workers_mu.lockUncancelable(conn.io);
            if (conn.active_workers.load(.seq_cst) == 0) {
                conn.workers_mu.unlock(conn.io);
                return .drained;
            }
            const drain_dl = nextDrainDeadlineNsLocked(conn);
            var earliest = slice_dl_ns;
            if (drain_dl) |ddl| {
                earliest = if (earliest) |edl| @min(edl, ddl) else ddl;
            }
            if (earliest) |dl| {
                const now = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (now >= dl) {
                    conn.workers_mu.unlock(conn.io);
                    return .timeout;
                }
                conn.drain_wake.reset();
                conn.workers_mu.unlock(conn.io);
                conn.drain_wake.waitTimeout(conn.io, .{
                    .duration = .{ .raw = .{ .nanoseconds = dl - now }, .clock = .awake },
                }) catch |err| switch (err) {
                    error.Timeout => continue,
                    error.Canceled => return .canceled,
                };
            } else {
                conn.drain_wake.reset();
                conn.workers_mu.unlock(conn.io);
                conn.drain_wake.wait(conn.io) catch return .canceled;
            }
            continue;
        }
        if (slice_dl_ns) |dl| {
            if (Io.Timestamp.now(conn.io, .awake).nanoseconds >= dl) return .timeout;
        }
        switch (waitStopSlice(conn.srv, conn, slice_dl_ns)) {
            .stopped => continue,
            .aborted => return .aborted,
            .canceled => return .canceled,
            .retry => continue,
        }
    }
}

/// Deadline-bounded readSliceAll; skips the timer when the bytes are already
/// buffered (the common case for a payload right after its frame header).
fn readSliceTimed(conn: *Connection, r: *Io.Reader, buf: []u8, ms: u64) !void {
    const budget_ns: i96 = if (ms > 0) @as(i96, ms) * std.time.ns_per_ms else 0;
    return readSliceTimedNs(conn, r, buf, budget_ns);
}

/// Nanosecond-precision deadline-bounded readSliceAll for tight multi-frame
/// sequences (e.g. CONTINUATION loops) so sub-millisecond remainders are never
/// rounded up across frames, while still honoring `Server.requestStop()`,
/// `conn.closing`, drain completion, and `drain_timeout_ms`.
fn readSliceTimedNs(conn: *Connection, r: *Io.Reader, buf: []u8, ns: i96) !void {
    if (r.bufferedLen() >= buf.len) return r.readSliceAll(buf);
    try conn.flushInlineBatch(true);
    if (conn.read_deadline) |rd| {
        return readSliceTimedTransport(conn, rd, r, buf, ns);
    }
    if (conn.closing.load(.acquire)) return error.WriteFailed;
    if (!conn.draining and broadcastIfStopped(conn.srv)) {
        if (!conn.hasActiveWorkers()) return error.Stopped;
        conn.enterDraining();
        if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
    }
    const slice_dl_ns: ?i96 = if (ns > 0)
        Io.Timestamp.now(conn.io, .awake).nanoseconds + ns
    else
        null;
    if (conn.draining) {
        conn.workers_mu.lockUncancelable(conn.io);
        const done_now = conn.active_workers.load(.seq_cst) == 0;
        const drain_dl = if (!done_now) nextDrainDeadlineNsLocked(conn) else null;
        conn.workers_mu.unlock(conn.io);
        if (done_now) return error.Drained;
        if (drain_dl) |ddl| {
            if (Io.Timestamp.now(conn.io, .awake).nanoseconds >= ddl) return error.Timeout;
        }
    }

    var sel_buf: [3]SliceReadOp = undefined;
    var sel = Io.Select(SliceReadOp).init(conn.io, &sel_buf);
    errdefer while (sel.cancel()) |_| {};

    const fallbackCheck = struct {
        fn check(c_ptr: *Connection, r_ptr: *Io.Reader, dst: []u8, dl_ns: ?i96) !void {
            if (c_ptr.closing.load(.acquire)) return error.WriteFailed;
            if (!c_ptr.draining and broadcastIfStopped(c_ptr.srv)) {
                if (!c_ptr.hasActiveWorkers()) return error.Stopped;
                c_ptr.enterDraining();
                if (c_ptr.goaway_last_id == null) sendGoaway(c_ptr, .no_error);
            }
            var drain_has_bound = false;
            if (c_ptr.draining) {
                c_ptr.workers_mu.lockUncancelable(c_ptr.io);
                const done = c_ptr.active_workers.load(.seq_cst) == 0;
                const ddl = if (!done) nextDrainDeadlineNsLocked(c_ptr) else null;
                c_ptr.workers_mu.unlock(c_ptr.io);
                if (done) return error.Drained;
                if (ddl) |d| if (Io.Timestamp.now(c_ptr.io, .awake).nanoseconds >= d) return error.Timeout;
                drain_has_bound = ddl != null or c_ptr.srv.config.drain_timeout_ms > 0 or peerWaitBoundMs(c_ptr.srv.config) > 0;
            }
            if (dl_ns) |d| if (Io.Timestamp.now(c_ptr.io, .awake).nanoseconds >= d) return error.Timeout;
            if (dl_ns != null or drain_has_bound or !proto2.isThreadedIo(c_ptr.io)) {
                return error.ConcurrencyUnavailable;
            }
            return r_ptr.readSliceAll(dst);
        }
    }.check;

    sel.concurrent(.wait, sliceWaitThunk, .{ conn, slice_dl_ns }) catch {
        return fallbackCheck(conn, r, buf, slice_dl_ns);
    };
    sel.concurrent(.abort, waitConnClose, .{conn}) catch {
        var wait_opt: ?SliceWait = null;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .work, .abort => {},
        };
        if (wait_opt) |w| switch (w) {
            .stopped => return error.Stopped,
            .drained => return error.Drained,
            .timeout => return error.Timeout,
            .aborted => return error.WriteFailed,
            .canceled => {},
        };
        return fallbackCheck(conn, r, buf, slice_dl_ns);
    };
    sel.concurrent(.work, readSliceThunk, .{ r, buf }) catch {
        var wait_opt: ?SliceWait = null;
        var aborted_fb = false;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .abort => |a| if (a) {
                aborted_fb = true;
            },
            .work => {},
        };
        if (aborted_fb or conn.closing.load(.acquire)) return error.WriteFailed;
        if (wait_opt) |w| switch (w) {
            .stopped => return error.Stopped,
            .drained => return error.Drained,
            .timeout => return error.Timeout,
            .aborted => return error.WriteFailed,
            .canceled => {},
        };
        return fallbackCheck(conn, r, buf, slice_dl_ns);
    };

    const first = try sel.await();
    var work_ok = switch (first) {
        .work => |res| if (res) |_| true else |_| false,
        .wait, .abort => false,
    };
    var work_err: ?anyerror = switch (first) {
        .work => |res| if (res) |_| null else |e| e,
        .wait, .abort => null,
    };
    var wait_res: ?SliceWait = switch (first) {
        .wait => |w| w,
        .work, .abort => null,
    };
    var aborted = switch (first) {
        .abort => |a| a,
        .work, .wait => false,
    };
    while (sel.cancel()) |leftover| switch (leftover) {
        .work => |res| if (res) |_| {
            work_ok = true;
        } else |e| {
            if (work_err == null) work_err = e;
        },
        .wait => |w| {
            wait_res = w;
        },
        .abort => |a| if (a) {
            aborted = true;
        },
    };
    if (work_ok) return;
    if (aborted or conn.closing.load(.acquire)) return error.WriteFailed;
    if (first == .work) return work_err orelse error.Canceled;
    if (work_err) |e| if (e == error.EndOfStream) return error.EndOfStream;
    if (wait_res) |w| switch (w) {
        .stopped => return error.Stopped,
        .drained => return error.Drained,
        .timeout => return error.Timeout,
        .aborted => return error.WriteFailed,
        .canceled => {},
    };
    return work_err orelse error.Canceled;
}

const IdleWait = enum { stopped, timeout, aborted, canceled };
const IdleReadOp = union(enum) { work: anyerror!usize, wait: IdleWait, abort: bool };
const IdleHeaderResult = enum { frame, stopped };

fn waitConnClose(conn: *Connection) bool {
    conn.close_event.wait(conn.io) catch return false;
    return true;
}

/// Coarse interval at which the single elected leader connection checks
/// async-signal-safe `Server.stop` when callers only `store(true)` without
/// calling `requestStop()`. The remaining `N - 1` idle connections sleep with
/// zero periodic wakeups until `idle_timeout_ms`, `requestStop()`, or handoff.
const stop_poll_ns: i96 = 200 * std.time.ns_per_ms;

fn broadcastIfStopped(srv: *Server) bool {
    if (srv.stop.load(.acquire) or srv.stop_event.isSet()) {
        srv.requestStop();
        return true;
    }
    return false;
}

fn forwardStopLeaderIfVacant(srv: *Server) void {
    if (broadcastIfStopped(srv)) return;
    if (srv.stop_poller.load(.acquire) == 0) {
        _ = srv.stop_wake.fetchAdd(1, .release);
        srv.io.futexWake(u32, &srv.stop_wake.raw, 1);
        _ = broadcastIfStopped(srv);
    }
}

const keepalive_ping_payload: [8]u8 = .{ 'z', 'h', '2', '-', 'k', 'a', 0, 1 };

inline fn clampAwakeNs64(ns: i96) i64 {
    return @intCast(std.math.clamp(ns, 0, std.math.maxInt(i64)));
}

const StopSliceResult = enum { stopped, aborted, retry, canceled };

/// Sleeps until `earliest_dl`, `Server.requestStop()`, bare `Server.stop`
/// (polled by a single elected leader across all pre-preface and idle
/// connections on `Server`), or `conn_opt.closing`. Keeps `N - 1` waiting
/// connections at zero periodic 200ms wakeups.
fn waitStopSlice(srv: *Server, conn_opt: ?*const Connection, earliest_dl: ?i96) StopSliceResult {
    // Sample `stop_wake` BEFORE attempting to claim the single-poller token
    // so a leader stepping down right after `cmpxchgStrong` fails cannot miss us.
    const wake_seq = srv.stop_wake.load(.acquire);

    if (srv.stop_poller.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        defer {
            srv.stop_poller.store(0, .release);
            forwardStopLeaderIfVacant(srv);
        }
        while (true) {
            if (broadcastIfStopped(srv)) return .stopped;
            if (conn_opt) |conn| if (conn.closing.load(.acquire)) return .aborted;
            var wait_ns: i96 = stop_poll_ns;
            if (earliest_dl) |dl| {
                const now = Io.Timestamp.now(srv.io, .awake).nanoseconds;
                if (now >= dl) return .retry;
                wait_ns = @min(wait_ns, dl - now);
            }
            srv.stop_event.waitTimeout(srv.io, .{
                .duration = .{ .raw = .{ .nanoseconds = wait_ns }, .clock = .awake },
            }) catch |err| switch (err) {
                error.Timeout => continue,
                error.Canceled => return .canceled,
            };
            srv.requestStop();
            return .stopped;
        }
    }

    // Follower path (`N - 1` waiting connections): zero 200ms polling!
    if (broadcastIfStopped(srv)) return .stopped;
    if (conn_opt) |conn| if (conn.closing.load(.acquire)) return .aborted;
    const timeout: Io.Timeout = if (earliest_dl) |dl| .{
        .deadline = .{ .raw = .{ .nanoseconds = dl }, .clock = .awake },
    } else .none;
    srv.io.futexWaitTimeout(u32, &srv.stop_wake.raw, wake_seq, timeout) catch |err| switch (err) {
        error.Canceled => {
            forwardStopLeaderIfVacant(srv);
            return .canceled;
        },
    };
    return .retry;
}

const IdleStep = union(enum) {
    wait: struct { deadline_ns: ?i96, now_ns: i96 },
    timeout,
    aborted,
    canceled,
};

/// Shared idle-timeout and active keepalive `PING` state machine used by both
/// the `std.Io.Select` path (`idleWaitThunk`) and the transport-managed
/// `ReadDeadline` path (`readIdleHeaderTransport`).
const IdleMonitor = struct {
    start_ns: i96,
    idle_ns: ?i96,
    ka_time_ns: ?i96,
    ka_timeout_ns: i96,

    fn init(conn: *const Connection, idle_timeout_ms: u64, allow_keepalive: bool) IdleMonitor {
        const cfg = conn.srv.config;
        const ka_to_ms: u64 = if (cfg.keepalive_timeout_ms > 0)
            cfg.keepalive_timeout_ms
        else if (cfg.keepalive_time_ms > 0)
            @min(cfg.keepalive_time_ms, 20_000)
        else
            20_000;
        const start_ns: i96 = if (idle_timeout_ms > 0 and conn.last_activity_ns.load(.acquire) == 0)
            Io.Timestamp.now(conn.io, .awake).nanoseconds
        else
            0;
        return .{
            .start_ns = start_ns,
            .idle_ns = if (idle_timeout_ms > 0) @as(i96, idle_timeout_ms) * std.time.ns_per_ms else null,
            .ka_time_ns = if (allow_keepalive and cfg.keepalive_time_ms > 0)
                @as(i96, cfg.keepalive_time_ms) * std.time.ns_per_ms
            else
                null,
            .ka_timeout_ns = @as(i96, ka_to_ms) * std.time.ns_per_ms,
        };
    }

    fn step(self: *const IdleMonitor, conn: *Connection, active_recheck_ns: i96) IdleStep {
        if (self.idle_ns == null and self.ka_time_ns == null) {
            return .{ .wait = .{ .deadline_ns = null, .now_ns = 0 } };
        }
        const now0 = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        var cur_now = now0;
        var deadline_ns: ?i96 = if (self.idle_ns) |ins| blk: {
            const act_raw = conn.last_activity_ns.load(.acquire);
            const anchor_ns: i96 = if (act_raw > 0) @as(i96, act_raw) else self.start_ns;
            break :blk anchor_ns + ins;
        } else null;
        if (deadline_ns) |dl| {
            if (now0 >= dl) {
                if (conn.hasActiveNonPeerBlockedWork()) {
                    deadline_ns = now0 + @min(self.idle_ns.?, active_recheck_ns);
                } else {
                    return .timeout;
                }
            }
        }

        var next_ka_ns: ?i96 = null;
        if (self.ka_time_ns) |kt| {
            if (conn.ka_ping_outstanding.load(.acquire)) {
                const ping_dl = @as(i96, conn.ka_ping_sent_ns.load(.acquire)) + self.ka_timeout_ns;
                if (now0 >= ping_dl) return .timeout;
                next_ka_ns = ping_dl;
            } else {
                const probe_dl = @as(i96, conn.last_rx_ns.load(.acquire)) + kt;
                if (now0 >= probe_dl) {
                    conn.io.checkCancel() catch return .canceled;
                    conn.ka_ping_sent_ns.store(clampAwakeNs64(now0), .release);
                    conn.ka_ping_outstanding.store(true, .release);
                    _ = conn.unacked_ka_pings.fetchAdd(1, .acq_rel);
                    conn.cw.frame(.ping, 0, 0, &keepalive_ping_payload) catch return .aborted;
                    const sent_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                    cur_now = sent_ns;
                    conn.ka_ping_sent_ns.store(clampAwakeNs64(sent_ns), .release);
                    next_ka_ns = sent_ns + self.ka_timeout_ns;
                } else {
                    next_ka_ns = probe_dl;
                }
            }
        }

        const earliest_dl: ?i96 = if (deadline_ns) |dl|
            (if (next_ka_ns) |ka| @min(dl, ka) else dl)
        else
            next_ka_ns;
        return .{ .wait = .{ .deadline_ns = earliest_dl, .now_ns = cur_now } };
    }
};

fn idleWaitThunk(conn: *Connection, idle_timeout_ms: u64, allow_keepalive: bool) IdleWait {
    const srv = conn.srv;
    const mon = IdleMonitor.init(conn, idle_timeout_ms, allow_keepalive);

    while (true) {
        if (broadcastIfStopped(srv)) return .stopped;
        if (conn.closing.load(.acquire)) return .aborted;

        const earliest_dl = switch (mon.step(conn, stop_poll_ns)) {
            .wait => |w| w.deadline_ns,
            .timeout => {
                forwardStopLeaderIfVacant(srv);
                return .timeout;
            },
            .aborted => {
                forwardStopLeaderIfVacant(srv);
                return .aborted;
            },
            .canceled => {
                forwardStopLeaderIfVacant(srv);
                return .canceled;
            },
        };

        switch (waitStopSlice(srv, conn, earliest_dl)) {
            .stopped => return .stopped,
            .aborted => return .aborted,
            .canceled => return .canceled,
            .retry => continue,
        }
    }
}

fn readIdleHeaderTransport(
    conn: *Connection,
    rd: ReadDeadline,
    r: *Io.Reader,
    hb: *[9]u8,
    timeout_ms: u64,
    allow_keepalive: bool,
) !IdleHeaderResult {
    const srv = conn.srv;
    const slice_ns = rd.effectivePollSliceNs();
    const head_ns: ?i96 = if (srv.config.head_timeout_ms > 0)
        @as(i96, srv.config.head_timeout_ms) * std.time.ns_per_ms
    else
        null;
    const mon = IdleMonitor.init(conn, timeout_ms, allow_keepalive);

    var got: usize = 0;
    var partial_dl_ns: ?i96 = null;

    defer rd.setDeadlineNs(0);
    while (got < hb.len) {
        try conn.io.checkCancel();
        if (conn.closing.load(.acquire)) return error.WriteFailed;
        var drain_dl_ns: ?i96 = null;
        if (got == 0) {
            if (broadcastIfStopped(srv)) return .stopped;
        } else {
            if (!conn.draining and broadcastIfStopped(srv)) {
                if (!conn.hasActiveWorkers()) return .stopped;
                conn.enterDraining();
                if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
            }
            if (conn.draining) {
                conn.workers_mu.lockUncancelable(conn.io);
                const done_now = conn.active_workers.load(.seq_cst) == 0;
                if (!done_now) drain_dl_ns = nextDrainDeadlineNsLocked(conn);
                conn.workers_mu.unlock(conn.io);
                if (done_now) return .stopped;
            }
        }

        const avail = r.buffered();
        if (avail.len > 0) {
            const take = @min(avail.len, hb.len - got);
            @memcpy(hb[got..][0..take], avail[0..take]);
            r.toss(take);
            got += take;
            if (got < hb.len and partial_dl_ns == null) {
                if (head_ns) |h| {
                    partial_dl_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds + h;
                }
            }
            continue;
        }

        var step_now_ns: ?i96 = null;
        var earliest_dl: ?i96 = if (got == 0) switch (mon.step(conn, slice_ns orelse stop_poll_ns)) {
            .wait => |w| blk: {
                if (w.deadline_ns != null) step_now_ns = w.now_ns;
                break :blk w.deadline_ns;
            },
            .timeout => return error.Timeout,
            .aborted => return error.WriteFailed,
            .canceled => return error.Canceled,
        } else partial_dl_ns;
        if (got > 0) {
            if (drain_dl_ns) |ddl| {
                earliest_dl = if (earliest_dl) |edl| @min(edl, ddl) else ddl;
            }
        }

        var wait_ns_opt: ?i96 = slice_ns;
        if (earliest_dl) |dl| {
            const now_ns = step_now_ns orelse Io.Timestamp.now(conn.io, .awake).nanoseconds;
            const rem = dl - now_ns;
            if (rem <= 0) {
                if (got == 0) continue;
                return error.Timeout;
            }
            wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem) else rem;
        }

        _ = rd.take_timeout(rd.ctx);
        if (wait_ns_opt) |wait_ns| {
            rd.setDeadlineNs(@intCast(@min(wait_ns, @as(i96, std.math.maxInt(u64)))));
        } else {
            rd.setDeadlineNs(0);
        }
        const n = proto2.readSome(r, hb[got..]) catch |err| {
            if (err == error.ReadFailed and rd.take_timeout(rd.ctx)) continue;
            return err;
        };
        got += n;
        if (got < hb.len and partial_dl_ns == null) {
            if (head_ns) |h| {
                partial_dl_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds + h;
            }
        }
    }
    return .frame;
}

/// Reads the next 9-byte frame header while idle, racing `Server.stop_event`
/// (with optional `idle_timeout_ms` and O(1) leader-elected `Server.stop` checks)
/// so both `Server.requestStop()` and bare signal-safe `Server.stop.store(true)`
/// wake idle connections promptly instead of waiting for `idle_timeout_ms` (#42).
/// Preserves partial header bytes via `readVec` so an in-flight header is never
/// silently truncated across a stop wakeup.
fn readIdleHeader(conn: *Connection, r: *Io.Reader, hb: *[9]u8, timeout_ms: u64, allow_keepalive: bool) !IdleHeaderResult {
    if (broadcastIfStopped(conn.srv)) return .stopped;
    if (conn.closing.load(.acquire)) return error.WriteFailed;
    const buffered = r.buffered();
    if (buffered.len >= hb.len) {
        try r.readSliceAll(hb);
        return .frame;
    }
    try conn.flushInlineBatch(true);
    if (conn.read_deadline) |rd| {
        return readIdleHeaderTransport(conn, rd, r, hb, timeout_ms, allow_keepalive);
    }
    if (buffered.len > 0) {
        const got = buffered.len;
        @memcpy(hb[0..got], buffered);
        r.toss(got);
        try readSliceTimed(conn, r, hb[got..], conn.srv.config.head_timeout_ms);
        return .frame;
    }

    const can_fallback_sync = timeout_ms == 0 and
        conn.srv.config.head_timeout_ms == 0 and
        !(allow_keepalive and conn.srv.config.keepalive_time_ms > 0) and
        proto2.isThreadedIo(conn.io);

    var buf: [3]IdleReadOp = undefined;
    var sel = Io.Select(IdleReadOp).init(conn.io, &buf);
    errdefer while (sel.cancel()) |_| {};
    // Spawn stop/timeout and per-connection abort watchers BEFORE `.work` so
    // `.work` is never cancelled mid-flight if concurrency is exhausted and a
    // follower connection never runs without `.abort` write-failure wakeup.
    sel.concurrent(.wait, idleWaitThunk, .{ conn, timeout_ms, allow_keepalive }) catch |err| {
        if (conn.closing.load(.acquire)) return error.WriteFailed;
        if (broadcastIfStopped(conn.srv)) return .stopped;
        if (!can_fallback_sync) return err;
        try r.readSliceAll(hb);
        return .frame;
    };
    sel.concurrent(.abort, waitConnClose, .{conn}) catch |err| {
        var wait_opt: ?IdleWait = null;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .work, .abort => {},
        };
        if (conn.closing.load(.acquire)) return error.WriteFailed;
        if (wait_opt) |w| switch (w) {
            .stopped => return .stopped,
            .timeout => return error.Timeout,
            .aborted => return error.WriteFailed,
            .canceled => {},
        };
        if (!can_fallback_sync) return err;
        try r.readSliceAll(hb);
        return .frame;
    };
    sel.concurrent(.work, readVecThunk, .{ r, hb[0..] }) catch |err| {
        var wait_opt: ?IdleWait = null;
        var abort_hit = false;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .abort => |a| if (a) {
                abort_hit = true;
            },
            .work => {},
        };
        if (abort_hit or conn.closing.load(.acquire)) return error.WriteFailed;
        if (wait_opt) |w| switch (w) {
            .stopped => return .stopped,
            .timeout => return error.Timeout,
            .aborted => return error.WriteFailed,
            .canceled => {},
        };
        if (!can_fallback_sync) return err;
        try r.readSliceAll(hb);
        return .frame;
    };
    const first = try sel.await();
    var got_n: ?usize = switch (first) {
        .work => |res| if (res) |n| n else |_| null,
        .wait, .abort => null,
    };
    var work_err: ?anyerror = switch (first) {
        .work => |res| if (res) |_| null else |e| e,
        .wait, .abort => null,
    };
    var wait_res: ?IdleWait = switch (first) {
        .wait => |w| w,
        .work, .abort => null,
    };
    var aborted = switch (first) {
        .abort => |a| a,
        .work, .wait => false,
    };
    while (sel.cancel()) |leftover| switch (leftover) {
        .work => |res| if (res) |n| {
            got_n = n;
        } else |e| {
            if (work_err == null) work_err = e;
        },
        .wait => |w| {
            wait_res = w;
        },
        .abort => |a| if (a) {
            aborted = true;
        },
    };
    if (got_n) |n| {
        if (n == 0) return error.EndOfStream;
        if (n < hb.len) try readSliceTimed(conn, r, hb[n..], conn.srv.config.head_timeout_ms);
        return .frame;
    }
    // `Io.Reader.readVec` wraps cancellation as `error.ReadFailed`, so treat
    // `work_err` as a real transport error only when `.work` won `await()` or
    // explicitly returned `EndOfStream` (never caused by cancellation).
    if (first == .work) return work_err orelse error.Canceled;
    if (work_err) |e| if (e == error.EndOfStream) return error.EndOfStream;
    if (aborted) return error.WriteFailed;
    if (wait_res) |w| switch (w) {
        .stopped => return .stopped,
        .timeout => return error.Timeout,
        .aborted => return error.WriteFailed,
        .canceled => {},
    };
    return work_err orelse error.Canceled;
}

const DrainWait = enum { drained, aborted, canceled };
const DrainOp = union(enum) { work: anyerror!void, wait: DrainWait, timeout: bool };

fn waitWorkersDrained(conn: *Connection) DrainWait {
    conn.workers_notify.store(true, .seq_cst);
    conn.workers_mu.lockUncancelable(conn.io);
    defer conn.workers_mu.unlock(conn.io);
    while (conn.active_workers.load(.seq_cst) > 0 and !conn.closing.load(.acquire)) {
        conn.workers_cond.wait(conn.io, &conn.workers_mu) catch return .canceled;
    }
    if (conn.closing.load(.acquire)) return .aborted;
    return .drained;
}

fn peerWaitBoundMs(cfg: Config) u64 {
    if (cfg.head_timeout_ms > 0 and cfg.idle_timeout_ms > 0) return @min(cfg.head_timeout_ms, cfg.idle_timeout_ms);
    return if (cfg.head_timeout_ms > 0) cfg.head_timeout_ms else cfg.idle_timeout_ms;
}

const max_peer_wait_progress_multiplier: i96 = 4;

/// Caller holds `conn.workers_mu`. Returns the earliest anchored deadline (ns,
/// `.awake`) at which the drain read loop must stop and flip `closing`, or null
/// when no deadline is currently active.
fn nextDrainDeadlineNsLocked(conn: *const Connection) ?i96 {
    const cfg = conn.srv.config;
    var earliest: ?i96 = null;
    if (cfg.drain_timeout_ms > 0) {
        if (conn.drain_started_ns) |ds| {
            earliest = ds + @as(i96, cfg.drain_timeout_ms) * std.time.ns_per_ms;
        }
    }
    if (conn.peer_waiters > 0) {
        const peer_ms = peerWaitBoundMs(cfg);
        if (peer_ms > 0) {
            const peer_ns: i96 = @as(i96, peer_ms) * std.time.ns_per_ms;
            const since = conn.peer_wait_since_ns.?;
            const anchor = if (conn.drain_started_ns) |ds| @max(since, ds) else since;
            const prog: i96 = @intCast(conn.last_stream_progress_ns.load(.acquire));
            const base = @max(anchor, prog);
            const dl = @min(base + peer_ns, anchor + peer_ns * max_peer_wait_progress_multiplier);
            earliest = if (earliest) |e| @min(e, dl) else dl;
        }
    }
    return earliest;
}

fn drainTimerThunk(conn: *Connection) bool {
    conn.workers_notify.store(true, .seq_cst);
    conn.workers_mu.lockUncancelable(conn.io);
    while (conn.active_workers.load(.seq_cst) > 0 and !conn.closing.load(.acquire)) {
        const dl = nextDrainDeadlineNsLocked(conn) orelse {
            conn.workers_cond.wait(conn.io, &conn.workers_mu) catch {
                conn.workers_mu.unlock(conn.io);
                return false;
            };
            continue;
        };
        const now = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (now >= dl) {
            conn.workers_mu.unlock(conn.io);
            return true;
        }
        const rem_ns = dl - now;
        // `drainTimerThunk` is the sole waiter on `drain_wake`, and every producer
        // signals `drain_wake.set()` while holding `workers_mu`. Resetting under
        // `workers_mu` guarantees a newly armed/tightened peer-wait deadline or
        // `active_workers == 0` / `closing` wakes `waitTimeout` promptly without lost wakeups.
        conn.drain_wake.reset();
        conn.workers_mu.unlock(conn.io);
        conn.drain_wake.waitTimeout(conn.io, .{
            .duration = .{ .raw = .{ .nanoseconds = rem_ns }, .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => return false,
        };
        conn.workers_mu.lockUncancelable(conn.io);
    }
    conn.workers_mu.unlock(conn.io);
    return false;
}

fn readDrainHeaderTransport(conn: *Connection, rd: ReadDeadline, r: *Io.Reader, hb: *[9]u8) !bool {
    const slice_ns = rd.effectivePollSliceNs();
    const head_ns: ?i96 = if (conn.srv.config.head_timeout_ms > 0)
        @as(i96, conn.srv.config.head_timeout_ms) * std.time.ns_per_ms
    else
        null;

    var got: usize = 0;
    var partial_dl_ns: ?i96 = null;

    defer rd.setDeadlineNs(0);
    while (got < hb.len) {
        try conn.io.checkCancel();
        if (conn.closing.load(.acquire)) return error.WriteFailed;
        conn.workers_mu.lockUncancelable(conn.io);
        const done_now = conn.active_workers.load(.seq_cst) == 0;
        const drain_dl = if (!done_now) nextDrainDeadlineNsLocked(conn) else null;
        conn.workers_mu.unlock(conn.io);
        if (done_now) return false;

        const avail = r.buffered();
        if (avail.len > 0) {
            const take = @min(avail.len, hb.len - got);
            @memcpy(hb[got..][0..take], avail[0..take]);
            r.toss(take);
            got += take;
            if (got < hb.len and partial_dl_ns == null) {
                if (head_ns) |h| {
                    partial_dl_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds + h;
                }
            }
            continue;
        }

        var earliest_dl: ?i96 = drain_dl;
        if (partial_dl_ns) |pdl| {
            earliest_dl = if (earliest_dl) |edl| @min(edl, pdl) else pdl;
        }
        var wait_ns_opt: ?i96 = slice_ns;
        if (earliest_dl) |dl| {
            const rem = dl - Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (rem <= 0) return error.Timeout;
            wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem) else rem;
        }

        _ = rd.take_timeout(rd.ctx);
        if (wait_ns_opt) |wait_ns| {
            rd.setDeadlineNs(@intCast(@min(wait_ns, @as(i96, std.math.maxInt(u64)))));
        } else {
            rd.setDeadlineNs(0);
        }
        const n = proto2.readSome(r, hb[got..]) catch |err| {
            if (err == error.ReadFailed and rd.take_timeout(rd.ctx)) continue;
            return err;
        };
        got += n;
        if (got < hb.len and partial_dl_ns == null) {
            if (head_ns) |h| {
                partial_dl_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds + h;
            }
        }
    }
    return true;
}

/// While draining, reads the next frame header so in-flight streams can still
/// receive DATA/trailers/WINDOW_UPDATE/RST_STREAM, while exiting promptly the
/// moment `active_workers` reaches 0 or `conn.closing` flips (write failure).
/// Deadlines are anchored on `Connection` (`drain_started_ns` for
/// `drain_timeout_ms`, and `peer_wait_since_ns` when `peer_waiters` rises
/// above 0) rather than per-frame, so housekeeping traffic like keepalive
/// PINGs cannot extend a stalled drain indefinitely.
///
/// Returns `true` when `hb` holds a frame header, `false` when all workers have
/// drained, or an error on EOF / read error / write abort / drain deadline expiry.
fn readDrainHeader(conn: *Connection, r: *Io.Reader, hb: *[9]u8) !bool {
    if (r.bufferedLen() < hb.len) try conn.flushInlineBatch(true);
    if (conn.closing.load(.acquire)) return error.WriteFailed;
    conn.workers_mu.lockUncancelable(conn.io);
    const done_now = conn.active_workers.load(.seq_cst) == 0;
    const expired_now = if (!done_now) blk: {
        if (nextDrainDeadlineNsLocked(conn)) |dl| {
            break :blk Io.Timestamp.now(conn.io, .awake).nanoseconds >= dl;
        }
        break :blk false;
    } else false;
    conn.workers_mu.unlock(conn.io);
    if (done_now) return false;
    if (expired_now) return error.Timeout;

    if (r.bufferedLen() >= hb.len) {
        try r.readSliceAll(hb);
        return true;
    }
    try conn.flushInlineBatch(true);
    if (conn.read_deadline) |rd| {
        return readDrainHeaderTransport(conn, rd, r, hb);
    }

    const recheckFallback = struct {
        fn check(c_ptr: *Connection) !?bool {
            if (c_ptr.closing.load(.acquire)) return error.WriteFailed;
            c_ptr.workers_mu.lockUncancelable(c_ptr.io);
            const done = c_ptr.active_workers.load(.seq_cst) == 0;
            const expired = if (!done) blk: {
                if (nextDrainDeadlineNsLocked(c_ptr)) |dl| {
                    break :blk Io.Timestamp.now(c_ptr.io, .awake).nanoseconds >= dl;
                }
                break :blk false;
            } else false;
            c_ptr.workers_mu.unlock(c_ptr.io);
            if (done) return false;
            if (expired) return error.Timeout;
            return null;
        }
    }.check;

    const drainConcurrencyFallback = struct {
        fn run(c_ptr: *Connection, r_ptr: *Io.Reader, hdr_buf: *[9]u8) !bool {
            if (!proto2.isThreadedIo(c_ptr.io)) return error.ConcurrencyUnavailable;
            c_ptr.workers_notify.store(true, .seq_cst);
            c_ptr.workers_mu.lockUncancelable(c_ptr.io);
            while (c_ptr.active_workers.load(.seq_cst) > 0 and c_ptr.peer_waiters == 0 and !c_ptr.closing.load(.acquire)) {
                const now = Io.Timestamp.now(c_ptr.io, .awake).nanoseconds;
                var wait_ns: i96 = 20 * std.time.ns_per_ms;
                if (nextDrainDeadlineNsLocked(c_ptr)) |dl| {
                    if (now >= dl) {
                        c_ptr.workers_mu.unlock(c_ptr.io);
                        return error.Timeout;
                    }
                    wait_ns = @min(wait_ns, dl - now);
                }
                c_ptr.drain_wake.reset();
                c_ptr.workers_mu.unlock(c_ptr.io);
                c_ptr.drain_wake.waitTimeout(c_ptr.io, .{
                    .duration = .{ .raw = .{ .nanoseconds = wait_ns }, .clock = .awake },
                }) catch {};
                c_ptr.workers_mu.lockUncancelable(c_ptr.io);
            }
            const closed_now = c_ptr.closing.load(.acquire);
            const done = c_ptr.active_workers.load(.seq_cst) == 0;
            const has_bound = if (!closed_now and !done)
                (nextDrainDeadlineNsLocked(c_ptr) != null or
                    c_ptr.srv.config.drain_timeout_ms > 0 or
                    peerWaitBoundMs(c_ptr.srv.config) > 0)
            else
                false;
            c_ptr.workers_mu.unlock(c_ptr.io);
            if (closed_now) return error.WriteFailed;
            if (done) return false;
            if (has_bound) return error.ConcurrencyUnavailable;
            try r_ptr.readSliceAll(hdr_buf);
            return true;
        }
    }.run;

    var buf: [3]DrainOp = undefined;
    var sel = Io.Select(DrainOp).init(conn.io, &buf);
    errdefer while (sel.cancel()) |_| {};
    // Spawn drain/abort and deadline watchers BEFORE `.work` so `.work` is
    // never started without its timeout/abort guards if concurrency slots exhaust.
    sel.concurrent(.wait, waitWorkersDrained, .{conn}) catch {
        if (try recheckFallback(conn)) |res| return res;
        return drainConcurrencyFallback(conn, r, hb);
    };
    sel.concurrent(.timeout, drainTimerThunk, .{conn}) catch {
        var wait_opt: ?DrainWait = null;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .work, .timeout => {},
        };
        if (conn.closing.load(.acquire) or wait_opt == .aborted) return error.WriteFailed;
        if (wait_opt == .drained) return false;
        if (try recheckFallback(conn)) |res| return res;
        return drainConcurrencyFallback(conn, r, hb);
    };
    sel.concurrent(.work, readSliceThunk, .{ r, hb }) catch {
        var wait_opt: ?DrainWait = null;
        var timed_out_fb = false;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .timeout => |t| if (t) {
                timed_out_fb = true;
            },
            .work => {},
        };
        if (conn.closing.load(.acquire) or wait_opt == .aborted) return error.WriteFailed;
        if (wait_opt == .drained) return false;
        if (timed_out_fb) return error.Timeout;
        if (try recheckFallback(conn)) |res| return res;
        return drainConcurrencyFallback(conn, r, hb);
    };
    const first = try sel.await();
    var work_ok = switch (first) {
        .work => |res| if (res) |_| true else |_| false,
        .wait, .timeout => false,
    };
    var work_err: ?anyerror = switch (first) {
        .work => |res| if (res) |_| null else |e| e,
        .wait, .timeout => null,
    };
    var drained = switch (first) {
        .wait => |w| w == .drained,
        .work, .timeout => false,
    };
    var aborted = switch (first) {
        .wait => |w| w == .aborted,
        .work, .timeout => false,
    };
    var timed_out = switch (first) {
        .timeout => |t| t,
        .work, .wait => false,
    };
    while (sel.cancel()) |leftover| switch (leftover) {
        .work => |res| if (res) |_| {
            work_ok = true;
        } else |e| {
            if (work_err == null) work_err = e;
        },
        .wait => |w| switch (w) {
            .drained => drained = true,
            .aborted => aborted = true,
            .canceled => {},
        },
        .timeout => |t| if (t) {
            timed_out = true;
        },
    };
    // Abort immediately if the write side broke; otherwise prefer a completed
    // header read over clean drain so the 9 bytes already consumed into `hb`
    // (e.g. a fatal GOAWAY) are parsed rather than discarded.
    if (aborted or conn.closing.load(.acquire)) return error.WriteFailed;
    if (work_ok) return true;
    if (drained) return false;
    if (timed_out) return error.Timeout;
    return work_err orelse error.Canceled;
}

const PrefaceWait = enum { stopped, timeout, canceled };
const PrefaceOp = union(enum) { work: anyerror!void, wait: PrefaceWait };

fn prefaceWaitThunk(srv: *Server) PrefaceWait {
    const start_ns = Io.Timestamp.now(srv.io, .awake).nanoseconds;
    const deadline_ns: ?i96 = if (srv.config.head_timeout_ms > 0)
        start_ns + @as(i96, srv.config.head_timeout_ms) * std.time.ns_per_ms
    else
        null;
    while (true) {
        if (broadcastIfStopped(srv)) return .stopped;
        if (deadline_ns) |dl| {
            if (Io.Timestamp.now(srv.io, .awake).nanoseconds >= dl) {
                forwardStopLeaderIfVacant(srv);
                return .timeout;
            }
        }
        switch (waitStopSlice(srv, null, deadline_ns)) {
            .stopped => return .stopped,
            .aborted => unreachable,
            .canceled => return .canceled,
            .retry => continue,
        }
    }
}

fn readPrefaceTransport(srv: *Server, rd: ReadDeadline, r: *Io.Reader, pf: *[preface.len]u8) !void {
    const slice_ns = rd.effectivePollSliceNs();
    const total_dl_ns: ?i96 = if (srv.config.head_timeout_ms > 0)
        Io.Timestamp.now(srv.io, .awake).nanoseconds + @as(i96, srv.config.head_timeout_ms) * std.time.ns_per_ms
    else
        null;
    defer rd.setDeadlineNs(0);
    var got: usize = 0;
    while (got < pf.len) {
        try srv.io.checkCancel();
        if (broadcastIfStopped(srv)) return error.Stopped;
        const avail = r.buffered();
        if (avail.len > 0) {
            const take = @min(avail.len, pf.len - got);
            @memcpy(pf[got..][0..take], avail[0..take]);
            r.toss(take);
            got += take;
            continue;
        }
        var wait_ns_opt: ?i96 = slice_ns;
        if (total_dl_ns) |dl| {
            const rem = dl - Io.Timestamp.now(srv.io, .awake).nanoseconds;
            if (rem <= 0) return error.Timeout;
            wait_ns_opt = if (wait_ns_opt) |w| @min(w, rem) else rem;
        }
        _ = rd.take_timeout(rd.ctx);
        if (wait_ns_opt) |wait_ns| {
            rd.setDeadlineNs(@intCast(@min(wait_ns, @as(i96, std.math.maxInt(u64)))));
        } else {
            rd.setDeadlineNs(0);
        }
        const n = proto2.readSome(r, pf[got..]) catch |err| {
            if (err == error.ReadFailed and rd.take_timeout(rd.ctx)) continue;
            return err;
        };
        got += n;
    }
}

/// Reads the 24-byte HTTP/2 client connection preface bounded by `head_timeout_ms`
/// while waking promptly on `Server.requestStop()` / `Server.stop`.
fn readPreface(srv: *Server, read_deadline: ?ReadDeadline, r: *Io.Reader, pf: *[preface.len]u8) !void {
    if (broadcastIfStopped(srv)) return error.Stopped;
    if (r.bufferedLen() >= pf.len) return r.readSliceAll(pf);
    if (read_deadline) |rd| {
        return readPrefaceTransport(srv, rd, r, pf);
    }
    var buf: [2]PrefaceOp = undefined;
    var sel = Io.Select(PrefaceOp).init(srv.io, &buf);
    errdefer while (sel.cancel()) |_| {};
    sel.concurrent(.wait, prefaceWaitThunk, .{srv}) catch |err| {
        if (broadcastIfStopped(srv)) return error.Stopped;
        if (srv.config.head_timeout_ms > 0 or !proto2.isThreadedIo(srv.io)) return err;
        return r.readSliceAll(pf);
    };
    sel.concurrent(.work, readSliceThunk, .{ r, pf[0..] }) catch |err| {
        var wait_opt: ?PrefaceWait = null;
        while (sel.cancel()) |leftover| switch (leftover) {
            .wait => |w| wait_opt = w,
            .work => {},
        };
        if (broadcastIfStopped(srv)) return error.Stopped;
        if (wait_opt) |w| switch (w) {
            .stopped => return error.Stopped,
            .timeout => return error.Timeout,
            .canceled => {},
        };
        if (srv.config.head_timeout_ms > 0 or !proto2.isThreadedIo(srv.io)) return err;
        return r.readSliceAll(pf);
    };
    const first = try sel.await();
    var work_ok = switch (first) {
        .work => |res| if (res) |_| true else |_| false,
        .wait => false,
    };
    var work_err: ?anyerror = switch (first) {
        .work => |res| if (res) |_| null else |e| e,
        .wait => null,
    };
    var wait_res: ?PrefaceWait = switch (first) {
        .wait => |w| w,
        .work => null,
    };
    while (sel.cancel()) |leftover| switch (leftover) {
        .work => |res| if (res) |_| {
            work_ok = true;
        } else |e| {
            if (work_err == null) work_err = e;
        },
        .wait => |w| {
            wait_res = w;
        },
    };
    if (work_ok) return;
    if (first == .work) return work_err orelse error.Canceled;
    if (wait_res) |w| switch (w) {
        .stopped => return error.Stopped,
        .timeout => return error.Timeout,
        .canceled => {},
    };
    return work_err orelse error.Canceled;
}

/// Entry point: drive an HTTP/2 connection over `r`/`w` (any duplex transport).
pub fn serveConn(srv: *Server, r: *Io.Reader, w: *Io.Writer, client_ip: ?[]const u8, scheme: []const u8) void {
    serveConnWithOptions(srv, r, w, .{
        .client_ip = client_ip,
        .scheme = scheme,
    });
}

/// Entry point with per-connection options: supplies per-connection
/// `conn_userdata` (forwarded onto `Context.conn_userdata`), optional
/// transport-managed `ReadDeadline` hooks for readers outside `std.Io`
/// cancellation (e.g. BoringSSL/OpenSSL C `poll()` shims), and an optional
/// per-connection `write_timeout_ms` override.
pub fn serveConnWithOptions(srv: *Server, r: *Io.Reader, w: *Io.Writer, opts: ConnOptions) void {
    var waker_node: ReadWakerNode = undefined;
    var waker_registered = false;
    if (opts.read_deadline) |rd| {
        if (rd.wake_read != null) {
            waker_node = .{ .rd = rd };
            srv.registerReadWaker(&waker_node);
            waker_registered = true;
        }
    }
    defer if (waker_registered) srv.unregisterReadWaker(&waker_node);

    var pf: [preface.len]u8 = undefined;
    readPreface(srv, opts.read_deadline, r, &pf) catch return;
    if (!std.mem.eql(u8, &pf, preface)) {
        log.warn("bad HTTP/2 preface", .{});
        return;
    }

    var dec = hpack.Decoder.initConn(srv.gpa, srv.config.max_decoder_table_size);
    dec.max_list_size = srv.config.max_header_list_size;

    const init_now_ns: i64 = clampAwakeNs64(Io.Timestamp.now(srv.io, .awake).nanoseconds);

    var conn: Connection = .{
        .srv = srv,
        .gpa = srv.gpa,
        .io = srv.io,
        .cw = .{
            .io = srv.io,
            .w = w,
            .gpa = srv.gpa,
            .write_timeout_ms = opts.write_timeout_ms orelse srv.config.write_timeout_ms,
            .enc = hpack.EncoderContext.initWithMaxSize(srv.config.max_encoder_table_size),
        },
        .decoder = dec,
        .client_ip = opts.client_ip,
        .scheme = opts.scheme,
        .conn_userdata = opts.conn_userdata,
        .read_deadline = opts.read_deadline,
        .last_activity_ns = .init(init_now_ns),
        .last_stream_progress_ns = .init(init_now_ns),
        .last_rx_ns = .init(if (srv.config.keepalive_time_ms > 0) init_now_ns else 0),
    };
    conn.bindWriter();
    defer conn.deinit();

    conn.sendOurSettings() catch return;
    const graceful = readLoop(&conn, r);
    conn.drainWorkers(graceful);
    if (!conn.cw.broken) conn.cw.flush(false) catch {};
}

/// Returns true on graceful shutdown (peer GOAWAY(NO_ERROR) or Server.stop)
/// so in-flight workers finish cleanly; returns false on teardown (EOF, read
/// error, idle timeout, fatal protocol error, or non-NO_ERROR GOAWAY).
fn readLoop(conn: *Connection, r: *Io.Reader) bool {
    defer conn.flushInlineBatch(false) catch {};
    var goaway_sent = false;
    var peer_settings_seen = false;
    while (true) {
        if (!goaway_sent and conn.srv.stop.load(.acquire)) {
            conn.enterDraining();
            if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
            goaway_sent = true;
        }
        // Idle deadline (+ immediate Server.stop_event wakeup) on the next frame
        // header; a shorter head_timeout_ms deadline on the payload it announces.
        var hb: [9]u8 = undefined;
        if (conn.draining) {
            const has_frame = readDrainHeader(conn, r, &hb) catch return false;
            if (!has_frame) return true;
        } else {
            if (conn.fallback_live.load(.acquire) > 0 and r.bufferedLen() == 0) {
                reapExitedFallbackThreads(conn);
            }
            // RFC 9113 §3.4: bound the mandatory initial client SETTINGS frame by
            // `head_timeout_ms` (and suppress keepalive PING probes) until the
            // client connection preface completes.
            const cfg = conn.srv.config;
            const wait_ms: u64 = if (peer_settings_seen)
                cfg.idle_timeout_ms
            else if (cfg.head_timeout_ms > 0 and cfg.idle_timeout_ms > 0)
                @min(cfg.head_timeout_ms, cfg.idle_timeout_ms)
            else if (cfg.head_timeout_ms > 0)
                cfg.head_timeout_ms
            else
                cfg.idle_timeout_ms;
            const res = readIdleHeader(conn, r, &hb, wait_ms, peer_settings_seen) catch |err| {
                if (err == error.Stopped) {
                    if (!goaway_sent) {
                        conn.enterDraining();
                        if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
                        goaway_sent = true;
                    }
                    return true;
                }
                return err == error.Drained;
            };
            if (res == .stopped) {
                if (!goaway_sent) {
                    conn.enterDraining();
                    if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
                    goaway_sent = true;
                }
                continue;
            }
        }
        const fh = parseHeader(&hb);
        if (fh.length > effectiveMaxFrameSize(conn.srv.config)) {
            sendGoaway(conn, .frame_size_error);
            return false;
        }
        if (proto2.validateInboundFrameHeader(fh)) |code| {
            sendGoaway(conn, code);
            return false;
        }
        // RFC 9113 §3.4: the client connection preface MUST be followed by a
        // non-ACK SETTINGS frame; any other initial frame is a PROTOCOL_ERROR.
        const is_initial_settings = !peer_settings_seen;
        if (!peer_settings_seen) {
            if (fh.ftype != .settings or (fh.flags & flag_ack != 0)) {
                sendGoaway(conn, .protocol_error);
                return false;
            }
            peer_settings_seen = true;
        }
        if (fh.ftype == .continuation or fh.ftype == .push_promise) {
            sendGoaway(conn, .protocol_error);
            return false;
        }
        var used_scratch = false;
        defer if (used_scratch) conn.releaseScratch();
        const payload: []const u8 = if (fh.length == 0)
            &.{}
        else if (r.buffered().len >= fh.length) blk: {
            const buf = r.buffered()[0..fh.length];
            r.toss(fh.length);
            break :blk buf;
        } else blk: {
            const scratch = conn.borrowScratch(fh.length) catch return false;
            used_scratch = true;
            readSliceTimed(conn, r, scratch, conn.srv.config.head_timeout_ms) catch |err| {
                if (err == error.Stopped) {
                    if (!goaway_sent) {
                        conn.enterDraining();
                        if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
                        goaway_sent = true;
                    }
                    return true;
                }
                return err == error.Drained;
            };
            break :blk scratch;
        };

        if (validateInboundFrame(fh, payload)) |code| {
            sendGoaway(conn, code);
            return false;
        }

        if (!conn.draining and r.buffered().len >= 9) {
            if (conn.batch_now_ns == 0) {
                conn.batch_now_ns = clampAwakeNs64(Io.Timestamp.now(conn.io, .awake).nanoseconds);
            }
            conn.cw.reader_batch.store(true, .release);
        } else {
            conn.batch_now_ns = 0;
            if (conn.cw.reader_batch.load(.monotonic)) {
                conn.cw.reader_batch.store(false, .seq_cst);
            }
        }

        // Only validated, effective frames update keepalive `last_rx_ns` or
        // `last_activity_ns` inside their respective handlers below so malformed,
        // closed-stream, empty, or no-op frames cannot defeat `idle_timeout_ms`
        // or active keepalive probes.
        switch (fh.ftype) {
            .settings => {
                if (fh.flags & flag_ack != 0) {
                    if (conn.unacked_settings_sent > 0) {
                        conn.unacked_settings_sent -= 1;
                        if (conn.unacked_settings_sent == 0) {
                            conn.decoder.applyAckedMaxTableSize(conn.srv.config.max_decoder_table_size);
                        }
                        conn.noteInboundRx(false);
                    } else {
                        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                        if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                            sendGoaway(conn, .enhance_your_calm);
                            return false;
                        }
                    }
                } else {
                    if (!is_initial_settings) {
                        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                        if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                            sendGoaway(conn, .enhance_your_calm);
                            return false;
                        }
                    }
                    if (!handleSettings(conn, fh, payload)) return false;
                    if (is_initial_settings) {
                        conn.noteInboundRx(true);
                    } else if (payload.len > 0) {
                        conn.noteInboundRx(false);
                    }
                }
            },
            .window_update => if (!handleWindowUpdate(conn, fh, payload)) return false,
            .ping => {
                if (fh.flags & flag_ack == 0) {
                    const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                    if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                        sendGoaway(conn, .enhance_your_calm);
                        return false;
                    }
                    conn.cw.frame(.ping, flag_ack, 0, payload) catch return false;
                    conn.noteInboundRx(false);
                } else if (conn.consumeKaPingAck(payload)) {
                    conn.noteInboundRx(false);
                } else {
                    const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                    if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                        sendGoaway(conn, .enhance_your_calm);
                        return false;
                    }
                }
            },
            .headers => handleHeaders(conn, r, fh, payload) catch |err| {
                if (err == error.Stopped) {
                    if (!goaway_sent) {
                        conn.enterDraining();
                        if (conn.goaway_last_id == null) sendGoaway(conn, .no_error);
                        goaway_sent = true;
                    }
                    return true;
                }
                return err == error.Drained;
            },
            .data => if (!handleData(conn, fh, payload)) return false,
            .rst_stream => if (!resetStream(conn, fh.sid)) return false,
            .goaway => {
                // RFC 7540 §6.8: GOAWAY(NO_ERROR) is graceful — stop accepting
                // new streams and let in-flight streams finish. Any non-zero
                // error code tears down immediately. Repeated GOAWAY(NO_ERROR)
                // frames while already draining are charged against FloodGuard.
                const code = std.mem.readInt(u32, payload[4..8], .big);
                if (code != @backingInt(ErrorCode.no_error)) return false;
                if (conn.draining) {
                    const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                    if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                        sendGoaway(conn, .enhance_your_calm);
                        return false;
                    }
                } else {
                    conn.noteInboundRx(false);
                    conn.enterDraining();
                }
            },
            .priority => {
                // No-op prioritization, but still bounded against PRIORITY floods (#36).
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return false;
                }
            },
            .priority_update => {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return false;
                }
                if (!handlePriorityUpdate(conn, payload)) return false;
            },
            .continuation => {
                // handleHeaders consumes an in-sequence CONTINUATION inline, so
                // one reaching here has no HEADERS to continue: a connection
                // PROTOCOL_ERROR (RFC 9113 §6.10). Ignoring it also dropped a
                // header-block fragment on the floor, desyncing HPACK.
                sendGoaway(conn, .protocol_error);
                return false;
            },
            .push_promise => {
                // A client cannot push (RFC 9113 §6.6) and we advertised
                // SETTINGS_ENABLE_PUSH=0: connection PROTOCOL_ERROR. The frame
                // also carries a header-block fragment, so dropping it silently
                // would leave our HPACK table one block behind the peer's for
                // the rest of the connection.
                sendGoaway(conn, .protocol_error);
                return false;
            },
            else => {
                // RFC 9113 §4.1: unknown extension frame types are ignored, but
                // still bounded against control-frame floods.
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return false;
                }
            },
        }
    }
}

/// Returns a connection-error code when `fh`/`payload` violate framing rules
/// (RFC 7540 §4/§6), or null when the frame is structurally acceptable.
/// Shared with the client: see `proto.validateInboundFrame`.
const validateInboundFrame = proto2.validateInboundFrame;

/// Returns false on a connection-fatal SETTINGS (GOAWAY already sent).
fn handleSettings(conn: *Connection, fh: ParsedHeader, payload: []const u8) bool {
    if (fh.flags & flag_ack != 0) return true; // our settings were acked
    var i: usize = 0;
    var min_hts: ?u32 = null;
    var last_hts: ?u32 = null;
    var hts_reduced = false;
    var max_iw: ?u32 = null;
    var last_iw: ?u32 = null;
    var last_mfs: ?u32 = null;
    var cur_ecp = conn.peer.enable_connect_protocol;
    var cur_nrp = conn.peer.no_rfc7540_priorities;
    while (i + 6 <= payload.len) : (i += 6) {
        const id = std.mem.readInt(u16, payload[i..][0..2], .big);
        const val = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
        switch (id) {
            set_header_table_size => {
                if (last_hts) |prev| {
                    if (val < prev) hts_reduced = true;
                }
                min_hts = if (min_hts) |m| @min(m, val) else val;
                last_hts = val;
            },
            set_initial_window_size => {
                // RFC 9113 §6.5.2 / §6.9.2: coalesce repeated entries per frame
                // into one lock + scan while tracking `max_iw` so intermediate
                // wire-order overflows above 2^31-1 still fail with FLOW_CONTROL_ERROR.
                if (val > 0x7fff_ffff) {
                    sendGoaway(conn, .flow_control_error);
                    return false;
                }
                max_iw = if (max_iw) |m| @max(m, val) else val;
                last_iw = val;
            },
            set_max_frame_size => {
                if (val < our_max_frame_size or val > 16777215) {
                    sendGoaway(conn, .protocol_error);
                    return false;
                }
                last_mfs = val;
            },
            set_enable_push => {
                if (val > 1) {
                    sendGoaway(conn, .protocol_error);
                    return false;
                }
            },
            set_enable_connect_protocol => {
                // RFC 8441 §3: must be 0 or 1, and MUST NOT transition from 1 back to 0.
                if (val > 1 or (val == 0 and cur_ecp)) {
                    sendGoaway(conn, .protocol_error);
                    return false;
                }
                cur_ecp = (val == 1);
            },
            set_no_rfc7540_priorities => {
                // RFC 9218 §5.1: must be 0 or 1, and MUST NOT transition from 1 back to 0.
                if (val > 1 or (val == 0 and cur_nrp)) {
                    sendGoaway(conn, .protocol_error);
                    return false;
                }
                cur_nrp = (val == 1);
            },
            else => {},
        }
    }
    if (last_iw) |iw| {
        if (!applyInitialWindowCoalesced(conn, max_iw.?, iw)) return false;
    }
    conn.peer.enable_connect_protocol = cur_ecp;
    conn.peer.no_rfc7540_priorities = cur_nrp;
    if (last_mfs) |mfs| {
        conn.peer.max_frame_size.store(mfs, .release);
    }
    var hts_update: ?HtsUpdate = null;
    if (min_hts) |m| {
        conn.peer.header_table_size = last_hts.?;
        hts_update = .{ .min = m, .last = last_hts.?, .reduced = hts_reduced };
    }
    conn.cw.ackSettings(hts_update) catch return false;
    return true;
}

/// Apply coalesced SETTINGS_INITIAL_WINDOW_SIZE updates in a single pass across
/// active streams, enforcing intermediate wire-order overflow via `max_iw`
/// (RFC 9113 §6.5 / §6.9.2).
fn applyInitialWindow(conn: *Connection, new_iw: u32) bool {
    return applyInitialWindowCoalesced(conn, new_iw, new_iw);
}

fn applyInitialWindowCoalesced(conn: *Connection, max_iw: u32, new_iw: u32) bool {
    var overflow = false;
    {
        conn.streams_mu.lockUncancelable(conn.io);
        defer conn.streams_mu.unlock(conn.io);
        const old_iw = conn.peer.initial_window_size;
        const max_delta: i64 = @as(i64, max_iw) - @as(i64, old_iw);
        const delta: i64 = @as(i64, new_iw) - @as(i64, old_iw);
        conn.peer.initial_window_size = new_iw;
        if (delta == 0 and max_delta <= 0) return true;
        conn.send_mu.lockUncancelable(conn.io);
        defer conn.send_mu.unlock(conn.io);
        if (delta < 0) {
            _ = conn.peer_iw_reduce_gen.fetchAdd(1, .acq_rel);
        }
        var it = conn.streams.valueIterator();
        while (it.next()) |st| {
            if (st.*.reset.load(.acquire)) continue;
            // RFC 9113 §6.9.2: only adjust send windows on streams in `open` or
            // `half-closed (remote)` — skip streams whose final response END_STREAM
            // is already queued (`half-closed (local)` / `closed`).
            if ((st.*.close_flags.load(.acquire) & H2Stream.close_flag_tx) != 0) continue;
            if (max_delta > 0 and st.*.send_window + max_delta > 0x7fff_ffff) overflow = true;
            st.*.send_window += delta;
            if (st.*.send_window > 0x7fff_ffff) overflow = true;
            if (delta > 0 and st.*.send_window > 0) st.*.send_cond.broadcast(conn.io);
        }
    }
    if (overflow) {
        sendGoaway(conn, .flow_control_error);
        return false;
    }
    return true;
}

/// Returns false on a connection-fatal WINDOW_UPDATE (GOAWAY already sent).
fn handleWindowUpdate(conn: *Connection, fh: ParsedHeader, payload: []const u8) bool {
    if (payload.len < 4) return true;
    // RFC 9113 §5.1 / §6.9: WINDOW_UPDATE on an idle stream (never-opened even
    // id or id above the highest client stream seen) is a connection PROTOCOL_ERROR.
    if (fh.sid != 0 and (fh.sid % 2 == 0 or fh.sid > conn.highest_stream_id)) {
        sendGoaway(conn, .protocol_error);
        return false;
    }
    const incr: i64 = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff);
    // A 0 increment is a PROTOCOL_ERROR: connection-level -> GOAWAY, stream-level
    // -> RST_STREAM (RFC 7540 §6.9).
    if (incr == 0) {
        if (fh.sid == 0) {
            sendGoaway(conn, .protocol_error);
            return false;
        }
        conn.streams_mu.lockUncancelable(conn.io);
        if (conn.streams.get(fh.sid)) |st| {
            st.reset.store(true, .release);
            conn.releaseStreamSlot(st);
            st.rx_mu.lockUncancelable(conn.io);
            st.rx_cond.broadcast(conn.io);
            st.rx_mu.unlock(conn.io);
            conn.wakeStreamSender(st);
        }
        conn.streams_mu.unlock(conn.io);
        rstStreamCode(conn, fh.sid, .protocol_error);
        if (recordServerResetFlood(conn)) return false;
        return true;
    }
    const charged_small = incr < small_window_update_threshold;
    if (charged_small) {
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordControl(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return false;
        }
    }
    var conn_overflow = false;
    var stream_overflow = false;
    var updated_window = false;
    var ignored_closed = false;
    {
        conn.streams_mu.lockUncancelable(conn.io);
        defer conn.streams_mu.unlock(conn.io);
        var overflow_st: ?*H2Stream = null;
        {
            conn.send_mu.lockUncancelable(conn.io);
            defer conn.send_mu.unlock(conn.io);
            // The flow-control window must not exceed 2^31-1 (RFC 7540 §6.9.1):
            // connection overflow is fatal; stream overflow resets just that stream.
            if (fh.sid == 0) {
                if (conn.send_window + incr > 0x7fff_ffff) {
                    conn_overflow = true;
                } else {
                    conn.send_window += incr;
                    updated_window = true;
                    if (conn.send_window > 0) {
                        conn.send_cond.broadcast(conn.io);
                        conn.sched.wakeNext(conn.io, conn.send_window);
                    }
                }
            } else if (conn.streams.get(fh.sid)) |st| {
                if (!st.reset.load(.acquire) and (st.close_flags.load(.acquire) & H2Stream.close_flag_tx) == 0) {
                    if (st.send_window + incr > 0x7fff_ffff) {
                        st.reset.store(true, .release);
                        overflow_st = st;
                        stream_overflow = true;
                        conn.wakeStreamSenderLocked(st);
                    } else {
                        st.send_window += incr;
                        st.unreplenished_tx = @max(0, st.unreplenished_tx - incr);
                        updated_window = true;
                        if (st.send_window > 0) st.send_cond.broadcast(conn.io);
                    }
                } else if (!charged_small) {
                    // RFC 9113 §5.1 / §6.9: excuse in-flight post-END_STREAM WINDOW_UPDATEs
                    // backed by transmitted DATA bytes (plus at most one resize per stream).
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
                if (conn.closed_wu_credit >= incr) {
                    conn.closed_wu_credit -= incr;
                } else if (!conn.tryConsumeClosedWuToken()) {
                    conn.closed_wu_credit = 0;
                    ignored_closed = true;
                }
            } else {
                ignored_closed = true;
            }
        }
        // Wake any worker blocked in streamRead (lock order: streams_mu -> rx_mu).
        if (overflow_st) |st| {
            conn.releaseStreamSlot(st);
            st.rx_mu.lockUncancelable(conn.io);
            st.rx_cond.broadcast(conn.io);
            st.rx_mu.unlock(conn.io);
        }
    }
    if (conn_overflow) {
        sendGoaway(conn, .flow_control_error);
        return false;
    }
    if (updated_window) {
        // Advance `last_activity_ns` only when active streams exist so a 0-stream
        // idle connection cannot bypass `idle_timeout_ms` via stream-0 WINDOW_UPDATEs.
        conn.noteInboundRx(conn.active_stream_slots.load(.acquire) > 0);
    } else if (ignored_closed and !charged_small) {
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordControl(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return false;
        }
    } else if (!charged_small) {
        conn.noteInboundRx(false);
    }
    if (stream_overflow) {
        rstStreamCode(conn, fh.sid, .flow_control_error);
        if (recordServerResetFlood(conn)) return false;
    }
    return true;
}

/// Accounts a server-initiated `RST_STREAM` provoked by a malformed/aberrant
/// peer frame against `FloodGuard` (MadeYouReset / CVE-2025-8671 mitigation).
/// Returns `true` after sending `GOAWAY(ENHANCE_YOUR_CALM)` when the sliding
/// window limit is exceeded.
fn recordServerResetFlood(conn: *Connection) bool {
    const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
    if (conn.flood.recordReset(now_ns, conn.srv.config)) {
        sendGoaway(conn, .enhance_your_calm);
        return true;
    }
    return false;
}

/// Default hard cap on one request's accumulated header block across HEADERS +
/// CONTINUATION frames; past it the connection gets GOAWAY ENHANCE_YOUR_CALM.
const max_header_block_bytes: usize = proto2.default_max_header_block_bytes;

/// Handles an inbound RFC 9218 §7.1 `PRIORITY_UPDATE` frame on stream `0`.
/// Returns `false` on a connection-fatal `Prioritized Stream ID` (GOAWAY sent).
fn handlePriorityUpdate(conn: *Connection, payload: []const u8) bool {
    // `validateInboundFrame` already verified `fh.sid == 0` and `payload.len >= 4`.
    const prio_sid: u31 = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff);
    // With `SETTINGS_ENABLE_PUSH = 0`, only odd client-initiated stream IDs are valid
    // targets (`0` or even push IDs are connection `PROTOCOL_ERROR`s per RFC 9218 §7.1).
    if (prio_sid == 0 or prio_sid % 2 == 0) {
        sendGoaway(conn, .protocol_error);
        return false;
    }
    if (!conn.srv.config.enable_extensible_priorities) return true;

    const field_val = payload[4..];
    if (!proto2.isValidFieldValue(field_val)) return true; // RFC 9218 §7.1: ignore invalid field value
    const new_prio = proto2.tryParsePriorityField(field_val) orelse return true; // ignore malformed SF syntax

    conn.streams_mu.lockUncancelable(conn.io);
    if (conn.streams.get(prio_sid)) |st| {
        conn.send_mu.lockUncancelable(conn.io);
        conn.sched.reprioritize(conn.io, st, new_prio, conn.send_window);
        conn.send_mu.unlock(conn.io);
        conn.streams_mu.unlock(conn.io);
        conn.noteInboundRx(true);
        return true;
    }
    conn.streams_mu.unlock(conn.io);

    // RFC 9218 §7.1: `PRIORITY_UPDATE` on an idle (future) stream is allowed and
    // overrides any `Priority` header later carried in that stream's `HEADERS`;
    // `PRIORITY_UPDATE` on an already-closed stream (`<= highest_stream_id`) is ignored.
    if (prio_sid > conn.highest_stream_id) {
        conn.putPendingPriority(prio_sid, new_prio);
        conn.noteInboundRx(false);
    }
    return true;
}

fn hpackErrorToCode(err: hpack.Error) ErrorCode {
    return switch (err) {
        error.OutOfMemory => .internal_error,
        error.HeaderListTooLarge => .enhance_your_calm,
        else => .compression_error,
    };
}

/// Returns false on a connection-fatal framing error (GOAWAY already sent).
fn handleData(conn: *Connection, fh: ParsedHeader, payload: []const u8) bool {
    if (fh.sid == 0) return true;
    const end_stream = fh.flags & flag_end_stream != 0;

    // Strip the PADDED prefix: pad-length byte + trailing padding are framing,
    // not body — forwarding them corrupts the request body (RFC 9113 §6.1;
    // pad length >= remaining payload is a connection PROTOCOL_ERROR).
    var data = payload;
    if (fh.flags & flag_padded != 0) {
        if (data.len == 0) {
            sendGoaway(conn, .protocol_error);
            return false;
        }
        const pad = data[0];
        data = data[1..];
        if (pad > data.len) {
            sendGoaway(conn, .protocol_error);
            return false;
        }
        data = data[0 .. data.len - pad];
    }

    // Connection-level inbound flow control: deduct the full frame length.
    if (payload.len > 0) {
        const fc: i64 = @intCast(payload.len);
        conn.recv_mu.lockUncancelable(conn.io);
        conn.conn_recv_window -= fc;
        const overflow = conn.conn_recv_window < 0;
        conn.recv_mu.unlock(conn.io);
        if (overflow) {
            sendGoaway(conn, .flow_control_error);
            return false;
        }
    }

    // Deliver request DATA to the stream's worker via its rx channel. Every
    // stream runs a worker (spawned at HEADERS) that reads the body through
    // `ctx.body_reader`, so there is one body path for all requests. Hold
    // streams_mu across the whole delivery so the worker (which takes
    // streams_mu in removeStream before freeing the stream) cannot free `s`
    // out from under us. Lock order matches wakeReceivers/resetStream:
    // streams_mu -> rx_mu.
    conn.streams_mu.lockUncancelable(conn.io);
    const s = conn.streams.get(fh.sid) orelse {
        var half_closed_local = false;
        var was_server_reset = false;
        var early_fc_overflow = false;
        for (&conn.early_closed) |*slot| {
            if (slot.sid == fh.sid) {
                half_closed_local = true;
                was_server_reset = slot.server_reset;
                slot.recv_window -= @as(i64, @intCast(payload.len));
                if (slot.recv_window < 0) {
                    early_fc_overflow = true;
                    slot.* = .{};
                } else if (end_stream) {
                    slot.* = .{}; // peer now closed its send half too
                }
                break;
            }
        }
        conn.streams_mu.unlock(conn.io);
        // DATA on an id we never opened: idle (even push id or above the highest
        // id seen) is a connection PROTOCOL_ERROR; closed (at or below it) is a
        // stream error — RST STREAM_CLOSED, keeping the connection (RFC 9113
        // §5.1/§6.1). Silently dropping the frame let a peer stream DATA on idle
        // ids forever.
        if (fh.sid % 2 == 0 or fh.sid > conn.highest_stream_id) {
            sendGoaway(conn, .protocol_error);
            return false;
        }
        // The frame still consumed connection-level window even though no
        // stream will ever read it; batch credit unless `end_stream` closes the
        // stream so 1-byte DATA floods cannot trigger per-frame WU amplification.
        if (payload.len > 0) {
            const d = creditConnEx(conn, @intCast(payload.len), end_stream, false);
            if (d > 0) sendWindowUpdate(conn, 0, d);
        }
        // If we responded early without reading the request body (or reset/refused
        // the stream locally while client DATA was already in-flight), DATA within
        // its stream window is valid in-flight traffic and silently discarded (RFC 9113 §5.1).
        if (early_fc_overflow) {
            if (was_server_reset) {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return false;
                }
            } else {
                rstStreamCode(conn, fh.sid, .flow_control_error);
                if (recordServerResetFlood(conn)) return false;
            }
        } else if (!half_closed_local) {
            rstStreamCode(conn, fh.sid, .stream_closed);
            if (recordServerResetFlood(conn)) return false;
        } else if (!was_server_reset and (data.len > 0 or end_stream)) {
            conn.noteInboundRx(false);
        }
        if (data.len == 0 and !end_stream) {
            const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (conn.flood.recordEmptyData(now_ns, conn.srv.config)) {
                sendGoaway(conn, .enhance_your_calm);
                return false;
            }
        } else {
            conn.flood.resetEmptyData();
        }
        return true;
    };
    s.rx_mu.lockUncancelable(conn.io);
    const fc_len: i64 = @intCast(payload.len);
    if (s.reset.load(.acquire)) {
        // Stream was already reset while its worker is still unwinding: discard
        // DATA without buffering and return batched connection credit.
        // RFC 9113 §5.1: DATA after peer RST_STREAM MUST be treated as a
        // STREAM_CLOSED stream error; DATA after server-initiated reset is
        // bounded via FloodGuard so 1-byte floods cannot spin unboundedly.
        const is_peer_reset = s.peer_reset.load(.acquire);
        s.rx_mu.unlock(conn.io);
        conn.streams_mu.unlock(conn.io);
        if (fc_len > 0) {
            const dc = creditConnEx(conn, fc_len, end_stream, false);
            if (dc > 0) sendWindowUpdate(conn, 0, dc);
        }
        if (is_peer_reset) {
            rstStreamCode(conn, fh.sid, .stream_closed);
            if (recordServerResetFlood(conn)) return false;
        }
        if (data.len == 0 and !end_stream) {
            const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (conn.flood.recordEmptyData(now_ns, conn.srv.config)) {
                sendGoaway(conn, .enhance_your_calm);
                return false;
            }
        } else {
            conn.flood.resetEmptyData();
            if (!is_peer_reset) {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return false;
                }
            }
        }
        return true;
    }
    if (s.rx_eof) {
        // Already half-closed(remote) (END_STREAM seen): RFC 7540 §5.1 requires
        // RST_STREAM(STREAM_CLOSED) rather than buffering unread DATA. Return
        // the connection-window credit deducted above and wake the worker.
        s.reset.store(true, .release);
        conn.releaseStreamSlot(s);
        s.rx_cond.broadcast(conn.io);
        s.rx_mu.unlock(conn.io);
        conn.wakeStreamSender(s);
        conn.streams_mu.unlock(conn.io);
        if (fc_len > 0) {
            const dc = creditConnEx(conn, fc_len, true, false);
            if (dc > 0) sendWindowUpdate(conn, 0, dc);
        }
        rstStreamCode(conn, fh.sid, .stream_closed);
        if (recordServerResetFlood(conn)) return false;
        return true;
    }
    // Inbound stream flow control: deduct the full frame length (padding counts).
    s.recv_window -= fc_len;
    if (s.recv_window < 0) {
        // Peer exceeded the window we advertised: reset just this stream.
        s.reset.store(true, .release);
        conn.releaseStreamSlot(s);
        s.rx_cond.broadcast(conn.io);
        s.rx_mu.unlock(conn.io);
        conn.wakeStreamSender(s);
        conn.streams_mu.unlock(conn.io);
        {
            const dc = creditConnEx(conn, fc_len, true, false);
            if (dc > 0) sendWindowUpdate(conn, 0, dc);
        }
        rstStreamCode(conn, fh.sid, .flow_control_error);
        if (recordServerResetFlood(conn)) return false;
        return true;
    }
    // RFC 9113 §8.1.1: total unpadded DATA length MUST match content-length.
    const cl_mismatch = blk: {
        const new_total = std.math.add(u64, s.rx_body_bytes, data.len) catch break :blk true;
        if (s.req.content_length) |cl| {
            if (new_total > cl or (end_stream and new_total != cl)) break :blk true;
        }
        s.rx_body_bytes = new_total;
        break :blk false;
    };
    if (cl_mismatch) {
        s.reset.store(true, .release);
        conn.releaseStreamSlot(s);
        s.rx_cond.broadcast(conn.io);
        s.rx_mu.unlock(conn.io);
        conn.wakeStreamSender(s);
        conn.streams_mu.unlock(conn.io);
        if (fc_len > 0) {
            const dc = creditConnEx(conn, fc_len, true, false);
            if (dc > 0) sendWindowUpdate(conn, 0, dc);
        }
        rstStreamCode(conn, fh.sid, .protocol_error);
        if (recordServerResetFlood(conn)) return false;
        return true;
    }
    const append_failed = data.len > 0 and blk: {
        s.rx_buf.appendSlice(conn.gpa, data) catch break :blk true;
        break :blk false;
    };
    if (append_failed) {
        s.reset.store(true, .release);
        conn.releaseStreamSlot(s);
        s.rx_cond.broadcast(conn.io);
        s.rx_mu.unlock(conn.io);
        conn.wakeStreamSender(s);
        conn.streams_mu.unlock(conn.io);
        {
            const dc = creditConnEx(conn, fc_len, true, false);
            if (dc > 0) sendWindowUpdate(conn, 0, dc);
        }
        rstStreamCode(conn, fh.sid, .internal_error);
        return true;
    }
    if (end_stream) {
        s.rx_eof = true;
        conn.markStreamHalfClosed(s, H2Stream.close_flag_rx);
    }
    // Padding/framing overhead is "consumed" on arrival: credit it immediately
    // (skipping stream-level credit when END_STREAM already closed peer send half).
    const overhead: i64 = fc_len - @as(i64, @intCast(data.len));
    const d = if (overhead > 0 and !end_stream) s.creditStreamLocked(overhead) else 0;
    s.rx_cond.broadcast(conn.io);
    s.rx_mu.unlock(conn.io);
    conn.streams_mu.unlock(conn.io);
    // CVE-2019-9518: cap consecutive empty (0 body byte) non-END_STREAM DATA frames.
    if (data.len == 0 and !end_stream) {
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordEmptyData(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return false;
        }
    } else {
        conn.flood.resetEmptyData();
        conn.noteInboundRx(true);
        conn.noteStreamProgress();
    }
    const dc = if (fc_len > 0) creditConn(conn, overhead) else 0;
    sendWindowUpdates(conn, fh.sid, d, dc);
    return true;
}

/// Handles a peer RST_STREAM. Returns false (after sending GOAWAY) when the
/// stream is idle (RFC 9113 §6.4) or the connection crossed the rapid-reset threshold.
fn resetStream(conn: *Connection, sid: u31) bool {
    if (sid % 2 == 0 or sid > conn.highest_stream_id) {
        sendGoaway(conn, .protocol_error);
        return false;
    }
    var excused = false;
    var transitioned = false;
    conn.streams_mu.lockUncancelable(conn.io);
    if (conn.streams.get(sid)) |st| {
        const prev_reset = st.reset.swap(true, .acq_rel);
        // RFC 9113 §6.4: only classify as peer-initiated reset when we had not
        // already reset this stream locally, so a late peer RST_STREAM cannot
        // cause subsequent in-flight frames to emit a second RST_STREAM.
        if (!prev_reset) {
            st.peer_reset.store(true, .release);
            transitioned = true;
        }
        // Wake a streaming worker blocked reading request DATA.
        st.rx_mu.lockUncancelable(conn.io);
        if (!prev_reset and st.response_finished.load(.acquire) and !st.rx_eof) {
            excused = true;
        }
        st.rx_cond.broadcast(conn.io);
        st.rx_mu.unlock(conn.io);
        conn.releaseStreamSlot(st);
        conn.wakeStreamSender(st);
    } else {
        // Consume one-shot exemption for a stream whose response already
        // finished early while the client's request half remained open.
        for (&conn.early_closed) |*slot| {
            if (slot.sid == sid) {
                slot.* = .{};
                excused = true;
                break;
            }
        }
    }
    conn.streams_mu.unlock(conn.io);
    if (transitioned) conn.noteInboundRx(true);
    if (!excused) {
        // Count every non-excused peer reset in the sliding time window — even
        // one racing the stream's own teardown, and regardless of historical
        // `streams_opened` (so long-lived NAT/proxy connections cannot dilute
        // a sudden CVE-2023-44487 Rapid Reset burst).
        conn.streams_reset +%= 1;
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordReset(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return false;
        }
    }
    return true;
}

fn sendGoaway(conn: *Connection, code: ErrorCode) void {
    const lid: u31 = if (conn.goaway_last_id) |prev| @min(prev, conn.last_stream_id) else conn.last_stream_id;
    conn.goaway_last_id = lid;
    var p: [8]u8 = undefined;
    std.mem.writeInt(u32, p[0..4], @as(u32, lid), .big);
    std.mem.writeInt(u32, p[4..8], @backingInt(code), .big);
    conn.cw.frame(.goaway, 0, 0, &p) catch {};
}

/// Reads a (possibly CONTINUATION-extended) header block, decodes it, builds a
/// Request, and spawns a worker. Returns error only on fatal transport failure.
fn handleHeaders(conn: *Connection, r: *Io.Reader, fh: ParsedHeader, first: []const u8) !void {
    const gpa = conn.gpa;

    // Strip PADDED / PRIORITY prefixes from the first fragment. A prefix that
    // does not fit the payload is a connection PROTOCOL_ERROR (RFC 9113 §6.2):
    // returning quietly instead left the stream with no response at all *and*
    // skipped the HPACK decode below, desyncing the decoder for the rest of the
    // connection.
    var frag = first;
    if (fh.flags & flag_padded != 0) {
        if (frag.len == 0) {
            sendGoaway(conn, .protocol_error);
            return error.ProtocolError;
        }
        const pad = frag[0];
        frag = frag[1..];
        if (pad > frag.len) {
            sendGoaway(conn, .protocol_error);
            return error.ProtocolError;
        }
        frag = frag[0 .. frag.len - pad];
    }
    if (fh.flags & flag_priority != 0) {
        if (frag.len < 5) {
            sendGoaway(conn, .protocol_error);
            return error.ProtocolError;
        }
        frag = frag[5..];
    }

    const max_hdr_block = effectiveMaxHeaderBlockBytes(conn.srv.config);
    if (frag.len > max_hdr_block) {
        sendGoaway(conn, .enhance_your_calm);
        return error.ProtocolError;
    }

    // Fast path (single-frame HEADERS with END_HEADERS set): borrow `frag`
    // directly out of `conn.rx_scratch` with zero heap allocation or copy.
    var cont_block: std.ArrayList(u8) = .empty;
    defer cont_block.deinit(gpa);

    const hdr_block: []const u8 = if (fh.flags & flag_end_headers != 0)
        frag
    else blk: {
        try cont_block.appendSlice(gpa, frag);
        // Pull CONTINUATION frames until END_HEADERS (no interleaving permitted).
        // Enforce a total deadline across the entire CONTINUATION sequence so a
        // peer trickling 1-byte frames cannot stretch `head_timeout_ms` by N×.
        const cont_deadline_ns: ?i96 = if (conn.srv.config.head_timeout_ms > 0)
            Io.Timestamp.now(conn.io, .awake).nanoseconds + @as(i96, conn.srv.config.head_timeout_ms) * std.time.ns_per_ms
        else
            null;
        const remainingContNs = struct {
            fn calc(io: Io, deadline_ns: ?i96) !i96 {
                const dl = deadline_ns orelse return 0;
                const rem_ns = dl - Io.Timestamp.now(io, .awake).nanoseconds;
                if (rem_ns <= 0) return error.Timeout;
                return rem_ns;
            }
        }.calc;
        var cont_frames: usize = 0;
        while (true) {
            var hb: [9]u8 = undefined;
            try readSliceTimedNs(conn, r, &hb, try remainingContNs(conn.io, cont_deadline_ns));
            const cf = parseHeader(&hb);
            if (cf.ftype != .continuation or cf.sid != fh.sid) {
                sendGoaway(conn, .protocol_error);
                return error.ProtocolError;
            }
            if (cf.length > effectiveMaxFrameSize(conn.srv.config)) {
                sendGoaway(conn, .frame_size_error);
                return error.ProtocolError;
            }
            const max_cont = proto2.effectiveMaxContinuationFrames(max_hdr_block, effectiveMaxFrameSize(conn.srv.config));
            cont_frames += 1;
            if (cont_frames > max_cont) {
                sendGoaway(conn, .enhance_your_calm);
                return error.ProtocolError;
            }
            if (cf.length > max_hdr_block -| cont_block.items.len) {
                sendGoaway(conn, .enhance_your_calm);
                return error.ProtocolError;
            }
            if (cf.length == 0 and (cf.flags & flag_end_headers == 0)) {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordEmptyData(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return error.ProtocolError;
                }
            } else {
                conn.flood.resetEmptyData();
            }
            if (cf.length > 0) {
                const dst_ns = try remainingContNs(conn.io, cont_deadline_ns);
                try cont_block.ensureUnusedCapacity(gpa, cf.length);
                const prev_len = cont_block.items.len;
                const dst = cont_block.addManyAsSliceAssumeCapacity(cf.length);
                readSliceTimedNs(conn, r, dst, dst_ns) catch |err| {
                    cont_block.items.len = prev_len;
                    return err;
                };
            }
            if (cf.flags & flag_end_headers != 0) break;
        }
        break :blk cont_block.items;
    };

    // Classify this HEADERS by stream id. An id that is already open means this is
    // a second HEADERS on that stream — request trailers (RFC 7540 §8.1) — not a
    // new stream. Used only for routing; handleTrailingHeaders re-checks under
    // streams_mu because the worker may remove the stream in the meantime.
    if (fh.sid <= conn.highest_stream_id) {
        conn.streams_mu.lockUncancelable(conn.io);
        const already_open = conn.streams.contains(fh.sid);
        conn.streams_mu.unlock(conn.io);
        if (already_open) return handleTrailingHeaders(conn, fh, hdr_block);
    }

    // Client-initiated streams use odd ids.
    if (fh.sid % 2 == 0) {
        sendGoaway(conn, .protocol_error);
        return error.ProtocolError;
    }
    // An odd id at or below the highest we've opened but not currently open is
    // either:
    //  1) a previously opened, now-closed stream (e.g. in-flight trailers after
    //     an early response): keep HPACK in sync via `refuseStream` sending
    //     `RST_STREAM(STREAM_CLOSED)` (or accept one valid `early_closed`
    //     trailing HEADERS); or
    //  2) a skipped, never-opened smaller stream ID (e.g. client opened 5 then
    //     sent HEADERS on 3): RFC 9113 §5.1.1 mandates `GOAWAY(PROTOCOL_ERROR)`.
    if (fh.sid <= conn.highest_stream_id) {
        var was_early_closed = false;
        var was_server_reset = false;
        conn.streams_mu.lockUncancelable(conn.io);
        for (&conn.early_closed) |*slot| {
            if (slot.sid == fh.sid) {
                was_server_reset = slot.server_reset;
                slot.* = .{}; // one-shot exemption for a single late trailer block; clear so floods on `sid` are counted
                was_early_closed = true;
                break;
            }
        }
        conn.streams_mu.unlock(conn.io);
        if (was_early_closed) {
            if (was_server_reset) {
                decodeDiscard(conn, hdr_block) catch |err| {
                    sendGoaway(conn, hpackErrorToCode(err));
                    return error.ProtocolError;
                };
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return error.ProtocolError;
                }
                return;
            }
            if (fh.flags & flag_end_stream == 0) {
                try refuseStream(conn, fh.sid, hdr_block, .protocol_error);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
                return;
            }
            var tmp = std.heap.ArenaAllocator.init(conn.gpa);
            defer tmp.deinit();
            var hdr_scratch: [32]hpack.Header = undefined;
            var hdr_overflow: std.ArrayList(hpack.Header) = .empty;
            const decoded = conn.decoder.decodeScratch(tmp.allocator(), hdr_block, &hdr_scratch, &hdr_overflow) catch |err| {
                sendGoaway(conn, hpackErrorToCode(err));
                return error.ProtocolError;
            };
            if (validateTrailerFields(decoded)) |code| {
                rstStreamCode(conn, fh.sid, code);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
            } else {
                conn.noteInboundRx(false);
            }
            return;
        }
        if (!conn.wasStreamOpened(fh.sid)) {
            sendGoaway(conn, .protocol_error);
            return error.ProtocolError;
        }
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordReset(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return error.ProtocolError;
        }
        return refuseStream(conn, fh.sid, hdr_block, .stream_closed);
    }
    conn.highest_stream_id = fh.sid;
    conn.recordOpenedStreamId(fh.sid);

    const recordRefusedSlot = struct {
        fn rec(c_ptr: *Connection, sid: u31, hdr_flags: u8) void {
            if ((hdr_flags & flag_end_stream) != 0) return;
            c_ptr.streams_mu.lockUncancelable(c_ptr.io);
            c_ptr.recordEarlyClosedLocked(sid, @intCast(clampInitialWindow(c_ptr.srv.config.initial_window_size)), true);
            c_ptr.streams_mu.unlock(c_ptr.io);
        }
    }.rec;

    // Graceful shutdown: stop accepting new streams once the server is stopping
    // or the peer sent a graceful GOAWAY. Still charge `recordReset` so a peer
    // that triggered `draining` via `GOAWAY(NO_ERROR)` cannot flood unbounded
    // `HEADERS` frames while an in-flight stream drains.
    if (conn.srv.stop.load(.acquire) or conn.draining) {
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordReset(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return error.ProtocolError;
        }
        recordRefusedSlot(conn, fh.sid, fh.flags);
        return refuseStream(conn, fh.sid, hdr_block, .refused_stream);
    }

    // Concurrency cap (per-connection and server-wide): rate-limit overloaded
    // REFUSED_STREAM bursts so a peer pinning concurrency slots cannot flood HEADERS.
    const count = conn.active_stream_slots.load(.acquire);
    const inline_fn_opt: ?types.InlineHandler = if ((fh.flags & flag_end_stream) != 0) conn.srv.inline_handler else null;
    if (inline_fn_opt) |il_fn| {
        if (count >= conn.srv.config.max_concurrent_streams) {
            const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (conn.flood.recordReset(now_ns, conn.srv.config)) {
                sendGoaway(conn, .enhance_your_calm);
                return error.ProtocolError;
            }
            return refuseStream(conn, fh.sid, hdr_block, .refused_stream);
        }
        var global_shard: ?u8 = null;
        if (conn.srv.config.max_global_streams > 0) {
            global_shard = conn.srv.tryAcquireGlobalStream(@intFromPtr(conn));
            if (global_shard == null) {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordReset(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return error.ProtocolError;
                }
                return refuseStream(conn, fh.sid, hdr_block, .refused_stream);
            }
        }

        const pending_prio = conn.takePendingPriority(fh.sid);
        const st = conn.acquireInlineStream(fh.sid) orelse {
            if (global_shard) |sh| conn.srv.releaseGlobalStream(sh);
            return refuseStream(conn, fh.sid, hdr_block, .internal_error);
        };
        const arena = st.arena();
        var hdr_scratch: [32]hpack.Header = undefined;
        var hdr_overflow: std.ArrayList(hpack.Header) = .empty;
        const decoded = conn.decoder.decodeScratch(arena, hdr_block, &hdr_scratch, &hdr_overflow) catch |err| {
            if (global_shard) |sh| conn.srv.releaseGlobalStream(sh);
            conn.recycleInlineStream(st);
            sendGoaway(conn, hpackErrorToCode(err));
            return error.ProtocolError;
        };
        conn.last_stream_id = fh.sid;
        st.req = buildRequestEx(arena, decoded, conn.srv.config.enable_connect_protocol) catch |err| {
            if (global_shard) |sh| conn.srv.releaseGlobalStream(sh);
            conn.recycleInlineStream(st);
            rstStreamCode(conn, fh.sid, if (err == error.BadRequest) .protocol_error else .internal_error);
            if (err == error.BadRequest and recordServerResetFlood(conn)) return error.ProtocolError;
            return;
        };
        st.priority = pending_prio orelse st.req.priority;
        if (st.req.content_length) |cl| {
            if (cl != 0) {
                if (global_shard) |sh| conn.srv.releaseGlobalStream(sh);
                conn.recycleInlineStream(st);
                rstStreamCode(conn, fh.sid, .protocol_error);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
                return;
            }
        }
        st.rx_eof = true;
        st.close_flags.store(H2Stream.close_flag_rx, .release);
        conn.noteInboundStreamOpen();

        if (tryRunInline(conn, st, il_fn)) {
            if (global_shard) |sh| conn.srv.releaseGlobalStream(sh);
            if (conn.conn_recv_pending_atomic.load(.acquire) > 0) {
                const dc = creditConnEx(conn, 0, true, false);
                if (dc > 0) sendWindowUpdate(conn, 0, dc);
            }
            conn.grantClosedWuToken();
            conn.recycleInlineStream(st);
            return;
        }

        if (global_shard == null) {
            global_shard = conn.srv.tryAcquireGlobalStream(@intFromPtr(conn)) orelse {
                conn.recycleInlineStream(st);
                rstStreamCode(conn, fh.sid, .refused_stream);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
                return;
            };
        }
        _ = conn.active_stream_slots.fetchAdd(1, .acq_rel);
        st.slot_counted = true;
        st.global_shard = global_shard;

        conn.streams_mu.lockUncancelable(conn.io);
        conn.streams.put(gpa, fh.sid, st) catch {
            conn.streams_mu.unlock(conn.io);
            conn.recycleStream(st);
            rstStreamCode(conn, fh.sid, .internal_error);
            return;
        };
        conn.streams_opened +%= 1;
        conn.streams_mu.unlock(conn.io);
        if (!spawnWorker(conn, st)) return error.ProtocolError;
        return;
    }

    const global_shard: ?u8 = if (count < conn.srv.config.max_concurrent_streams)
        conn.srv.tryAcquireGlobalStream(@intFromPtr(conn))
    else
        null;
    if (global_shard == null) {
        const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
        if (conn.flood.recordReset(now_ns, conn.srv.config)) {
            sendGoaway(conn, .enhance_your_calm);
            return error.ProtocolError;
        }
        recordRefusedSlot(conn, fh.sid, fh.flags);
        return refuseStream(conn, fh.sid, hdr_block, .refused_stream);
    }
    _ = conn.active_stream_slots.fetchAdd(1, .acq_rel);

    // Build or reuse a pooled stream (owns its warm request arena). Decode happens
    // on this (reader) thread so the HPACK decoder stays single-threaded.
    const pending_prio = conn.takePendingPriority(fh.sid);
    const st = conn.acquireStream(fh.sid, global_shard) orelse {
        _ = conn.active_stream_slots.fetchSub(1, .acq_rel);
        conn.srv.releaseGlobalStream(global_shard.?);
        recordRefusedSlot(conn, fh.sid, fh.flags);
        return refuseStream(conn, fh.sid, hdr_block, .internal_error);
    };
    const arena = st.arena();
    var hdr_scratch: [32]hpack.Header = undefined;
    var hdr_overflow: std.ArrayList(hpack.Header) = .empty;
    const decoded = conn.decoder.decodeScratch(arena, hdr_block, &hdr_scratch, &hdr_overflow) catch |err| {
        conn.recycleStream(st);
        sendGoaway(conn, hpackErrorToCode(err));
        return error.ProtocolError;
    };
    conn.last_stream_id = fh.sid;
    st.req = buildRequestEx(arena, decoded, conn.srv.config.enable_connect_protocol) catch |err| {
        conn.recycleStream(st);
        recordRefusedSlot(conn, fh.sid, fh.flags);
        // Either way the stream gets a reset: without one the peer waits for a
        // response that will never come.
        rstStreamCode(conn, fh.sid, if (err == error.BadRequest) .protocol_error else .internal_error);
        if (err == error.BadRequest and recordServerResetFlood(conn)) return error.ProtocolError;
        return;
    };
    st.priority = pending_prio orelse st.req.priority;
    // RFC 9113 §8.1.1: a bodyless request (END_STREAM on HEADERS) with a
    // non-zero content-length is malformed.
    if (fh.flags & flag_end_stream != 0) {
        if (st.req.content_length) |cl| {
            if (cl != 0) {
                conn.recycleStream(st);
                rstStreamCode(conn, fh.sid, .protocol_error);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
                return;
            }
        }
        st.rx_eof = true;
        st.close_flags.store(H2Stream.close_flag_rx, .release);
    } else {
        st.has_body = true;
    }

    conn.streams_mu.lockUncancelable(conn.io);
    conn.streams.put(gpa, fh.sid, st) catch {
        conn.streams_mu.unlock(conn.io);
        conn.recycleStream(st);
        recordRefusedSlot(conn, fh.sid, fh.flags);
        rstStreamCode(conn, fh.sid, .internal_error);
        return;
    };
    conn.streams_opened +%= 1;
    conn.streams_mu.unlock(conn.io);
    conn.noteInboundStreamOpen();

    // Dispatch the worker as soon as headers decode. The request body (if any)
    // streams to the handler through `ctx.body_reader`; a bodyless request
    // (END_STREAM on HEADERS) has `rx_eof` preset so the reader returns 0.
    if (!spawnWorker(conn, st)) return error.ProtocolError;
}

/// Rejects one stream with `code` while keeping the connection usable.
///
/// The header block MUST still be fed to the HPACK decoder even though nobody
/// will see the fields: HPACK's dynamic table is connection-wide state built
/// from every block in wire order (RFC 7541 §2.2), independent of which streams
/// we choose to serve. Skipping the decode leaves our table one entry behind the
/// peer's, and from then on every indexed reference on the connection resolves
/// to the wrong field — silently, with no error anywhere. Refusing at
/// `max_concurrent_streams` is ordinary behaviour, not an attack, so this path
/// is routine; in a proxy the mismatch is a header-smuggling primitive.
///
/// Returns an error only when the block itself is malformed, which is
/// connection-fatal (GOAWAY already sent).
fn refuseStream(conn: *Connection, sid: u31, block: []const u8, code: ErrorCode) !void {
    decodeDiscard(conn, block) catch |err| {
        sendGoaway(conn, hpackErrorToCode(err));
        return error.ProtocolError;
    };
    rstStreamCode(conn, sid, code);
}

/// Advances the HPACK dynamic table without allocating an output header list
/// or temporary `ArenaAllocator`. Used on refused/closed stream paths.
fn decodeDiscard(conn: *Connection, block: []const u8) !void {
    try conn.decoder.decodeDiscard(block);
}

/// Validates decoded HTTP/2 trailer fields per RFC 9113 §8.1 / §8.2.1 / §8.2.2
/// (forbids pseudo-headers, invalid field names/values, connection-specific headers, and `te`).
fn validateTrailerFields(decoded: []const hpack.Header) ?ErrorCode {
    for (decoded) |h| {
        if (!proto2.isValidFieldName(h.name) or !proto2.isValidFieldValue(h.value) or
            isConnectionSpecificHeader(h.name) or std.mem.eql(u8, h.name, "te"))
        {
            return .protocol_error;
        }
    }
    return null;
}

/// Handles a second HEADERS frame on an already-open stream: HTTP/2 request
/// trailers (RFC 7540 §8.1). The block is HPACK-decoded on this (reader) thread
/// into a throwaway arena — never st.arena(), which the worker owns concurrently.
/// Valid trailers (END_STREAM set, no pseudo-headers) are copied onto `conn.gpa`
/// (reusing static-table slices zero-copy), published under `s.rx_mu`, and freed
/// by `runStream` on exit; invalid trailers reset the stream.
fn handleTrailingHeaders(conn: *Connection, fh: ParsedHeader, block: []const u8) !void {
    // Fast-path before full decode & `conn.gpa.dupe`: if the stream is already
    // reset while its worker unwinds, keep HPACK in sync via zero-alloc
    // `decodeDiscard`, enforce RFC 9113 §5.1 STREAM_CLOSED on peer resets, and
    // charge FloodGuard on server-initiated resets.
    var already_reset = false;
    var already_peer_reset = false;
    conn.streams_mu.lockUncancelable(conn.io);
    if (conn.streams.get(fh.sid)) |st| {
        if (st.reset.load(.acquire)) {
            already_reset = true;
            already_peer_reset = st.peer_reset.load(.acquire);
        }
    }
    conn.streams_mu.unlock(conn.io);
    if (already_reset) {
        conn.decoder.decodeDiscard(block) catch |err| {
            sendGoaway(conn, hpackErrorToCode(err));
            return error.ProtocolError;
        };
        if (already_peer_reset) {
            rstStreamCode(conn, fh.sid, .stream_closed);
            if (recordServerResetFlood(conn)) return error.ProtocolError;
        } else {
            const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                sendGoaway(conn, .enhance_your_calm);
                return error.ProtocolError;
            }
        }
        return;
    }

    var tmp = std.heap.ArenaAllocator.init(conn.gpa);
    defer tmp.deinit();
    const decoded = conn.decoder.decode(tmp.allocator(), block) catch |err| {
        sendGoaway(conn, hpackErrorToCode(err)); // HPACK failure is connection-fatal (RFC 9113 §4.3)
        return error.ProtocolError;
    };

    // Trailers must carry END_STREAM and must not contain pseudo-headers or
    // malformed field names/values (RFC 9113 §8.1 / §8.2.1).
    const invalid_code: ?ErrorCode = if (fh.flags & flag_end_stream == 0)
        .protocol_error
    else
        validateTrailerFields(decoded);

    var saved_trailers: []types.Header = &.{};
    if (invalid_code == null and decoded.len > 0) {
        const list = conn.gpa.alloc(types.Header, decoded.len) catch {
            sendGoaway(conn, .internal_error);
            return error.OutOfMemory;
        };
        var copied: usize = 0;
        errdefer {
            for (list[0..copied]) |th| {
                hpack.freeSlice(conn.gpa, th.name);
                hpack.freeSlice(conn.gpa, th.value);
            }
            conn.gpa.free(list);
        }
        for (decoded, 0..) |h, idx| {
            const nm = if (hpack.isStaticSlice(h.name)) h.name else conn.gpa.dupe(u8, h.name) catch {
                sendGoaway(conn, .internal_error);
                return error.OutOfMemory;
            };
            errdefer hpack.freeSlice(conn.gpa, nm);
            const vl = if (hpack.isStaticSlice(h.value)) h.value else conn.gpa.dupe(u8, h.value) catch {
                sendGoaway(conn, .internal_error);
                return error.OutOfMemory;
            };
            list[idx] = .{ .name = nm, .value = vl };
            copied = idx + 1;
        }
        saved_trailers = list;
    }
    defer if (saved_trailers.len > 0) hpack.freeHeaders(conn.gpa, saved_trailers);

    conn.streams_mu.lockUncancelable(conn.io);
    const s = conn.streams.get(fh.sid) orelse {
        var was_early_closed = false;
        var was_server_reset = false;
        for (&conn.early_closed) |*slot| {
            if (slot.sid == fh.sid) {
                was_server_reset = slot.server_reset;
                slot.* = .{};
                was_early_closed = true;
                break;
            }
        }
        conn.streams_mu.unlock(conn.io);
        // RFC 9113 §5.1 / §8.1: worker finished early while peer sent trailing
        // HEADERS. HPACK is already decoded above; close cleanly if END_STREAM
        // and fields are valid, else emit RST_STREAM(PROTOCOL_ERROR) + charge flood.
        if (was_early_closed) {
            if (was_server_reset) {
                const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
                if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                    sendGoaway(conn, .enhance_your_calm);
                    return error.ProtocolError;
                }
                return;
            }
            const code_opt: ?ErrorCode = if (fh.flags & flag_end_stream == 0) .protocol_error else invalid_code;
            if (code_opt) |code| {
                rstStreamCode(conn, fh.sid, code);
                if (recordServerResetFlood(conn)) return error.ProtocolError;
            } else {
                conn.noteInboundRx(false);
            }
            return;
        }
        rstStreamCode(conn, fh.sid, .stream_closed); // worker already finished/removed
        if (recordServerResetFlood(conn)) return error.ProtocolError;
        return;
    };
    s.rx_mu.lockUncancelable(conn.io);
    if (s.reset.load(.acquire)) {
        // Stream transitioned to reset while decoding; HPACK was already advanced.
        const is_peer_reset = s.peer_reset.load(.acquire);
        s.rx_mu.unlock(conn.io);
        conn.streams_mu.unlock(conn.io);
        if (is_peer_reset) {
            rstStreamCode(conn, fh.sid, .stream_closed);
            if (recordServerResetFlood(conn)) return error.ProtocolError;
        } else {
            const now_ns = Io.Timestamp.now(conn.io, .awake).nanoseconds;
            if (conn.flood.recordControl(now_ns, conn.srv.config)) {
                sendGoaway(conn, .enhance_your_calm);
                return error.ProtocolError;
            }
        }
        return;
    }
    // Already half-closed (END_STREAM seen) → HEADERS after end is STREAM_CLOSED;
    // otherwise bad trailers or content-length mismatch → protocol_error.
    const cl_bad = if (s.req.content_length) |cl| s.rx_body_bytes != cl else false;
    const rst_code: ?ErrorCode = if (s.rx_eof) .stream_closed else (invalid_code orelse (if (cl_bad) .protocol_error else null));
    if (rst_code) |code| {
        s.reset.store(true, .release);
        conn.releaseStreamSlot(s);
        s.rx_cond.broadcast(conn.io);
        s.rx_mu.unlock(conn.io);
        conn.wakeStreamSender(s); // rx_cond can't wake a worker blocked on the send window
        conn.streams_mu.unlock(conn.io);
        rstStreamCode(conn, fh.sid, code);
        if (recordServerResetFlood(conn)) return error.ProtocolError;
        return;
    }
    // Valid trailers: publish to stream, end the request body, and transfer ownership.
    s.rx_trailers = saved_trailers;
    saved_trailers = &.{};
    s.rx_eof = true;
    conn.markStreamHalfClosed(s, H2Stream.close_flag_rx);
    s.rx_cond.broadcast(conn.io);
    s.rx_mu.unlock(conn.io);
    conn.streams_mu.unlock(conn.io);
    conn.noteInboundStreamOpen();
}

/// Launches a connection task: prefers the Io backend (Io.Group.concurrent) to let
/// the backend choose between threads and fibers; falls back to a detached OS thread
/// if the backend has no concurrency support. Increments active_workers on success
/// (tasks decrement on exit); returns false only if both paths fail. f's return type
/// must coerce to Io.Cancelable!void (void satisfies); args is f's ArgsTuple, matching
/// the parameter expectations of Io.Group.concurrent / std.Thread.spawn.
const fallback_thread_stack_size: usize = 512 * 1024;

fn maxFallbackThreads(cfg: Config) usize {
    return @max(@as(usize, 8), (@as(usize, cfg.max_concurrent_streams) *| 2) +| 4);
}

fn reapExitedFallbackThreads(conn: *Connection) void {
    if (conn.fallback_live.load(.acquire) == 0) return;
    while (true) {
        var reaped: ?*FallbackThread = null;
        conn.workers_mu.lockUncancelable(conn.io);
        for (conn.fallback_threads.items, 0..) |ft, i| {
            if (ft.exited.load(.acquire)) {
                reaped = conn.fallback_threads.swapRemove(i);
                _ = conn.fallback_live.fetchSub(1, .acq_rel);
                break;
            }
        }
        conn.workers_mu.unlock(conn.io);
        const ft = reaped orelse break;
        ft.thread.join();
        conn.gpa.destroy(ft);
    }
}

fn spawnFallbackThread(conn: *Connection, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) bool {
    if (!proto2.isThreadedIo(conn.io)) {
        conn.decrementActiveWorkers();
        return false;
    }
    reapExitedFallbackThreads(conn);
    const ft = conn.gpa.create(FallbackThread) catch {
        conn.decrementActiveWorkers();
        return false;
    };
    ft.* = .{};

    const Runner = struct {
        fn run(ft_ptr: *FallbackThread, call_args: std.meta.ArgsTuple(@TypeOf(f))) void {
            const res = @call(.auto, f, call_args);
            if (@typeInfo(@TypeOf(res)) == .error_union) {
                res catch {};
            }
            ft_ptr.exited.store(true, .release);
        }
    };

    const max_fb = maxFallbackThreads(conn.srv.config);
    conn.workers_mu.lockUncancelable(conn.io);
    if (conn.fallback_threads.items.len >= max_fb) {
        conn.workers_mu.unlock(conn.io);
        conn.decrementActiveWorkers();
        conn.gpa.destroy(ft);
        return false;
    }
    conn.fallback_threads.ensureUnusedCapacity(conn.gpa, 1) catch {
        conn.workers_mu.unlock(conn.io);
        conn.decrementActiveWorkers();
        conn.gpa.destroy(ft);
        return false;
    };
    const t = std.Thread.spawn(.{ .stack_size = fallback_thread_stack_size }, Runner.run, .{ ft, args }) catch {
        conn.workers_mu.unlock(conn.io);
        conn.decrementActiveWorkers();
        conn.gpa.destroy(ft);
        return false;
    };
    ft.thread = t;
    conn.fallback_threads.appendAssumeCapacity(ft);
    _ = conn.fallback_live.fetchAdd(1, .acq_rel);
    conn.workers_mu.unlock(conn.io);
    return true;
}

fn spawnTask(conn: *Connection, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) bool {
    _ = conn.active_workers.fetchAdd(1, .acq_rel);
    conn.worker_group.concurrent(conn.io, f, args) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return spawnFallbackThread(conn, f, args),
    };
    return true;
}

/// Registers worker accounting and spawns the per-stream worker task.
/// Returns `false` if refusal tripped `recordServerResetFlood` (`GOAWAY` sent).
fn spawnWorker(conn: *Connection, st: *H2Stream) bool {
    if (spawnTask(conn, runStream, .{st})) return true;
    // Neither a group task nor a fallback thread could start: reclaim the
    // stream. HEADERS were already decoded and acknowledged, so without an
    // explicit RST the peer waits for a response that will never come.
    const sid = st.id;
    const need_slot = !st.rx_eof;
    const sw = st.recv_window;
    rstStreamCode(conn, sid, .refused_stream);
    conn.streams_mu.lockUncancelable(conn.io);
    _ = conn.streams.remove(sid);
    if (need_slot) {
        conn.recordEarlyClosedLocked(sid, @max(@as(i64, 0), sw), true);
    }
    conn.streams_mu.unlock(conn.io);
    conn.recycleStream(st);
    if (recordServerResetFlood(conn)) return false;
    return true;
}

fn buildRequest(arena: std.mem.Allocator, decoded: []const hpack.Header) !types.Request {
    return buildRequestEx(arena, decoded, false);
}

fn buildRequestEx(arena: std.mem.Allocator, decoded: []const hpack.Header, allow_extended_connect: bool) !types.Request {
    var method: []const u8 = "";
    var scheme: []const u8 = "";
    var path: []const u8 = "";
    var authority: []const u8 = "";
    var protocol: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var content_length: ?u64 = null;
    var cookie_idx: ?usize = null;
    var cookie_count: usize = 0;
    var cookie_total_len: usize = 0;
    var prio_count: usize = 0;
    var prio_single: []const u8 = "";
    var prio_total_len: usize = 0;
    var hdrs: std.ArrayList(types.Header) = .empty;
    var saw_regular = false;

    var seen_method = false;
    var seen_scheme = false;
    var seen_path = false;
    var seen_authority = false;
    var seen_protocol = false;

    for (decoded, 0..) |h, idx| {
        if (h.name.len == 0) return error.BadRequest;
        if (!hpack.isStaticSlice(h.value) and !proto2.isValidFieldValue(h.value)) return error.BadRequest;
        if (h.name[0] == ':') {
            if (saw_regular) return error.BadRequest;
            switch (h.name.len) {
                5 => {
                    if (!std.mem.eql(u8, h.name, ":path") or seen_path) return error.BadRequest;
                    seen_path = true;
                    path = h.value;
                },
                7 => {
                    if (std.mem.eql(u8, h.name, ":method")) {
                        if (seen_method) return error.BadRequest;
                        seen_method = true;
                        method = h.value;
                    } else if (std.mem.eql(u8, h.name, ":scheme")) {
                        if (seen_scheme) return error.BadRequest;
                        seen_scheme = true;
                        scheme = h.value;
                    } else return error.BadRequest;
                },
                9 => {
                    if (!std.mem.eql(u8, h.name, ":protocol") or seen_protocol) return error.BadRequest;
                    seen_protocol = true;
                    protocol = h.value;
                },
                10 => {
                    if (!std.mem.eql(u8, h.name, ":authority") or seen_authority) return error.BadRequest;
                    seen_authority = true;
                    authority = h.value;
                },
                else => return error.BadRequest,
            }
            continue;
        }
        if (!saw_regular) {
            saw_regular = true;
            try hdrs.ensureTotalCapacityPrecise(arena, (decoded.len - idx) + @intFromBool(authority.len > 0));
        }
        if (!hpack.isStaticSlice(h.name) and !proto2.isValidFieldName(h.name)) return error.BadRequest;
        if (isConnectionSpecificHeader(h.name)) return error.BadRequest;
        switch (h.name.len) {
            2 => {
                if (std.mem.eql(u8, h.name, "te") and !std.mem.eql(u8, h.value, "trailers")) return error.BadRequest;
            },
            4 => {
                if (std.mem.eql(u8, h.name, "host")) {
                    if (host != null or !proto2.isValidAuthority(h.value)) return error.BadRequest;
                    host = h.value;
                }
            },
            6 => {
                if (std.mem.eql(u8, h.name, "cookie")) {
                    if (cookie_idx != null) {
                        cookie_count += 1;
                        const sep_and_val = std.math.add(usize, 2, h.value.len) catch return error.OutOfMemory;
                        cookie_total_len = std.math.add(usize, cookie_total_len, sep_and_val) catch return error.OutOfMemory;
                        continue;
                    }
                    cookie_idx = hdrs.items.len;
                    cookie_count = 1;
                    cookie_total_len = h.value.len;
                }
            },
            8 => {
                if (std.mem.eql(u8, h.name, "priority")) {
                    if (prio_count == 0) {
                        prio_single = h.value;
                        prio_total_len = h.value.len;
                    } else {
                        const sep_and_val = std.math.add(usize, 2, h.value.len) catch return error.OutOfMemory;
                        prio_total_len = std.math.add(usize, prio_total_len, sep_and_val) catch return error.OutOfMemory;
                    }
                    prio_count += 1;
                }
            },
            14 => {
                if (std.mem.eql(u8, h.name, "content-length")) {
                    const cl = proto2.parseContentLength(h.value) orelse return error.BadRequest;
                    if (content_length) |first| {
                        if (first != cl) return error.BadRequest;
                        continue;
                    }
                    content_length = cl;
                }
            },
            else => {},
        }
        hdrs.appendAssumeCapacity(.{ .name = h.name, .value = h.value });
    }

    if (cookie_count > 1) {
        const joined = try arena.alloc(u8, cookie_total_len);
        var pos: usize = 0;
        var first_cookie = true;
        for (decoded) |h| {
            if (!std.mem.eql(u8, h.name, "cookie")) continue;
            if (!first_cookie) {
                joined[pos] = ';';
                joined[pos + 1] = ' ';
                pos += 2;
            }
            first_cookie = false;
            @memcpy(joined[pos..][0..h.value.len], h.value);
            pos += h.value.len;
        }
        std.debug.assert(pos == cookie_total_len);
        hdrs.items[cookie_idx.?].value = joined;
    }

    const req_priority: StreamPriority = if (prio_count == 0)
        .{}
    else if (prio_count == 1)
        proto2.parsePriorityField(prio_single)
    else blk: {
        const joined_p = try arena.alloc(u8, prio_total_len);
        var ppos: usize = 0;
        var first_p = true;
        for (decoded) |h| {
            if (!std.mem.eql(u8, h.name, "priority")) continue;
            if (!first_p) {
                joined_p[ppos] = ',';
                joined_p[ppos + 1] = ' ';
                ppos += 2;
            }
            first_p = false;
            @memcpy(joined_p[ppos..][0..h.value.len], h.value);
            ppos += h.value.len;
        }
        std.debug.assert(ppos == prio_total_len);
        break :blk proto2.parsePriorityField(joined_p);
    };

    if (!seen_method) return error.BadRequest;
    const is_get_or_post = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "POST");
    if (!is_get_or_post and !proto2.isValidToken(method)) return error.BadRequest;
    const is_connect = !is_get_or_post and method.len == 7 and std.mem.eql(u8, method, "CONNECT");
    const is_plain_connect = is_connect and !seen_protocol;
    if (seen_protocol) {
        if (!allow_extended_connect or !is_connect) return error.BadRequest;
        if (!proto2.isValidToken(protocol.?)) return error.BadRequest;
        if (!seen_authority or !proto2.isValidAuthority(authority)) return error.BadRequest;
    } else if (is_plain_connect) {
        if (seen_scheme or seen_path) return error.BadRequest;
        if (!seen_authority or !proto2.isValidConnectAuthority(authority)) return error.BadRequest;
    }
    if (!is_plain_connect) {
        if (!seen_scheme) return error.BadRequest;
        const is_https_or_http = std.mem.eql(u8, scheme, "https") or std.mem.eql(u8, scheme, "http");
        if (!is_https_or_http and !proto2.isValidScheme(scheme)) return error.BadRequest;
        if (!seen_path or path.len == 0) return error.BadRequest;
        for (path) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.BadRequest;

        const is_http_scheme = is_https_or_http or
            std.ascii.eqlIgnoreCase(scheme, "http") or
            std.ascii.eqlIgnoreCase(scheme, "https") or
            std.ascii.eqlIgnoreCase(scheme, "ws") or
            std.ascii.eqlIgnoreCase(scheme, "wss");
        if (is_http_scheme) {
            const is_asterisk_options = !is_get_or_post and method.len == 7 and std.mem.eql(u8, method, "OPTIONS") and std.mem.eql(u8, path, "*");
            if (path[0] != '/' and !is_asterisk_options) return error.BadRequest;
        }

        if (seen_authority) {
            if (authority.len == 0) {
                if (is_http_scheme or host != null) return error.BadRequest;
            } else if (!proto2.isValidAuthority(authority)) {
                return error.BadRequest;
            }
        }
    }
    if (authority.len > 0) {
        if (host) |existing_host| {
            if (!std.ascii.eqlIgnoreCase(existing_host, authority)) return error.BadRequest;
        } else {
            // No explicit host: synthesize one from :authority so callers that
            // route by host (e.g. a CDN's site lookup) work without extra logic.
            if (hdrs.capacity == 0) {
                try hdrs.ensureTotalCapacityPrecise(arena, 1);
            }
            hdrs.appendAssumeCapacity(.{ .name = "host", .value = authority });
        }
    }

    return .{
        .method = method,
        .scheme = scheme,
        .authority = authority,
        .target = path,
        .minor_version = 0,
        .headers = hdrs.items,
        .content_length = content_length,
        .keep_alive = true,
        .protocol = protocol,
        .priority = req_priority,
    };
}

fn tryRunInline(conn: *Connection, st: *H2Stream, il_fn: types.InlineHandler) bool {
    var h2: H2Sink = .{ .stream = st, .inline_mode = true };
    var res: types.Response = .{
        .arena = st.arena(),
        .sink = h2.sink(),
        .minor_version = 0,
        .suppress_body = std.mem.eql(u8, st.req.method, "HEAD"),
    };
    var ctx: types.Context = .{
        .req = &st.req,
        .res = &res,
        .arena = st.arena(),
        .io = conn.io,
        .userdata = conn.srv.userdata,
        .conn_userdata = conn.conn_userdata,
        .stream_userdata = st.stream_userdata,
        .body_reader = st.bodyReader(),
        .has_body = false,
        .client_ip = conn.client_ip,
        .scheme = conn.scheme,
        .set_deadline_ctx = st,
        .set_deadline_fn = h2SetDeadline,
        .trailers_ctx = st,
        .trailers_fn = h2Trailers,
    };
    defer st.stream_userdata = ctx.stream_userdata;

    const claimed = il_fn(&ctx) catch |err| {
        if (err == error.WouldBlockInline and !res.head_sent and !res.finished) {
            return false;
        }
        if (st.reset.load(.acquire) or conn.closing.load(.acquire)) return true;
        if (st.isDeadlineExpired()) {
            if (!res.finished) {
                st.reset.store(true, .release);
                rstStreamCode(conn, st.id, .cancel);
            }
            return true;
        }
        log.warn("h2 inline handler error: {t}", .{err});
        if (!res.finished) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .internal_error);
        }
        return true;
    };
    if (!claimed and !res.head_sent and !res.finished) {
        return false;
    }
    if (st.reset.load(.acquire) or conn.closing.load(.acquire)) return true;
    if (st.isDeadlineExpired()) {
        if (!res.finished) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .cancel);
        }
        return true;
    }
    res.finish() catch |err| {
        if (err == error.WouldBlockInline and !res.head_sent and !res.finished) {
            return false;
        }
        if (st.reset.load(.acquire) or conn.closing.load(.acquire) or res.finished) return true;
        if (st.isDeadlineExpired()) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .cancel);
            return true;
        }
        log.warn("h2 inline response finish error: {t}", .{err});
        st.reset.store(true, .release);
        rstStreamCode(conn, st.id, .internal_error);
    };
    return true;
}

fn runStream(st: *H2Stream) void {
    const conn = st.conn;
    defer {
        if (!st.has_body and !conn.closing.load(.acquire)) {
            if (st.ever_scheduled.load(.acquire)) {
                conn.send_mu.lockUncancelable(conn.io);
                conn.sched.leaveAndWake(conn.io, st, conn.send_window);
                conn.send_mu.unlock(conn.io);
            }
            conn.releaseStreamSlot(st);
            if (conn.conn_recv_pending_atomic.load(.acquire) > 0) {
                const dc = creditConnEx(conn, 0, true, false);
                if (dc > 0) sendWindowUpdate(conn, 0, dc);
            }
            conn.noteOutboundActivity();
            const pool_limit = conn.workerStreamPoolCap();
            if (pool_limit > 0) {
                if (!st.arena_state.reset(.{ .retain_with_limit = 8 * 1024 })) {
                    _ = st.arena_state.reset(.free_all);
                }
            }
            var pooled = false;
            conn.streams_mu.lockUncancelable(conn.io);
            _ = conn.streams.remove(st.id);
            conn.retireStreamClose(st);
            st.slot_counted = false;
            st.global_shard = null;
            if (pool_limit > 0 and conn.stream_pool_len < pool_limit and !conn.closing.load(.acquire)) {
                conn.stream_pool[conn.stream_pool_len] = st;
                conn.stream_pool_len += 1;
                pooled = true;
            }
            conn.streams_mu.unlock(conn.io);
            if (!pooled) {
                st.rx_buf.deinit(conn.gpa);
                st.arena_state.deinit();
                conn.gpa.destroy(st);
            }
            conn.decrementActiveWorkers();
        } else {
            const early_closed = removeCompletedStream(conn, st);
            if (early_closed and conn.srv.config.reset_early_response_streams and !conn.closing.load(.acquire)) {
                rstStreamCode(conn, st.id, .no_error);
            }
            const leftover: i64 = @intCast(st.rx_buf.len);
            if (!conn.closing.load(.acquire) and (leftover > 0 or conn.conn_recv_pending_atomic.load(.acquire) > 0)) {
                const dc = creditConnEx(conn, leftover, true, false);
                if (dc > 0) sendWindowUpdate(conn, 0, dc);
            }
            if (st.ever_scheduled.load(.acquire)) {
                conn.send_mu.lockUncancelable(conn.io);
                conn.sched.leaveAndWake(conn.io, st, conn.send_window);
                conn.send_mu.unlock(conn.io);
            }
            conn.releaseStreamSlot(st);
            conn.noteOutboundActivity();
            conn.recycleStream(st);
            conn.decrementActiveWorkers();
        }
    }

    var h2: H2Sink = .{ .stream = st };
    var res: types.Response = .{
        .arena = st.arena(),
        .sink = h2.sink(),
        .minor_version = 0,
        .suppress_body = std.mem.eql(u8, st.req.method, "HEAD"),
    };
    var ctx: types.Context = .{
        .req = &st.req,
        .res = &res,
        .arena = st.arena(),
        .io = conn.io,
        .userdata = conn.srv.userdata,
        .conn_userdata = conn.conn_userdata,
        .stream_userdata = st.stream_userdata,
        .body_reader = st.bodyReader(),
        .has_body = st.has_body,
        .client_ip = conn.client_ip,
        .scheme = conn.scheme,
        .set_deadline_ctx = st,
        .set_deadline_fn = h2SetDeadline,
        .trailers_ctx = st,
        .trailers_fn = h2Trailers,
    };

    conn.srv.handler(&ctx) catch |err| {
        // A handler that fails mid-response (HEADERS already sent) can't be
        // salvaged with a clean error response, so RST_STREAM the stream in
        // either case. Skipping the RST when the head is already out leaves the
        // client blocked forever waiting for an END_STREAM that never arrives.
        if (st.reset.load(.acquire) or conn.closing.load(.acquire)) return;
        if (st.isDeadlineExpired()) {
            if (!res.finished) {
                st.reset.store(true, .release);
                rstStreamCode(conn, st.id, .cancel);
            }
            return;
        }
        log.warn("h2 handler error: {t}", .{err});
        if (!res.finished) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .internal_error);
        }
        return;
    };
    // Normal completion: ensure the response head + END_STREAM are emitted, or
    // RST_STREAM(CANCEL) if the deadline expired without the handler finishing
    // the response itself (e.g. via gRPC DEADLINE_EXCEEDED trailers).
    if (st.reset.load(.acquire) or conn.closing.load(.acquire)) return;
    if (st.isDeadlineExpired()) {
        if (!res.finished) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .cancel);
        }
        return;
    }
    res.finish() catch |err| {
        if (st.reset.load(.acquire) or conn.closing.load(.acquire) or res.finished) return;
        if (st.isDeadlineExpired()) {
            st.reset.store(true, .release);
            rstStreamCode(conn, st.id, .cancel);
            return;
        }
        log.warn("h2 response finish error: {t}", .{err});
        st.reset.store(true, .release);
        rstStreamCode(conn, st.id, .internal_error);
    };
}

fn removeCompletedStream(conn: *Connection, st: *H2Stream) bool {
    var early_closed = false;
    conn.streams_mu.lockUncancelable(conn.io);
    _ = conn.streams.remove(st.id);
    conn.retireStreamClose(st);
    // After streams.remove, the reader can no longer deliver DATA/trailers to
    // `st`, so `rx_eof` is stable here.
    if (!st.rx_eof) {
        if (st.response_finished.load(.acquire) and !st.reset.load(.acquire)) {
            conn.recordEarlyClosedLocked(st.id, st.recv_window, false);
            early_closed = true;
        } else if (st.reset.load(.acquire) and !st.peer_reset.load(.acquire)) {
            conn.recordEarlyClosedLocked(st.id, @max(@as(i64, 0), st.recv_window), true);
        }
    }
    conn.streams_mu.unlock(conn.io);
    return early_closed;
}

fn removeStream(conn: *Connection, sid: u31) void {
    conn.streams_mu.lockUncancelable(conn.io);
    _ = conn.streams.remove(sid);
    conn.streams_mu.unlock(conn.io);
}

fn rstStreamCode(conn: *Connection, sid: u31, code: ErrorCode) void {
    var p: [4]u8 = undefined;
    std.mem.writeInt(u32, &p, @backingInt(code), .big);
    conn.cw.frame(.rst_stream, 0, sid, &p) catch {};
}

/// Emits a single WINDOW_UPDATE frame (increment > 0). Best-effort; window
/// values are <= 2^31-1 so `incr` fits in the 31-bit field.
fn sendWindowUpdate(conn: *Connection, sid: u31, incr: i64) void {
    // Increment must fit the 31-bit WINDOW_UPDATE field; a single credit never
    // exceeds the connection/stream window, which is <= 2^31-1.
    std.debug.assert(incr > 0 and incr <= 0x7fff_ffff);
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, @intCast(incr & 0x7fff_ffff), .big);
    conn.cw.frame(.window_update, 0, sid, &wu) catch {};
}

/// Coalesces a stream-level and connection-level WINDOW_UPDATE into a single
/// writer lock acquisition / non-blocking control queue entry whenever non-zero.
fn sendWindowUpdates(conn: *Connection, sid: u31, stream_incr: i64, conn_incr: i64) void {
    if (stream_incr > 0) std.debug.assert(stream_incr <= 0x7fff_ffff);
    if (conn_incr > 0) std.debug.assert(conn_incr <= 0x7fff_ffff);
    conn.cw.writeWindowUpdates(sid, stream_incr, conn_incr);
}

/// Records `amt` consumed/reclaimed connection-level bytes and returns the
/// stream-0 WINDOW_UPDATE increment to emit (adaptive low-water so active
/// streaming handlers never deadlock when other unread streams pin > 50% of
/// `connection_window_size`). Takes `recv_mu` itself — caller must NOT hold it.
fn creditConn(conn: *Connection, amt: i64) i64 {
    return creditConnEx(conn, amt, false, true);
}

/// Like `creditConn`; when `flush_all` is true (e.g. stream completion),
/// flushes all accumulated `conn_recv_pending > 0` regardless of threshold.
/// When `adaptive_low_water` is true (active consumer reads), also flushes
/// once `conn_recv_pending >= conn_recv_window` (half of remaining unbuffered
/// connection capacity); disabled for discarded closed/reset-stream `DATA` so
/// 1-byte closed-stream floods cannot trigger per-frame `WINDOW_UPDATE`s.
fn creditConnEx(conn: *Connection, amt: i64, flush_all: bool, adaptive_low_water: bool) i64 {
    conn.recv_mu.lockUncancelable(conn.io);
    defer conn.recv_mu.unlock(conn.io);
    conn.conn_recv_pending += amt;
    if (conn.conn_recv_pending <= 0) {
        conn.conn_recv_pending_atomic.store(0, .release);
        return 0;
    }
    const threshold = @max(@as(i64, 1), clampConnWindow(conn.srv.config.connection_window_size) >> 1);
    const eof_flush = flush_all and (conn.conn_recv_pending >= small_window_update_threshold or conn.conn_recv_pending >= conn.conn_recv_window);
    if (eof_flush or conn.conn_recv_pending >= threshold or (adaptive_low_water and conn.conn_recv_pending >= conn.conn_recv_window)) {
        const d = conn.conn_recv_pending;
        conn.conn_recv_window += d;
        conn.conn_recv_pending = 0;
        conn.conn_recv_pending_atomic.store(0, .release);
        return d;
    }
    conn.conn_recv_pending_atomic.store(conn.conn_recv_pending, .release);
    return 0;
}

const isConnectionSpecificHeader = proto2.isConnectionSpecificHeader;

// ---------------------------------------------------------------------------
// Tests. Transport-level tests talk raw h2 frames over a plain AF_UNIX
// socketpair — no TLS — so the suite is self-contained and dependency-free.
// ---------------------------------------------------------------------------

const testing = std.testing;

// 0.17 移除 @cImport。测试只用到 socketpair/close/AF_UNIX/SOCK_STREAM 四个 libc 符号，
// 映射到 std.c/std.posix。
const c = struct {
    const socketpair = std.c.socketpair;
    const close = std.c.close;
    const AF_UNIX = std.posix.AF.UNIX;
    const SOCK_STREAM = std.posix.SOCK.STREAM;
};

test "EncoderContext.encodeResponse injects content-length for known-size responses" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var enc = hpack.EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var dec = hpack.Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try enc.encodeResponse(testing.allocator, &out, 200, &.{.{ .name = "content-type", .value = "text/plain" }}, 12);
    const hdrs = try dec.decode(arena, out.items);

    try testing.expectEqual(@as(usize, 3), hdrs.len);
    try testing.expectEqualStrings("text/plain", findHeaderValue(hdrs, "content-type").?);
    try testing.expectEqualStrings("12", findHeaderValue(hdrs, "content-length").?);
}

test "EncoderContext.encodeResponse keeps explicit content-length" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var enc = hpack.EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var dec = hpack.Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try enc.encodeResponse(testing.allocator, &out, 200, &.{.{ .name = "content-length", .value = "99" }}, 12);
    const hdrs = try dec.decode(arena, out.items);

    try testing.expectEqual(@as(usize, 2), hdrs.len);
    try testing.expectEqualStrings("99", findHeaderValue(hdrs, "content-length").?);
}

fn findHeaderValue(headers: []const hpack.Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

test "buildRequest reuses explicit host when it matches authority" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/asset" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "host", .value = "example.com" },
    };

    const req = try buildRequest(arena, &decoded);

    try testing.expectEqualStrings("example.com", req.get("host").?);
    try testing.expectEqual(@as(usize, 1), countHeaders(req.headers, "host"));
}

test "buildRequest rejects conflicting host and authority" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/asset" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "host", .value = "other.example.com" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

fn countHeaders(headers: []const types.Header, name: []const u8) usize {
    var count: usize = 0;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) count += 1;
    }
    return count;
}

test "validateInboundFrame rejects SETTINGS ack with payload" {
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 6, .ftype = .settings, .flags = flag_ack, .sid = 0 }, &[_]u8{ 0, 1, 0, 0, 0, 1 }),
    );
}

test "validateInboundFrame rejects PING on stream" {
    try testing.expectEqual(
        @as(?ErrorCode, .protocol_error),
        validateInboundFrame(.{ .length = 8, .ftype = .ping, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 }),
    );
}

test "validateInboundFrame rejects HEADERS on stream 0" {
    try testing.expectEqual(
        @as(?ErrorCode, .protocol_error),
        validateInboundFrame(.{ .length = 0, .ftype = .headers, .flags = flag_end_headers, .sid = 0 }, &[_]u8{}),
    );
}

test "validateInboundFrame rejects short GOAWAY" {
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 4, .ftype = .goaway, .flags = 0, .sid = 0 }, &[_]u8{ 0, 0, 0, 0 }),
    );
}

test "validateInboundFrame rejects RST_STREAM with the wrong length" {
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 5, .ftype = .rst_stream, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 0, 0, 0 }),
    );
    // A correct 4-byte RST_STREAM is accepted.
    try testing.expectEqual(
        @as(?ErrorCode, null),
        validateInboundFrame(.{ .length = 4, .ftype = .rst_stream, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 0, 0 }),
    );
}

test "validateInboundFrame rejects PRIORITY with the wrong length" {
    try testing.expectEqual(
        @as(?ErrorCode, .frame_size_error),
        validateInboundFrame(.{ .length = 4, .ftype = .priority, .flags = 0, .sid = 1 }, &[_]u8{ 0, 0, 0, 0 }),
    );
}

test "validateInboundFrame accepts normal client SETTINGS" {
    const payload = [_]u8{ 0, 4, 0, 0, 0xff, 0xff };
    try testing.expectEqual(
        @as(?ErrorCode, null),
        validateInboundFrame(.{ .length = payload.len, .ftype = .settings, .flags = 0, .sid = 0 }, &payload),
    );
}

test "buildRequest rejects a malformed content-length" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/upload" },
        .{ .name = "content-length", .value = "not-a-number" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

test "buildRequest rejects pseudo header after regular header" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = ":path", .value = "/late" },
        .{ .name = ":scheme", .value = "https" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

test "buildRequest rejects duplicate pseudo headers" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/dup" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

test "buildRequest rejects connection-specific headers" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/bad" },
        .{ .name = "connection", .value = "keep-alive" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

test "buildRequest rejects te other than trailers" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/bad" },
        .{ .name = "te", .value = "gzip" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

test "buildRequest requires scheme and path" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
    };

    try testing.expectError(error.BadRequest, buildRequest(arena, &decoded));
}

// --- raw-frame transport test helpers ---------------------------------------

const h2_test_body = "Hello plain HTTP/2";

fn h2TestHandler(ctx: *types.Context) anyerror!void {
    try ctx.res.send(200, "text/plain", h2_test_body);
}

fn h2EchoHandler(ctx: *types.Context) anyerror!void {
    var buf: [256]u8 = undefined;
    var total: usize = 0;
    if (ctx.body_reader) |br| {
        while (total < buf.len) {
            const n = try br.read(buf[total..]);
            if (n == 0) break;
            total += n;
        }
    }
    try ctx.res.send(200, "application/octet-stream", buf[0..total]);
}

/// Emits a response head + partial body, then fails — exercises the
/// "handler error after HEADERS sent" path. The driver must RST the stream so
/// the client isn't left waiting for END_STREAM.
fn h2PartialFailHandler(ctx: *types.Context) anyerror!void {
    ctx.res.status(200);
    try ctx.res.header("content-type", "text/plain");
    try ctx.res.write("partial"); // forces HEADERS + DATA out; head_sent = true
    return error.SimulatedHandlerFailure;
}

var saw_deadline = std.atomic.Value(bool).init(false);

/// Arms a short deadline then blocks reading the request body; the deadline
/// watchdog must abort the read with DeadlineExceeded.
fn deadlineReadHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(60 * std.time.ns_per_ms);
    if (ctx.body_reader) |br| {
        var tmp: [64]u8 = undefined;
        while (true) {
            const n = br.read(&tmp) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    saw_deadline.store(true, .release);
                    return err;
                },
                else => return err,
            };
            if (n == 0) break;
        }
    }
    return error.TestUnexpectedResult;
}

var tighten_fired = std.atomic.Value(bool).init(false);
var extend_fired = std.atomic.Value(bool).init(false);

/// Sets a far deadline, then tightens it to a near one, then blocks reading
/// the body. A correct implementation must fire at the "nearer" deadline,
/// not wait for the original far one.
fn tightenDeadlineHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(10 * std.time.ns_per_s); // far
    ctx.setDeadlineIn(80 * std.time.ns_per_ms); // tighten to near
    if (ctx.body_reader) |br| {
        var tmp: [64]u8 = undefined;
        while (true) {
            const n = br.read(&tmp) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    tighten_fired.store(true, .release);
                    return err;
                },
                else => return err,
            };
            if (n == 0) break;
        }
    }
    return error.TestUnexpectedResult;
}

/// Sets a near deadline, then extends it to a far one, then blocks reading
/// the body. A correct implementation must defer to the "farther" deadline:
/// it must not fire within the short window.
fn extendDeadlineHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(80 * std.time.ns_per_ms); // near
    ctx.setDeadlineIn(10 * std.time.ns_per_s); // extend to far
    if (ctx.body_reader) |br| {
        var tmp: [64]u8 = undefined;
        while (true) {
            const n = br.read(&tmp) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    extend_fired.store(true, .release);
                    return err;
                },
                else => return err,
            };
            if (n == 0) break;
        }
    }
    return error.TestUnexpectedResult;
}

/// Sets a far deadline then finishes immediately — the watchdog must be
/// reclaimed promptly, not left idling until the deadline.
fn armLongDeadlineHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(10 * std.time.ns_per_s);
    try ctx.res.send(200, "text/plain", "ok");
}

/// Wraps `fd` as a stream and drives one h2 connection over it (plain, no TLS).
fn serveRawH2OnFd(srv: *Server, fd: std.posix.fd_t) void {
    defer _ = c.close(fd);

    const stream: net.Stream = .{ .socket = .{
        .handle = fd,
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(srv.io, &rbuf);
    var sw = stream.writer(srv.io, &wbuf);
    serveConn(srv, &sr.interface, &sw.interface, null, "https");
}

const TestFrame = struct {
    header: ParsedHeader,
    payload: []u8,

    fn deinit(self: *TestFrame, alloc: std.mem.Allocator) void {
        alloc.free(self.payload);
    }
};

fn readFrameAlloc(alloc: std.mem.Allocator, r: *Io.Reader) !TestFrame {
    var hb: [9]u8 = undefined;
    try r.readSliceAll(&hb);
    const header = parseHeader(&hb);
    const payload = try alloc.alloc(u8, header.length);
    errdefer alloc.free(payload);
    if (payload.len > 0) try r.readSliceAll(payload);
    return .{ .header = header, .payload = payload };
}

fn writeFrame(w: *Io.Writer, ftype: FrameType, flags: u8, sid: u31, payload: []const u8) !void {
    var hb: [9]u8 = undefined;
    putHeader(&hb, payload.len, ftype, flags, sid);
    try w.writeAll(&hb);
    if (payload.len > 0) try w.writeAll(payload);
    try w.flush();
}

/// Reads frames, skipping any that are not of type `want` (settings acks,
/// window updates, ...). Caller frees the returned frame's payload.
fn readFrameOfType(alloc: std.mem.Allocator, r: *Io.Reader, want: FrameType) !TestFrame {
    while (true) {
        var f = try readFrameAlloc(alloc, r);
        if (f.header.ftype == want) return f;
        f.deinit(alloc);
    }
}

fn newSocketPair() ![2]c_int {
    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    return fds;
}

fn peerStream(fd: std.posix.fd_t) net.Stream {
    return .{ .socket = .{
        .handle = fd,
        .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
}

test "http2 raw frame round trip" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join. In the reverse order join blocks for the
    // full idle_timeout_ms (180s) waiting on a server that will never read
    // another frame, since the client only closes after join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();

    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    defer settings.deinit(testing.allocator);
    try testing.expectEqual(FrameType.settings, settings.header.ftype);
    try testing.expectEqual(@as(u31, 0), settings.header.sid);

    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);

    var ack = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    defer ack.deinit(testing.allocator);
    try testing.expectEqual(flag_ack, ack.header.flags);

    var resp = try readFrameAlloc(testing.allocator, &reader.interface);
    defer resp.deinit(testing.allocator);
    try testing.expectEqual(FrameType.headers, resp.header.ftype);
    try testing.expectEqual(@as(u31, 1), resp.header.sid);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dec = hpack.Decoder.init(testing.allocator, our_header_table_size);
    defer dec.deinit();
    const headers = try dec.decode(arena, resp.payload);
    try testing.expectEqualStrings("200", findHeaderValue(headers, ":status").?);
    try testing.expectEqualStrings("text/plain", findHeaderValue(headers, "content-type").?);
    try testing.expectEqualStrings("18", findHeaderValue(headers, "content-length").?);

    var data = try readFrameAlloc(testing.allocator, &reader.interface);
    defer data.deinit(testing.allocator);
    try testing.expectEqual(FrameType.data, data.header.ftype);
    try testing.expectEqual(@as(u31, 1), data.header.sid);
    try testing.expectEqualStrings(h2_test_body, data.payload);
    // Coalesced Response.send attaches END_STREAM directly to the final DATA frame (#41).
    try testing.expectEqual(flag_end_stream, data.header.flags & flag_end_stream);
}

test "h2: handler failure after a partial response RSTs the stream" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2PartialFailHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();

    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    defer settings.deinit(testing.allocator);
    try testing.expectEqual(FrameType.settings, settings.header.ftype);

    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // GET / (bodyless): the handler emits HEADERS + a partial DATA frame, then
    // returns an error.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);

    // Skip the partial HEADERS/DATA; the handler error must surface as a
    // RST_STREAM (internal_error) on stream 1.
    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(usize, 4), rst.payload.len);
    try testing.expectEqual(@backingInt(ErrorCode.internal_error), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "h2: padded DATA delivers the un-padded body (B-5)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2EchoHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join. In the reverse order join blocks for the
    // full idle_timeout_ms (180s) waiting on a server that will never read
    // another frame, since the client only closes after join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    try writeFrame(&writer.interface, .settings, 0, 0, "");

    // POST / with a body: :method POST (idx 3), :scheme http, :path /, authority.
    const req_block = [_]u8{
        0x83, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);

    // DATA with PADDED: [pad_len=3]["hello"][3 pad bytes]. The handler must
    // see exactly "hello".
    const padded = [_]u8{3} ++ "hello".* ++ [_]u8{ 0, 0, 0 };
    try writeFrame(&writer.interface, .data, flag_padded | flag_end_stream, 1, &padded);

    var resp = try readFrameOfType(testing.allocator, &reader.interface, .headers);
    defer resp.deinit(testing.allocator);
    var data = try readFrameOfType(testing.allocator, &reader.interface, .data);
    defer data.deinit(testing.allocator);
    try testing.expectEqualStrings("hello", data.payload);
}

test "h2: CONTINUATION flood is capped with GOAWAY ENHANCE_YOUR_CALM (B-4)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join. In the reverse order join blocks for the
    // full idle_timeout_ms (180s) waiting on a server that will never read
    // another frame, since the client only closes after join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    try writeFrame(&writer.interface, .settings, 0, 0, "");

    // HEADERS without END_HEADERS, then an endless CONTINUATION stream. The
    // server must cut the connection once the accumulated block passes the cap
    // instead of buffering forever.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, 0, 1, &req_block);
    var junk: [4096]u8 = undefined;
    @memset(&junk, 0x00);
    // 256KiB cap / 4KiB per frame = 64 frames; send extra. Writes may start
    // failing once the server closes — that already proves the cut-off.
    var sent: usize = 0;
    while (sent < 80) : (sent += 1) {
        writeFrame(&writer.interface, .continuation, 0, 1, &junk) catch break;
    }

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expect(goaway.payload.len >= 8);
    const code = std.mem.readInt(u32, goaway.payload[4..8], .big);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), code);
}

test "h2: zero-length CONTINUATION flood is capped with GOAWAY ENHANCE_YOUR_CALM" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        // Short head timeout so, before the fix, the reader blocking on the next
        // (never-arriving) frame surfaces fast instead of after the 30s default.
        .config = .{ .head_timeout_ms = 1_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    try writeFrame(&writer.interface, .settings, 0, 0, "");

    // HEADERS without END_HEADERS, then a stream of *empty* CONTINUATION frames.
    // Each adds zero bytes, so max_header_block_bytes never trips; only a
    // frame-count cap stops them (CVE-2024-27316 class). Send well over the cap.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, 0, 1, &req_block);
    var sent: usize = 0;
    while (sent < 400) : (sent += 1) {
        writeFrame(&writer.interface, .continuation, 0, 1, "") catch break;
    }

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expect(goaway.payload.len >= 8);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "h2: SETTINGS_INITIAL_WINDOW_SIZE over 2^31-1 is a connection FLOW_CONTROL_ERROR (B-9)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join. In the reverse order join blocks for the
    // full idle_timeout_ms (180s) waiting on a server that will never read
    // another frame, since the client only closes after join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    // SETTINGS with SETTINGS_INITIAL_WINDOW_SIZE = 0x80000000 (over the max).
    var s: [6]u8 = undefined;
    std.mem.writeInt(u16, s[0..2], set_initial_window_size, .big);
    std.mem.writeInt(u32, s[2..6], 0x8000_0000, .big);
    try writeFrame(&writer.interface, .settings, 0, 0, &s);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expect(goaway.payload.len >= 8);
    try testing.expectEqual(@backingInt(ErrorCode.flow_control_error), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

fn rapidResetFlood(w: *Io.Writer) void {
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    var sid: u31 = 1;
    var i: usize = 0;
    while (i < 400) : (i += 1) {
        writeFrame(w, .headers, flag_end_headers | flag_end_stream, sid, &req_block) catch return;
        var code: [4]u8 = undefined;
        std.mem.writeInt(u32, &code, @backingInt(ErrorCode.cancel), .big);
        writeFrame(w, .rst_stream, 0, sid, &code) catch return;
        sid += 2;
    }
}

test "h2: rapid-reset flood (CVE-2023-44487) is cut off with GOAWAY ENHANCE_YOUR_CALM" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if a spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        // Short idle timeout so, before the fix, the drainer blocking after the
        // flood surfaces fast instead of after the 180s default.
        .config = .{ .idle_timeout_ms = 2_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    try writeFrame(&writer.interface, .settings, 0, 0, "");

    // Flood HEADERS→RST_STREAM pairs from a second thread while the main thread
    // drains responses, so the server's writes never block the connection.
    const sender = try std.Thread.spawn(.{}, rapidResetFlood, .{&writer.interface});
    // Teardown (LIFO): join the server (it closes its fd on return, which errors
    // the sender's in-flight write), then join the sender, then close our end.
    defer _ = c.close(fds[1]);
    defer sender.join();
    defer t.join();

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    try testing.expect(goaway.payload.len >= 8);
    const code = std.mem.readInt(u32, goaway.payload[4..8], .big);
    goaway.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), code);

    // Drain until EOF: lets any worker blocked writing a response flush, so the
    // server can finish draining workers, return, and close its fd — which in
    // turn errors the sender's write so it (and the joins above) complete.
    while (true) {
        var f = readFrameAlloc(testing.allocator, &reader.interface) catch break;
        f.deinit(testing.allocator);
    }
}

test "h2: SETTINGS_MAX_FRAME_SIZE out of range is a connection PROTOCOL_ERROR" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        // Short idle timeout so, before the fix, the server closing on idle
        // surfaces as a fast EOF instead of hanging the test for 180s.
        .config = .{ .idle_timeout_ms = 1_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    // SETTINGS_MAX_FRAME_SIZE = 0 is below the RFC 7540 §6.5.2 minimum (2^14);
    // values outside [16384, 16777215] MUST be a connection PROTOCOL_ERROR.
    // (0 also drove the DATA/HEADERS writers into a zero-length busy loop.)
    var s: [6]u8 = undefined;
    std.mem.writeInt(u16, s[0..2], set_max_frame_size, .big);
    std.mem.writeInt(u32, s[2..6], 0, .big);
    try writeFrame(&writer.interface, .settings, 0, 0, &s);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expect(goaway.payload.len >= 8);
    try testing.expectEqual(@backingInt(ErrorCode.protocol_error), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

// A gRPC-style handler: echoes the (already framed) request body and closes with
// a grpc-status trailer. Exercises request-body streaming (via body_reader) +
// trailer emission.
fn grpcEchoHandler(ctx: *types.Context) anyerror!void {
    const res = ctx.res;
    res.status(200);
    try res.header("content-type", "application/grpc");
    if (ctx.body_reader) |br| {
        var tmp: [1024]u8 = undefined;
        while (true) {
            const n = try br.read(&tmp);
            if (n == 0) break;
            try res.write(tmp[0..n]);
        }
    }
    try res.trailer("grpc-status", "0");
    try res.finish();
}

test "http2 client: gRPC unary echo against the real server (plain transport)" {
    const client_mod = @import("client.zig");

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]); // reap the client end if the spawn below fails

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = grpcEchoHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    // Shutdown is LIFO: close the client end first so the server's read loop
    // sees EOF and exits, then join. In the reverse order join blocks for the
    // full idle_timeout_ms (180s) waiting on a server that will never read
    // another frame, since the client only closes after join.
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit();

    const req_headers = [_]hpack.Header{
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "te", .value = "trailers" },
    };
    const cstream = try client.openStream(.{ .path = "/svc.Test/Echo", .headers = &req_headers }, false);
    const framed_ping = [_]u8{ 0, 0, 0, 0, 4, 'p', 'i', 'n', 'g' };
    try cstream.send(&framed_ping, true);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var got_status: ?[]const u8 = null;
    var got_data: ?[]const u8 = null;
    var got_grpc_status: ?[]const u8 = null;
    var done = false;
    var iters: usize = 0;
    while (!done and iters < 16) : (iters += 1) {
        switch (try cstream.readEvent(arena)) {
            .headers => |h| {
                if (findHeaderValue(h.headers, ":status")) |s| got_status = s;
                if (findHeaderValue(h.headers, "grpc-status")) |s| got_grpc_status = s;
                if (h.end_stream) done = true;
            },
            .data => |d| {
                got_data = d.payload;
                if (d.end_stream) done = true;
            },
            .rst, .goaway => return error.UnexpectedStreamEnd,
        }
    }
    try testing.expectEqualStrings("200", got_status.?);
    try testing.expectEqualStrings(&framed_ping, got_data.?);
    try testing.expectEqualStrings("0", got_grpc_status.?);
}

test "h2 client: close() reclaims finished streams (no leak)" {
    const client_mod = @import("client.zig");

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Open several streams, drain each to end-of-stream, then close() it.
    var n: usize = 0;
    while (n < 5) : (n += 1) {
        const s = try client.openStream(.{ .path = "/x", .method = "GET" }, true);
        drain: while (true) {
            const ev = s.readEvent(arena) catch |e| switch (e) {
                error.EndOfStream => break :drain,
                else => return e,
            };
            switch (ev) {
                .data => |d| if (d.end_stream) break :drain,
                .headers => |h| if (h.end_stream) break :drain,
                .rst, .goaway => return error.UnexpectedStreamEnd,
            }
        }
        s.close();
    }

    // Every opened stream was close()d, so none must linger in the registry.
    // Before the fix, finished streams were only reclaimed at Client.deinit.
    client.streams_mu.lockUncancelable(testing.io);
    const remaining = client.streams.count();
    client.streams_mu.unlock(testing.io);
    try testing.expectEqual(@as(usize, 0), remaining);
}

test "h2: response finish() is idempotent (exactly one END_STREAM trailer)" {
    // grpcEchoHandler sets a trailer and calls finish() itself; runStream then
    // calls finish() again. finish() must be idempotent — a duplicate END_STREAM
    // (a second trailers HEADERS) is a stream/protocol error. Sending GOAWAY
    // right after the request makes the server drain the worker (so every
    // response frame is written) and then close, giving the reader a clean EOF.
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = grpcEchoHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    defer settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);
    try writeFrame(&writer.interface, .goaway, 0, 0, &@as([8]u8, @splat(0)));

    var end_stream: usize = 0;
    while (true) {
        var f = readFrameAlloc(testing.allocator, &reader.interface) catch break; // EOF when server closes
        defer f.deinit(testing.allocator);
        // flag_end_stream (0x1) collides with flag_ack on SETTINGS; only
        // HEADERS/DATA may carry END_STREAM, so restrict the count to those.
        switch (f.header.ftype) {
            .headers, .data => if (f.header.flags & flag_end_stream != 0) {
                end_stream += 1;
            },
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, 1), end_stream);
}

test "h2: server advertises configured SETTINGS" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .max_concurrent_streams = 7, .max_frame_size = 65536, .initial_window_size = 131072 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var wbuf: [128]u8 = undefined;
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();

    var rbuf: [256]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var s = try readFrameAlloc(testing.allocator, &reader.interface);
    defer s.deinit(testing.allocator);
    try testing.expectEqual(FrameType.settings, s.header.ftype);

    var max_concurrent: ?u32 = null;
    var max_frame: ?u32 = null;
    var init_window: ?u32 = null;
    var i: usize = 0;
    while (i + 6 <= s.payload.len) : (i += 6) {
        const id = std.mem.readInt(u16, s.payload[i..][0..2], .big);
        const val = std.mem.readInt(u32, s.payload[i + 2 ..][0..4], .big);
        switch (id) {
            set_max_concurrent_streams => max_concurrent = val,
            set_max_frame_size => max_frame = val,
            set_initial_window_size => init_window = val,
            else => {},
        }
    }
    try testing.expectEqual(@as(u32, 7), max_concurrent.?);
    try testing.expectEqual(@as(u32, 65536), max_frame.?);
    try testing.expectEqual(@as(u32, 131072), init_window.?);
}

test "h2 client: cancel() sends RST_STREAM(CANCEL) on the stream" {
    const client_mod = @import("client.zig");
    const fds = try newSocketPair();
    defer {
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
    }

    // Client writes on fds[1]; we read its raw output on fds[0].
    var crbuf: [256]u8 = undefined;
    var cwbuf: [256]u8 = undefined;
    var cr = peerStream(fds[1]).reader(testing.io, &crbuf);
    var cw = peerStream(fds[1]).writer(testing.io, &cwbuf);
    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &cr.interface, &cw.interface);
    defer client.deinit();
    const cstream = try client.openStream(.{ .path = "/svc/X/Y" }, false);
    try cstream.cancel();

    var srbuf: [256]u8 = undefined;
    var sr = peerStream(fds[0]).reader(testing.io, &srbuf);
    var pre: [preface.len]u8 = undefined;
    try sr.interface.readSliceAll(&pre); // skip client connection preface
    var rst = try readFrameOfType(testing.allocator, &sr.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(usize, 4), rst.payload.len);
    try testing.expectEqual(@backingInt(ErrorCode.cancel), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "h2: per-RPC deadline aborts a blocked body read" {
    saw_deadline.store(false, .release);
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = deadlineReadHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    defer settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    // No END_STREAM → the handler blocks on body_reader until the deadline fires.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);

    // Deadline is 60ms; wait past it for the watchdog to abort the read.
    Io.sleep(testing.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(saw_deadline.load(.acquire));
}

/// Shared body for the concurrent-streams tests: open a stream, send a body,
/// read the echo to end-of-stream, and bump `ok` if it round-tripped. `cli` is
/// `anytype` so this stays a module-level helper without importing client.zig
/// at module scope — the type resolves at each test's call site.
fn echoStreamWorker(cli: anytype, idx: usize, ok: *std.atomic.Value(u32)) void {
    var body_buf: [40]u8 = undefined;
    const body = std.fmt.bufPrint(&body_buf, "stream {d}", .{idx}) catch return;
    const s = cli.openStream(.{ .path = "/echo", .method = "POST" }, false) catch return;
    s.send(body, true) catch return;
    var arena_state = std.heap.ArenaAllocator.init(cli.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var got = std.ArrayList(u8).empty;
    defer got.deinit(cli.gpa);
    while (true) {
        const ev = s.readEvent(arena) catch return;
        switch (ev) {
            .data => |d| {
                got.appendSlice(cli.gpa, d.payload) catch return;
                if (d.end_stream) break;
            },
            .headers => |h| if (h.end_stream) break,
            .rst, .goaway => return,
        }
    }
    if (std.mem.eql(u8, got.items, body)) {
        _ = ok.fetchAdd(1, .acq_rel);
        s.close();
    }
}

fn runConcurrentEchoStreams(comptime N: usize) !void {
    const client_mod = @import("client.zig");
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2EchoHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    // Sized to comfortably hold N concurrent streams' frames.
    var rbuf: [16384]u8 = undefined;
    var wbuf: [16384]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit(); // must stop the client reader before fds[1] closes

    var success = std.atomic.Value(u32).init(0);
    var threads: [N]std.Thread = undefined;
    for (0..N) |i| threads[i] = std.Thread.spawn(.{}, echoStreamWorker, .{ &client, i, &success }) catch return;
    for (threads) |th| th.join();
    try testing.expectEqual(@as(u32, N), success.load(.acquire));
}

test "h2 client: multiplexes concurrent streams over one connection" {
    try runConcurrentEchoStreams(4);
}

test "h2: server serves many concurrent streams via group workers and drains cleanly" {
    try runConcurrentEchoStreams(16);
}

test "h2: worker spawn falls back to a thread when the Io backend has no concurrency" {
    // A backend whose `concurrent`/`groupConcurrent` always return
    // ConcurrencyUnavailable, forcing spawnTask down its std.Thread fallback.
    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .head_timeout_ms = 0, .write_timeout_ms = 0, .idle_timeout_ms = 0 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(io, &rbuf);
    var writer = peerStream(fds[1]).writer(io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);

    // The worker ran via the fallback thread, so the response still arrives.
    var resp = try readFrameOfType(testing.allocator, &reader.interface, .headers);
    defer resp.deinit(testing.allocator);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var dec = hpack.Decoder.init(testing.allocator, our_header_table_size);
    defer dec.deinit();
    const hs = try dec.decode(arena.allocator(), resp.payload);
    try testing.expectEqualStrings("200", findHeaderValue(hs, ":status").?);
}

test "h2: tightening a deadline fires at the earlier time (no regression)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = tightenDeadlineHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    // No END_STREAM → the handler blocks on body_reader until the (tightened) deadline fires.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);

    // The tightened deadline is 80ms; wait well past it but well below 10s.
    // If the implementation degenerates to only honoring the first (10s)
    // deadline, it will not have fired yet here → test fails.
    Io.sleep(testing.io, .{ .nanoseconds = 400 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(tighten_fired.load(.acquire));
}

test "h2: extending a deadline pushes the timeout later (no regression)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = extendDeadlineHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);

    // The extended deadline is 10s; wait well past the original 80ms but well
    // below 10s. A correct implementation must NOT have fired yet here (the
    // watchdog re-waits on the later deadline); if it degenerates to only
    // honoring the first (80ms) deadline, it will have fired already → fails.
    Io.sleep(testing.io, .{ .nanoseconds = 400 * std.time.ns_per_ms }, .awake) catch {};
    try testing.expect(!extend_fired.load(.acquire));
}

test "h2: deadline watchdog is reclaimed promptly when the handler finishes early" {
    const fds = try newSocketPair();
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = armLongDeadlineHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });

    // `shut` guard: if any `try` fails, the defer performs close+join;
    // the success path closes+joins explicitly and sets it true first.
    var shut = false;
    defer if (!shut) {
        _ = c.close(fds[1]);
        t.join();
    };

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameAlloc(testing.allocator, &reader.interface);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    // END_STREAM: no body, so the handler returns immediately.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);

    // Read the response's END_STREAM to confirm the handler has finished.
    var saw_end = false;
    while (!saw_end) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if ((f.header.flags & flag_end_stream) != 0 and
            (f.header.ftype == .data or f.header.ftype == .headers)) saw_end = true;
    }

    // Close the client side → server readLoop sees EOF → drainWorkers. Time the close+join.
    // If the watchdog can only sleep until the 10s deadline, the worker would be
    // stuck in its cleanup defer for ~10s, and join would be dragged along with it.
    const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    shut = true;
    _ = c.close(fds[1]);
    t.join();
    const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2000);
}

/// Reads the full request body in small chunks and echoes each — exercises
/// many credit rounds under a small window.
fn flowEchoHandler(ctx: *types.Context) anyerror!void {
    ctx.res.status(200);
    try ctx.res.header("content-type", "application/octet-stream");
    if (ctx.body_reader) |br| {
        var tmp: [64]u8 = undefined;
        while (true) {
            const n = try br.read(&tmp);
            if (n == 0) break;
            try ctx.res.write(tmp[0..n]);
        }
    }
    try ctx.res.finish();
}

test "h2 client: partial queue drain frees the remaining buffered items (q_head)" {
    // Guards the head-index dequeue: readEvent frees the items it consumes and
    // freeQueued frees only [q_head..]. If a stream is torn down while some items
    // were consumed and others are still buffered, there must be no double-free
    // (of consumed items) and no leak (of buffered ones) — testing.allocator
    // flags either.
    const client_mod = @import("client.zig");
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = flowEchoHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit(); // frees the partially-drained stream via freeQueued([q_head..])

    const s = try client.openStream(.{ .path = "/x", .method = "POST" }, false);
    try s.send("hello", true);
    // Let the whole response (HEADERS + DATA + END_STREAM) queue up, then read
    // only the first event so later items stay buffered (q_head > 0 at deinit).
    Io.sleep(testing.io, .{ .nanoseconds = 80 * std.time.ns_per_ms }, .awake) catch {};
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    _ = try s.readEvent(arena.allocator());
}

test "h2: small-window body streams end-to-end without RST (credit on consume)" {
    const client_mod = @import("client.zig");
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = flowEchoHandler,
        .config = .{ .initial_window_size = 256 }, // small stream window
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit();

    // The client's reader thread applies the server's advertised
    // SETTINGS_INITIAL_WINDOW_SIZE asynchronously; wait for it so `send`
    // below flow-controls against the real (small) window instead of racing
    // ahead with the client's default (65535) and tripping the new stream
    // overflow RST on a spurious over-large first DATA frame.
    var waited: usize = 0;
    while (client.peer_initial_window.load(.acquire) != srv.config.initial_window_size) : (waited += 1) {
        if (waited > 2000) return error.SettingsNotApplied;
        Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Body larger than the window → forces several credit rounds.
    var body: [1024]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @intCast(i & 0xff);
    const s = try client.openStream(.{ .path = "/echo", .method = "POST" }, false);
    try s.send(&body, true);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var got = std.ArrayList(u8).empty;
    defer got.deinit(testing.allocator);
    while (true) {
        switch (try s.readEvent(arena)) {
            .data => |d| {
                try got.appendSlice(testing.allocator, d.payload);
                if (d.end_stream) break;
            },
            .headers => |h| if (h.end_stream) break,
            .rst, .goaway => return error.UnexpectedStreamEnd, // backpressure must not RST
        }
    }
    try testing.expectEqualSlices(u8, &body, got.items);
    s.close();
}

test "h2: server emits a stream WINDOW_UPDATE after the handler consumes" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = flowEchoHandler,
        .config = .{ .initial_window_size = 256 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    // HEADERS (no END_STREAM) then a full-window DATA frame; handler drains it,
    // so the server must credit the stream back via a WINDOW_UPDATE.
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);
    var payload: [256]u8 = @splat('x');
    try writeFrame(&writer.interface, .data, 0, 1, &payload);

    // readFrameOfType only filters by frame type, and the connection-level
    // WINDOW_UPDATE (sid 0) is always emitted synchronously in handleData
    // before any stream-level credit, so skip sid-0 frames to find the
    // stream-level one this test is actually asserting on.
    var wu: TestFrame = while (true) {
        var f = try readFrameOfType(testing.allocator, &reader.interface, .window_update);
        if (f.header.sid != 0) break f;
        f.deinit(testing.allocator);
    };
    defer wu.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), wu.header.sid); // stream-level credit
    const incr = std.mem.readInt(u32, wu.payload[0..4], .big) & 0x7fff_ffff;
    try testing.expect(incr > 0);
}

test "h2: inbound stream flow control resets on window overflow" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = flowEchoHandler,
        .config = .{ .initial_window_size = 100 }, // tiny window
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);
    // 200 bytes > 100-byte advertised window → FLOW_CONTROL_ERROR on the stream.
    var payload: [200]u8 = @splat('y');
    try writeFrame(&writer.interface, .data, 0, 1, &payload);

    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.flow_control_error)), std.mem.readInt(u32, rst.payload[0..4], .big));
}

/// Sleeps without reading the request body, then responds — leaves the body
/// unconsumed so connection-level accounting is exercised.
fn sleepNoReadHandler(ctx: *types.Context) anyerror!void {
    Io.sleep(ctx.io, .{ .nanoseconds = 300 * std.time.ns_per_ms }, .awake) catch {};
    try ctx.res.send(200, "text/plain", "ok");
}

/// Ignores the request body entirely and responds immediately.
fn ignoreBodyHandler(ctx: *types.Context) anyerror!void {
    try ctx.res.send(200, "text/plain", "ok");
}

test "h2: inbound connection flow control GOAWAYs on window overflow" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = sleepNoReadHandler,
        // Large per-stream window so the STREAM window can't trip first;
        // connection window stays at the RFC floor 65535 (no startup enlarge).
        .config = .{ .initial_window_size = 1 << 20, .connection_window_size = 65535 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [65600]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    const req_block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);
    // Send 65536 bytes (> 65535 conn window) in 16384-byte frames; handler never
    // reads, so no credit comes back → connection window goes negative.
    var chunk: [16384]u8 = @splat('z');
    var sent: usize = 0;
    while (sent < 65536) : (sent += chunk.len) try writeFrame(&writer.interface, .data, 0, 1, &chunk);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.flow_control_error)), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "h2: connection window is returned when a handler skips the body (no leak)" {
    const client_mod = @import("client.zig");
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = ignoreBodyHandler, // never reads the body
        // Small connection window so a leak would exhaust it within a few streams.
        .config = .{ .connection_window_size = 65535 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    var client: client_mod.Client = undefined;
    try client.init(testing.io, testing.allocator, &reader.interface, &writer.interface);
    defer client.deinit();

    var body: [32 * 1024]u8 = @splat('b');
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    // 10 streams × 32 KiB = 320 KiB total, far beyond the 65535 conn window.
    // Without teardown/discard credit the client's connection send window would
    // be exhausted after ~2 streams and this would hang. It must not.
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        const s = try client.openStream(.{ .path = "/x", .method = "POST" }, false);
        try s.send(&body, true);
        while (true) {
            switch (try s.readEvent(arena_state.allocator())) {
                .data => |d| if (d.end_stream) break,
                .headers => |h| if (h.end_stream) break,
                .rst, .goaway => return error.UnexpectedStreamEnd,
            }
        }
        s.close();
    }
}

// Canonical request block: :method GET, :scheme http, :path /, :authority www.example.com
const trailers_req_block = [_]u8{
    0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

fn readFrameWith(alloc: std.mem.Allocator, r: *Io.Reader, want: FrameType, sid: u31) !TestFrame {
    while (true) {
        var f = try readFrameAlloc(alloc, r);
        if (f.header.ftype == want and f.header.sid == sid) return f;
        f.deinit(alloc);
    }
}

test "h2: request trailers are accepted; connection survives for later streams" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = flowEchoHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Stream 1: HEADERS (no END_STREAM) + DATA + trailing HEADERS (END_STREAM + a field).
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    try writeFrame(&writer.interface, .data, 0, 1, "body");
    var tblock: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeTrailers(arena, &tblock, &[_]hpack.Header{.{ .name = "x-sum", .value = "1" }});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, tblock.items);

    // Stream 3: a later, independent bodyless request. On the pre-fix code the
    // trailing HEADERS above GOAWAYs the connection, so stream 3 never gets a
    // response and the read below hits EOF. On the fixed code the connection
    // survives and stream 3 is answered.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);

    var dec = hpack.Decoder.init(testing.allocator, our_header_table_size);
    defer dec.deinit();
    const hs = while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .headers) {
            const d = try dec.decode(arena, f.payload);
            if (f.header.sid == 3) break d;
        }
    };
    try testing.expectEqualStrings("200", findHeaderValue(hs, ":status").?);
}

test "h2: trailing HEADERS without END_STREAM resets the stream (protocol_error)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = flowEchoHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    try writeFrame(&writer.interface, .data, 0, 1, "body");
    var tblock: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeTrailers(arena_state.allocator(), &tblock, &[_]hpack.Header{.{ .name = "x-sum", .value = "1" }});
    // Second HEADERS WITHOUT END_STREAM → not valid trailers.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, tblock.items);

    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "h2: trailers containing a pseudo-header reset the stream (protocol_error)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = flowEchoHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    try writeFrame(&writer.interface, .data, 0, 1, "body");
    // Trailers must not contain pseudo-headers; include ":method" to violate that.
    var tblock: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeTrailersUnchecked(arena_state.allocator(), &tblock, &[_]hpack.Header{.{ .name = ":method", .value = "GET" }});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, tblock.items);

    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "h2: HEADERS on a closed stream is RST(STREAM_CLOSED), not GOAWAY" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // Stream 1: complete a bodyless request and drain its response to END_STREAM,
    // so the handler has finished (stream closing/closed).
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = f.header.flags & flag_end_stream != 0 and (f.header.ftype == .data or f.header.ftype == .headers);
        f.deinit(testing.allocator);
        if (es) break;
    }
    // A fresh HEADERS on the now-closed stream 1: RST(STREAM_CLOSED), connection alive.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.stream_closed)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // Connection must stay alive for subsequent stream 3.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);
    var ok3 = false;
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = f.header.sid == 3 and f.header.flags & flag_end_stream != 0 and (f.header.ftype == .data or f.header.ftype == .headers);
        f.deinit(testing.allocator);
        if (es) {
            ok3 = true;
            break;
        }
    }
    try testing.expect(ok3);
}

/// Responds with the value of `x-marker`, or "MISSING" — a probe for whether a
/// header block decoded against the expected HPACK dynamic table.
fn markerHandler(ctx: *types.Context) anyerror!void {
    if (ctx.body_reader) |br| {
        var tmp: [64]u8 = undefined;
        while (true) {
            const n = try br.read(&tmp);
            if (n == 0) break;
        }
    }
    try ctx.res.send(200, "text/plain", ctx.req.get("x-marker") orelse "MISSING");
}

test "h2: a stream refused at max_concurrent_streams still advances the HPACK decoder" {
    // HPACK's dynamic table is connection state built from every block in wire
    // order, whether or not we serve the stream. Refusing without decoding left
    // our table one entry behind the peer's, and every later indexed reference
    // on the connection silently resolved to the wrong field.
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .max_concurrent_streams = 1, .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // Stream 1: no END_STREAM, so its handler blocks on the body and the stream
    // holds the connection's only concurrency slot.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);

    // Stream 3: refused for lack of a slot. Its block carries a literal with
    // incremental indexing, so a correctly-synced decoder gains dynamic entry
    // 62 = (x-marker, zzz) even though nothing serves the stream.
    const marker_block = [_]u8{ 0x82, 0x86, 0x84, 0x40, 0x08 } ++ "x-marker".* ++ [_]u8{0x03} ++ "zzz".*;
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &marker_block);
    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 3), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.refused_stream)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // Free the slot by ending stream 1, then drain its response.
    try writeFrame(&writer.interface, .data, flag_end_stream, 1, "");
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = (f.header.ftype == .data or f.header.ftype == .headers) and f.header.flags & flag_end_stream != 0;
        f.deinit(testing.allocator);
        if (es) break;
    }

    // Stream 5 references dynamic index 62. In sync that is (x-marker, zzz);
    // with the refused block skipped it is stream 1's (:authority, ...) and the
    // handler sees no marker at all.
    const indexed_block = [_]u8{ 0x82, 0x86, 0x84, 0x80 | 62 };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, &indexed_block);
    var data = try readFrameWith(testing.allocator, &reader.interface, .data, 5);
    defer data.deinit(testing.allocator);
    try testing.expectEqualStrings("zzz", data.payload);
}

test "h2: HEADERS whose padding exceeds the payload is a connection PROTOCOL_ERROR" {
    // Previously a bare `return`: no response on the stream (the peer waits
    // forever) and the block was never decoded, desyncing HPACK.
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .idle_timeout_ms = 2_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");

    // PADDED with a pad length of 200 over a 21-byte payload.
    const padded = [_]u8{200} ++ trailers_req_block;
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream | flag_padded, 1, &padded);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "buildRequest rejects an uppercase field name" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/x" },
        .{ .name = "X-Smuggled", .value = "1" }, // malformed: RFC 9113 §8.2.1
    };

    try testing.expectError(error.BadRequest, buildRequest(arena_state.allocator(), &decoded));
}

test "h2: a client-sent PUSH_PROMISE is a connection PROTOCOL_ERROR" {
    // RFC 9113 §6.6: a client cannot push (and we advertise ENABLE_PUSH=0).
    // The frame also carries a header-block fragment: dropping it silently
    // leaves our HPACK table one block behind the peer's.
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .idle_timeout_ms = 2_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // PUSH_PROMISE (promised stream 2) carrying a one-byte block fragment.
    var pp: [5]u8 = undefined;
    std.mem.writeInt(u32, pp[0..4], 2, .big);
    pp[4] = 0x88; // indexed-field: :status 200
    try writeFrame(&writer.interface, .push_promise, flag_end_headers, 0, &pp);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "h2: DATA on an idle stream is a connection PROTOCOL_ERROR" {
    // DATA on an id we never opened was silently dropped (window credited
    // back, no error), letting a peer stream garbage on idle ids forever.
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .idle_timeout_ms = 2_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // No stream was ever opened: sid 1 is idle.
    try writeFrame(&writer.interface, .data, 0, 1, "xxxx");

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "h2: DATA on a closed stream gets RST(STREAM_CLOSED) and keeps the connection" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // Complete stream 1 (bodyless GET) and drain its response to END_STREAM.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = (f.header.ftype == .data or f.header.ftype == .headers) and f.header.flags & flag_end_stream != 0;
        f.deinit(testing.allocator);
        if (es) break;
    }

    // DATA on the now-closed stream: a stream error, not a connection one.
    try writeFrame(&writer.interface, .data, 0, 1, "xxxx");
    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.stream_closed)), std.mem.readInt(u32, rst.payload[0..4], .big));
}

test "h2: SETTINGS_INITIAL_WINDOW_SIZE that overflows a stream window is a connection FLOW_CONTROL_ERROR" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var settings = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    settings.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // Keep stream 1 open: no END_STREAM, so its handler blocks reading the body.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    // Push stream 1's send window to exactly 2^31-1, then raise the initial
    // window by one: the delta shifts every open stream past the ceiling
    // (RFC 7540 §6.9.2).
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff - 65535, .big);
    try writeFrame(&writer.interface, .window_update, 0, 1, &wu);
    var iw: [6]u8 = undefined;
    putSetting(&iw, set_initial_window_size, 65536);
    try writeFrame(&writer.interface, .settings, 0, 0, &iw);

    var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.flow_control_error)), std.mem.readInt(u32, goaway.payload[4..8], .big));
}

test "buildRequest rejects conflicting duplicate content-length" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/x" },
        .{ .name = "content-length", .value = "7" },
        .{ .name = "content-length", .value = "8" }, // differs: smuggling
    };

    try testing.expectError(error.BadRequest, buildRequest(arena_state.allocator(), &decoded));
}

test "buildRequest accepts identical duplicate content-length" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const decoded = [_]hpack.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/x" },
        .{ .name = "content-length", .value = "7" },
        .{ .name = "content-length", .value = "7" },
    };

    const req = try buildRequest(arena_state.allocator(), &decoded);
    try testing.expectEqual(@as(u64, 7), req.content_length.?);
    // The duplicate is deduplicated on the wire field list too: forwarding
    // both copies invites a size-confusion on any downstream hop.
    try testing.expectEqual(@as(usize, 1), countHeaders(req.headers, "content-length"));
}

test "buildRequest rejects CTL octets in field names and values" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();

    const base = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/x" },
    };
    {
        var decoded = base ++ [_]hpack.Header{.{ .name = "x-bad", .value = "a\r\nb" }};
        try testing.expectError(error.BadRequest, buildRequest(arena_state.allocator(), &decoded));
    }
    {
        var decoded = base ++ [_]hpack.Header{.{ .name = "x-ba\x00d", .value = "ok" }};
        try testing.expectError(error.BadRequest, buildRequest(arena_state.allocator(), &decoded));
    }
    // Pseudo-header values are scanned too: CRLF in :path is the same
    // injection primitive against an HTTP/1 hop.
    {
        var decoded = base ++ [_]hpack.Header{.{ .name = ":path", .value = "/x\r\nGET / HTTP/1.1" }};
        try testing.expectError(error.BadRequest, buildRequest(arena_state.allocator(), &decoded));
    }
}

fn nextFrameWithin(a: std.mem.Allocator, r: *Io.Reader, fd: c_int, ms: i32) !?TestFrame {
    if (r.bufferedLen() == 0) {
        var pfd = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        if ((try std.posix.poll(&pfd, ms)) == 0) return null;
    }
    return try readFrameAlloc(a, r);
}

fn rawHandshake(reader: *Io.Reader, writer: *Io.Writer) !void {
    try writer.writeAll(preface);
    try writer.flush();
    var settings = try readFrameAlloc(testing.allocator, reader);
    settings.deinit(testing.allocator);
    try writeFrame(writer, .settings, 0, 0, "");
    try writeFrame(writer, .settings, flag_ack, 0, "");
}

fn deadlinePropagateHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(60 * std.time.ns_per_ms);
    var tmp: [64]u8 = undefined;
    _ = try ctx.body_reader.?.read(&tmp);
}

fn deadlineSwallowHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(60 * std.time.ns_per_ms);
    var tmp: [64]u8 = undefined;
    _ = ctx.body_reader.?.read(&tmp) catch return;
}

fn deadlineTrailersHandler(ctx: *types.Context) anyerror!void {
    ctx.setDeadlineIn(60 * std.time.ns_per_ms);
    var tmp: [64]u8 = undefined;
    _ = ctx.body_reader.?.read(&tmp) catch |err| {
        if (err == error.DeadlineExceeded) {
            ctx.res.status(200);
            try ctx.res.trailer("grpc-status", "4");
            try ctx.res.finish();
            return;
        }
        return err;
    };
}

test "h2: expired per-RPC deadline closes the stream with RST_STREAM(CANCEL) (#16)" {
    inline for (.{ deadlinePropagateHandler, deadlineSwallowHandler }) |h| {
        const fds = try newSocketPair();
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h, .config = .{} };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);

        var rst_code: ?u32 = null;
        for (0..20) |_| {
            const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
            var f = maybe orelse continue;
            defer f.deinit(testing.allocator);
            if (f.header.sid == 1 and f.header.ftype == .rst_stream) {
                rst_code = std.mem.readInt(u32, f.payload[0..4], .big);
                break;
            }
        }
        try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.cancel)), rst_code);
    }
}

test "h2: handler catching DeadlineExceeded can still finish with trailers (#16)" {
    const fds = try newSocketPair();
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = deadlineTrailersHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);

    var saw_end_headers = false;
    var saw_rst = false;
    for (0..20) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 50) catch break;
        var f = maybe orelse {
            if (saw_end_headers) break;
            continue;
        };
        defer f.deinit(testing.allocator);
        if (f.header.sid != 1) continue;
        if (f.header.ftype == .headers and f.header.flags & flag_end_stream != 0) saw_end_headers = true;
        if (f.header.ftype == .rst_stream) saw_rst = true;
    }
    try testing.expect(saw_end_headers);
    try testing.expect(!saw_rst);
}

fn goawayWaitReadHandler(ctx: *types.Context) anyerror!void {
    Io.sleep(ctx.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    var buf: [64]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = try ctx.body_reader.?.read(buf[total..]);
        if (n == 0) break;
        total += n;
    }
    try ctx.res.send(200, "text/plain", buf[0..total]);
}

fn goawayWaitWriteHandler(ctx: *types.Context) anyerror!void {
    Io.sleep(ctx.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try ctx.res.send(200, "text/plain", "pong");
}

fn runGracefulGoawayCase(comptime with_body: bool) !void {
    const fds = try newSocketPair();
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = if (with_body) goawayWaitReadHandler else goawayWaitWriteHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    if (with_body) {
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        try writeFrame(&writer.interface, .data, flag_end_stream, 1, "hello");
    } else {
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    }
    var goaway: [8]u8 = @splat(0);
    std.mem.writeInt(u32, goaway[0..4], 1, .big); // NO_ERROR
    try writeFrame(&writer.interface, .goaway, 0, 0, &goaway);

    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    for (0..30) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype != .data or f.header.sid != 1) continue;
        @memcpy(body[body_len..][0..f.payload.len], f.payload);
        body_len += f.payload.len;
        if (f.header.flags & flag_end_stream != 0) {
            ended = true;
            break;
        }
    }
    try testing.expect(ended);
    try testing.expectEqualStrings(if (with_body) "hello" else "pong", body[0..body_len]);
}

test "h2: peer graceful GOAWAY drains in-flight stream with buffered body (#17)" {
    try runGracefulGoawayCase(true);
}

test "h2: peer graceful GOAWAY drains in-flight bodyless stream (#17)" {
    try runGracefulGoawayCase(false);
}

var stop_case_started = std.atomic.Value(bool).init(false);

fn stopDrainHandler(ctx: *types.Context) anyerror!void {
    stop_case_started.store(true, .release);
    Io.sleep(ctx.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try ctx.res.send(200, "text/plain", "pong");
}

test "h2: Server.stop drains in-flight stream instead of aborting it (#17)" {
    stop_case_started.store(false, .release);
    const fds = try newSocketPair();
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = stopDrainHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);

    var spins: u32 = 0;
    while (!stop_case_started.load(.acquire) and spins < 2000) : (spins += 1) {
        Io.sleep(testing.io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expect(stop_case_started.load(.acquire));
    srv.stop.store(true, .release);
    try writeFrame(&writer.interface, .ping, 0, 0, &@as([8]u8, @splat(0)));

    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    var saw_goaway = false;
    for (0..30) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .goaway) {
            try testing.expectEqual(@as(u32, @backingInt(ErrorCode.no_error)), std.mem.readInt(u32, f.payload[4..8], .big));
            saw_goaway = true;
        }
        if (f.header.ftype == .data and f.header.sid == 1) {
            @memcpy(body[body_len..][0..f.payload.len], f.payload);
            body_len += f.payload.len;
            if (f.header.flags & flag_end_stream != 0) ended = true;
        }
        if (ended and saw_goaway) break;
    }
    try testing.expect(saw_goaway);
    try testing.expect(ended);
    try testing.expectEqualStrings("pong", body[0..body_len]);
}

test "h2: graceful GOAWAY delivers remaining body DATA and refuses new streams (#17)" {
    const fds = try newSocketPair();
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2EchoHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Open stream 1 without END_STREAM, then send graceful GOAWAY(NO_ERROR).
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    var goaway: [8]u8 = @splat(0);
    try writeFrame(&writer.interface, .goaway, 0, 0, &goaway);
    // A new stream opened while draining must be refused.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);
    // Stream 1's remaining body arrives after GOAWAY and must still complete.
    try writeFrame(&writer.interface, .data, flag_end_stream, 1, "late-body");

    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    var refused_sid3 = false;
    for (0..30) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .rst_stream and f.header.sid == 3) {
            try testing.expectEqual(@as(u32, @backingInt(ErrorCode.refused_stream)), std.mem.readInt(u32, f.payload[0..4], .big));
            refused_sid3 = true;
        }
        if (f.header.ftype == .data and f.header.sid == 1) {
            @memcpy(body[body_len..][0..f.payload.len], f.payload);
            body_len += f.payload.len;
            if (f.header.flags & flag_end_stream != 0) ended = true;
        }
        if (ended and refused_sid3) break;
    }
    try testing.expect(refused_sid3);
    try testing.expect(ended);
    try testing.expectEqualStrings("late-body", body[0..body_len]);
}

var fatal_goaway_err: ?anyerror = null;

fn fatalGoawayBlockedReadHandler(ctx: *types.Context) anyerror!void {
    var buf: [64]u8 = undefined;
    _ = ctx.body_reader.?.read(&buf) catch |err| {
        fatal_goaway_err = err;
        return;
    };
}

test "h2: fatal peer GOAWAY aborts blocked workers immediately (#17)" {
    fatal_goaway_err = null;
    const fds = try newSocketPair();
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = fatalGoawayBlockedReadHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Stream 1 blocks in body_reader.read() forever unless aborted.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    var goaway: [8]u8 = @splat(0);
    std.mem.writeInt(u32, goaway[4..8], @backingInt(ErrorCode.protocol_error), .big);
    try writeFrame(&writer.interface, .goaway, 0, 0, &goaway);

    // Server thread must exit promptly even before the peer closes its socket.
    t.join();
    _ = c.close(fds[1]);
    try testing.expectEqual(@as(?anyerror, error.StreamReset), fatal_goaway_err);
}

fn slowOkHandler(ctx: *types.Context) anyerror!void {
    Io.sleep(ctx.io, .{ .nanoseconds = 200 * std.time.ns_per_ms }, .awake) catch {};
    try ctx.res.send(200, "text/plain", "ok");
}

test "h2: DATA on a half-closed(remote) stream gets RST_STREAM(STREAM_CLOSED) (#20)" {
    const fds = try newSocketPair();
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = slowOkHandler, .config = .{} };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Bodyless GET: stream 1 is half-closed(remote) while its handler is running.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    try writeFrame(&writer.interface, .data, 0, 1, "junk");

    // Stream 3: body ended by DATA(END_STREAM), then followed by more DATA while running.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 3, &trailers_req_block);
    try writeFrame(&writer.interface, .data, flag_end_stream, 3, "legit");
    try writeFrame(&writer.interface, .data, 0, 3, "extra");

    // Stream 5: valid request proving the connection survives both stream errors.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, &trailers_req_block);

    var rst1: ?u32 = null;
    var rst3: ?u32 = null;
    var ok5 = false;
    var post_rst_frame = false;
    for (0..40) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .rst_stream and f.header.sid == 1) {
            rst1 = std.mem.readInt(u32, f.payload[0..4], .big);
        } else if (f.header.ftype == .rst_stream and f.header.sid == 3) {
            rst3 = std.mem.readInt(u32, f.payload[0..4], .big);
        } else if ((f.header.sid == 1 and rst1 != null) or (f.header.sid == 3 and rst3 != null)) {
            post_rst_frame = true;
        }
        if (f.header.ftype == .data and f.header.sid == 5 and f.header.flags & flag_end_stream != 0) {
            ok5 = true;
        }
        if (rst1 != null and rst3 != null and ok5) break;
    }
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.stream_closed)), rst1);
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.stream_closed)), rst3);
    try testing.expect(ok5);
    // Neither stream 1 nor stream 3 may emit HEADERS/DATA after its RST_STREAM.
    try testing.expect(!post_rst_frame);
}

test "h2: graceful GOAWAY does not abort a handler that outlives idle_timeout_ms (#17)" {
    const fds = try newSocketPair();
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = goawayWaitWriteHandler, // sleeps 150 ms before responding
        .config = .{ .idle_timeout_ms = 40 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    var goaway: [8]u8 = @splat(0);
    std.mem.writeInt(u32, goaway[0..4], 1, .big); // NO_ERROR
    try writeFrame(&writer.interface, .goaway, 0, 0, &goaway);

    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    for (0..30) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype != .data or f.header.sid != 1) continue;
        @memcpy(body[body_len..][0..f.payload.len], f.payload);
        body_len += f.payload.len;
        if (f.header.flags & flag_end_stream != 0) {
            ended = true;
            break;
        }
    }
    try testing.expect(ended);
    try testing.expectEqualStrings("pong", body[0..body_len]);
}

test "h2: graceful GOAWAY drain works under ConcurrencyUnavailable fallback (#17, #47)" {
    const Helper = struct {
        fn echoWithSafetyDeadline(ctx: *types.Context) anyerror!void {
            // Bound `BodyReader.read` so if `readDrainHeader` regresses and
            // exits early into `drainWorkers(true)`, `deadlineWaiter` wakes the
            // stranded worker instead of hanging `t.join()` until CI timeout (#47).
            ctx.setDeadlineIn(1_500 * std.time.ns_per_ms);
            return h2EchoHandler(ctx);
        }
    };

    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();

    const fds = try newSocketPair();
    var srv: Server = .{
        .io = io,
        .gpa = testing.allocator,
        .handler = Helper.echoWithSafetyDeadline,
        .config = .{ .head_timeout_ms = 0, .write_timeout_ms = 0, .idle_timeout_ms = 0 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer {
        _ = std.c.shutdown(fds[1], std.posix.SHUT.RDWR);
        _ = c.close(fds[1]);
    }

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(io, &rbuf);
    var writer = peerStream(fds[1]).writer(io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Open stream 1 without END_STREAM, send graceful GOAWAY, sleep so GOAWAY is
    // drained and `r.bufferedLen() == 0`, then send DATA: `readDrainHeader` must
    // take its `ConcurrencyUnavailable` synchronous-read fallback rather than the
    // buffered fast path (#47), and keep reading DATA instead of handing off to
    // `drainWorkers(true)` and hanging the blocked worker (#17).
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    var goaway: [8]u8 = @splat(0);
    try writeFrame(&writer.interface, .goaway, 0, 0, &goaway);
    Io.sleep(testing.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
    try writeFrame(&writer.interface, .data, flag_end_stream, 1, "sync-body");

    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    for (0..20) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .rst_stream and f.header.sid == 1) break;
        if (f.header.ftype != .data or f.header.sid != 1) continue;
        @memcpy(body[body_len..][0..f.payload.len], f.payload);
        body_len += f.payload.len;
        if (f.header.flags & flag_end_stream != 0) {
            ended = true;
            break;
        }
    }
    try testing.expect(ended);
    try testing.expectEqualStrings("sync-body", body[0..body_len]);
}

test "Response.finish leaves finished false if sink.finish fails (#16)" {
    const FailingSink = struct {
        fn sendHead(_: *anyopaque, _: *types.Response) anyerror!void {}
        fn writeBody(_: *anyopaque, _: *types.Response, _: []const u8) anyerror!void {}
        fn finish(_: *anyopaque, _: *types.Response) anyerror!void {
            return error.OutOfMemory;
        }
        const vtable: types.Sink.Vtable = .{ .sendHead = sendHead, .writeBody = writeBody, .finish = finish };
    };
    var dummy: u8 = 0;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var res: types.Response = .{
        .arena = arena_state.allocator(),
        .sink = .{ .ctx = &dummy, .vtable = &FailingSink.vtable },
        .minor_version = 0,
    };
    try testing.expectError(error.OutOfMemory, res.finish());
    try testing.expect(res.head_sent);
    try testing.expect(!res.finished);
}

test "buildRequest rejects duplicate host headers and invalid field names (#23)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Duplicate host headers: second matches :authority while first differs.
    const dup_host = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "evil.example" },
        .{ .name = "host", .value = "victim.example" },
        .{ .name = "host", .value = "evil.example" },
    };
    try testing.expectError(error.BadRequest, buildRequest(arena, &dup_host));

    // Empty field name (RFC 9113 §8.2.1).
    const empty_name = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "", .value = "val" },
    };
    try testing.expectError(error.BadRequest, buildRequest(arena, &empty_name));

    // Regular field names containing colon, space, or DEL (0x7f).
    const bad_names = [_][]const u8{ "foo:bar", "foo bar", "foo\x7fbar" };
    for (bad_names) |bad| {
        const hs = [_]hpack.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":path", .value = "/" },
            .{ .name = bad, .value = "val" },
        };
        try testing.expectError(error.BadRequest, buildRequest(arena, &hs));
    }
}

test "h2: content-length mismatch with DATA resets stream with PROTOCOL_ERROR (#23)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = markerHandler,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var cl5_block: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeRequest(
        arena_state.allocator(),
        &cl5_block,
        "POST",
        "https",
        "/upload",
        "example.com",
        &.{.{ .name = "content-length", .value = "5" }},
    );

    // Stream 1: bodyless HEADERS(END_STREAM) with content-length: 5 -> RST(PROTOCOL_ERROR).
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, cl5_block.items);
    // Stream 3: DATA exceeds content-length (6 > 5) -> RST(PROTOCOL_ERROR).
    try writeFrame(&writer.interface, .headers, flag_end_headers, 3, cl5_block.items);
    try writeFrame(&writer.interface, .data, flag_end_stream, 3, "123456");
    // Stream 5: DATA shorter than content-length at END_STREAM (3 < 5) -> RST(PROTOCOL_ERROR).
    try writeFrame(&writer.interface, .headers, flag_end_headers, 5, cl5_block.items);
    try writeFrame(&writer.interface, .data, flag_end_stream, 5, "123");
    // Stream 7: exact match (5 == 5) succeeds.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 7, cl5_block.items);
    try writeFrame(&writer.interface, .data, flag_end_stream, 7, "12345");

    var rst1: ?u32 = null;
    var rst3: ?u32 = null;
    var rst5: ?u32 = null;
    var ok7 = false;
    for (0..40) |_| {
        const maybe = nextFrameWithin(testing.allocator, &reader.interface, fds[1], 100) catch break;
        var f = maybe orelse continue;
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .rst_stream) {
            const code = std.mem.readInt(u32, f.payload[0..4], .big);
            if (f.header.sid == 1) rst1 = code;
            if (f.header.sid == 3) rst3 = code;
            if (f.header.sid == 5) rst5 = code;
        } else if (f.header.sid == 7 and f.header.flags & flag_end_stream != 0) {
            ok7 = true;
        }
        if (rst1 != null and rst3 != null and rst5 != null and ok7) break;
    }
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.protocol_error)), rst1);
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.protocol_error)), rst3);
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.protocol_error)), rst5);
    try testing.expect(ok7);
}

fn blockingReadHandler(ctx: *types.Context) anyerror!void {
    const flag: *std.atomic.Value(bool) = @ptrCast(@alignCast(ctx.userdata.?));
    var tmp: [64]u8 = undefined;
    _ = ctx.body_reader.?.read(&tmp) catch |err| {
        if (err == error.StreamReset) flag.store(true, .release);
        return err;
    };
}

test "h2: stream WINDOW_UPDATE overflow wakes handler blocked in body_reader.read (#23)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var woke_with_reset = std.atomic.Value(bool).init(false);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = blockingReadHandler,
        .userdata = &woke_with_reset,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Open stream 1 with body (no END_STREAM) so handler blocks in body_reader.read.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    Io.sleep(testing.io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};

    // Overflow stream 1's send window: server must RST(FLOW_CONTROL_ERROR) and wake rx_cond.
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff, .big);
    try writeFrame(&writer.interface, .window_update, 0, 1, &wu);

    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.flow_control_error)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // Graceful GOAWAY must drain promptly because the blocked worker woke up.
    var ga: [8]u8 = undefined;
    std.mem.writeInt(u32, ga[0..4], 1, .big);
    std.mem.writeInt(u32, ga[4..8], @backingInt(ErrorCode.no_error), .big);
    try writeFrame(&writer.interface, .goaway, 0, 0, &ga);

    var waited: u64 = 0;
    while (waited < 2000 and !woke_with_reset.load(.acquire)) : (waited += 20) {
        Io.sleep(testing.io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expect(woke_with_reset.load(.acquire));
}

test "h2: idle RST_STREAM, WINDOW_UPDATE, even DATA, bad ENABLE_PUSH, non-SETTINGS preface, and bad HPACK (#23)" {
    // 1. First frame after preface is PING instead of SETTINGS -> GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try writer.interface.writeAll(preface);
        const ping = @as([8]u8, @splat(0));
        try writeFrame(&writer.interface, .ping, 0, 0, &ping);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 2. SETTINGS_ENABLE_PUSH = 2 -> GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try writer.interface.writeAll(preface);
        var bad_push: [6]u8 = undefined;
        putSetting(&bad_push, set_enable_push, 2);
        try writeFrame(&writer.interface, .settings, 0, 0, &bad_push);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 3. RST_STREAM on idle stream -> GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        var rst: [4]u8 = undefined;
        std.mem.writeInt(u32, &rst, @backingInt(ErrorCode.cancel), .big);
        try writeFrame(&writer.interface, .rst_stream, 0, 99, &rst);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 4. WINDOW_UPDATE on idle stream -> GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 100, .big);
        try writeFrame(&writer.interface, .window_update, 0, 99, &wu);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 5. DATA on even stream 2 after stream 3 opened -> GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);
        try writeFrame(&writer.interface, .data, flag_end_stream, 2, "x");
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.protocol_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 6. Malformed HPACK block -> GOAWAY(COMPRESSION_ERROR) (RFC 9113 §4.3).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = markerHandler };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        const bad_hpack = [_]u8{ 0x82, 0x20 }; // mid-block dynamic table size update
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &bad_hpack);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.compression_error)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 7. Single oversized HEADERS(END_HEADERS) respects max_header_block_bytes.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = markerHandler,
            .config = .{ .max_frame_size = 512 * 1024 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        const huge = try testing.allocator.alloc(u8, max_header_block_bytes + 1);
        defer testing.allocator.free(huge);
        @memset(huge, 0x20);
        writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, huge) catch {};
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.enhance_your_calm)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }
}

fn earlyRespondHandler(ctx: *types.Context) anyerror!void {
    try ctx.res.send(200, "text/plain", "early");
}

test "h2: in-flight DATA and trailers after early response keep connection alive and HPACK in sync (#23)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = earlyRespondHandler,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Stream 1: request with body (no END_STREAM); server replies immediately without reading body.
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = f.header.sid == 1 and f.header.flags & flag_end_stream != 0 and (f.header.ftype == .data or f.header.ftype == .headers);
        f.deinit(testing.allocator);
        if (es) break;
    }

    // Wait briefly so worker removes stream 1, then send in-flight DATA + trailers (with incremental indexing).
    Io.sleep(testing.io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    try writeFrame(&writer.interface, .data, 0, 1, "in-flight-body");
    // Literal with incremental indexing: "x-trailer": "v" -> becomes dynamic index 62,
    // shifting stream 1's ":authority: www.example.com" to dynamic index 63.
    const trailer_block = [_]u8{ 0x40, 9, 'x', '-', 't', 'r', 'a', 'i', 'l', 'e', 'r', 1, 'v' };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailer_block);

    // Subsequent stream 3 uses dynamic index 63 (:authority) and 62 (x-trailer).
    // If the trailer block was NOT HPACK-decoded, index 63 would be out-of-range
    // (COMPRESSION_ERROR); if closed-stream HEADERS GOAWAY'd, stream 3 would fail.
    const req3 = [_]u8{ 0x82, 0x86, 0x84, 0x80 | 63, 0x80 | 62 };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &req3);

    var ok3 = false;
    for (0..30) |_| {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        try testing.expect(f.header.ftype != .goaway);
        if (f.header.sid == 3 and f.header.flags & flag_end_stream != 0 and (f.header.ftype == .data or f.header.ftype == .headers)) {
            ok3 = true;
            break;
        }
    }
    try testing.expect(ok3);
}

test "h2: duplicate RST_STREAM on early-answered streams is one-shot and still trips ENHANCE_YOUR_CALM (#23)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = earlyRespondHandler,
        .config = .{ .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var rst_payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &rst_payload, @backingInt(ErrorCode.cancel), .big);

    var saw_goaway: ?u32 = null;
    for (1..121) |i| {
        const sid: u31 = @intCast(2 * i - 1);
        writeFrame(&writer.interface, .headers, flag_end_headers, sid, &trailers_req_block) catch break;
        while (true) {
            var f = readFrameAlloc(testing.allocator, &reader.interface) catch break;
            const go = f.header.ftype == .goaway;
            if (go) saw_goaway = std.mem.readInt(u32, f.payload[4..8], .big);
            const es = f.header.sid == sid and f.header.flags & flag_end_stream != 0 and
                (f.header.ftype == .data or f.header.ftype == .headers);
            f.deinit(testing.allocator);
            if (go or es) break;
        }
        if (saw_goaway != null) break;
        // First RST_STREAM is excused (one-shot); duplicate must still be counted.
        writeFrame(&writer.interface, .rst_stream, 0, sid, &rst_payload) catch break;
        writeFrame(&writer.interface, .rst_stream, 0, sid, &rst_payload) catch break;
    }
    if (saw_goaway == null) {
        if (readFrameOfType(testing.allocator, &reader.interface, .goaway)) |ga| {
            var g = ga;
            defer g.deinit(testing.allocator);
            saw_goaway = std.mem.readInt(u32, g.payload[4..8], .big);
        } else |_| {}
    }
    try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.enhance_your_calm)), saw_goaway);
}

test "buildRequest joins multiple cookie fields and enforces RFC 9113 §8.2/§8.3 syntax" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cookies_ok = [_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/items" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "cookie", .value = "a=1" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = "cookie", .value = "b=2" },
        .{ .name = "cookie", .value = "c=3" },
    };
    const req = try buildRequest(arena, &cookies_ok);
    try testing.expectEqualStrings("a=1; b=2; c=3", req.get("cookie").?);
    try testing.expectEqual(@as(usize, 1), countHeaders(req.headers, "cookie"));

    // Leading/trailing OWS or CTL in field value -> BadRequest
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "x-bad", .value = " val" },
    }));
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "x-bad", .value = "val\x7f" },
    }));

    // Invalid :method, :scheme, :path, userinfo@ in :authority, or empty :authority with host
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET /" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    }));
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "1https" },
        .{ .name = ":path", .value = "/" },
    }));
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "relative-no-slash" },
    }));
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "user@example.com" },
    }));
    try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "" },
        .{ .name = "host", .value = "evil.example.com" },
    }));
}

test "server emits HPACK dynamic table size update (0) after peer SETTINGS_HEADER_TABLE_SIZE=0" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var srv_settings = try readFrameAlloc(testing.allocator, &reader.interface);
    srv_settings.deinit(testing.allocator);

    var st_zero: [6]u8 = undefined;
    putSetting(&st_zero, set_header_table_size, 0);
    try writeFrame(&writer.interface, .settings, 0, 0, &st_zero);
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // Wait for server's SETTINGS(ACK) first.
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const is_ack = f.header.ftype == .settings and (f.header.flags & flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_ack) break;
    }

    // Send GET / request on stream 1.
    const req_block = [_]u8{ 0x82, 0x87, 0x84 }; // :method GET, :scheme https, :path /
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);

    var resp_hdr = try readFrameOfType(testing.allocator, &reader.interface, .headers);
    defer resp_hdr.deinit(testing.allocator);
    try testing.expect(resp_hdr.payload.len > 0);
    try testing.expectEqual(@as(u8, 0x20), resp_hdr.payload[0]); // RFC 7541 §6.3 size=0

    var dec = hpack.Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const decoded = try dec.decode(arena_state.allocator(), resp_hdr.payload);
    try testing.expectEqual(@as(usize, 0), dec.dyn.max_size);
    try testing.expectEqualStrings("200", findHeaderValue(decoded, ":status").?);
}

test "server GOAWAY last_stream_id stays non-increasing when streams are refused while draining" {
    const SlowHandler = struct {
        var entered = std.atomic.Value(bool).init(false);
        var release = std.atomic.Value(bool).init(false);
        fn handle(ctx: *types.Context) anyerror!void {
            entered.store(true, .release);
            while (!release.load(.acquire)) {
                Io.sleep(testing.io, .{ .nanoseconds = 10 * std.time.ns_per_ms }, .awake) catch {};
            }
            try ctx.res.send(200, "text/plain", "ok");
        }
    };
    SlowHandler.entered.store(false, .release);
    SlowHandler.release.store(false, .release);

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = SlowHandler.handle,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer {
        SlowHandler.release.store(true, .release);
        _ = c.close(fds[1]);
    }

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var s0 = try readFrameAlloc(testing.allocator, &reader.interface);
    s0.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    const req_block = [_]u8{ 0x82, 0x87, 0x84 };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);
    while (!SlowHandler.entered.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Trigger graceful drain via peer GOAWAY(NO_ERROR), then open stream 3 (refused)
    // followed by a connection protocol error (PING on stream 1) to elicit server GOAWAY.
    var peer_ga: [8]u8 = @splat(0);
    std.mem.writeInt(u32, peer_ga[0..4], 0, .big);
    try writeFrame(&writer.interface, .goaway, 0, 0, &peer_ga);
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &req_block);

    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 3), rst.header.sid);
    try testing.expectEqual(@as(u32, @backingInt(ErrorCode.refused_stream)), std.mem.readInt(u32, rst.payload[0..4], .big));

    // Stream 3 was refused (never processed), so a subsequent fatal GOAWAY must
    // still report last_stream_id == 1, NOT 3.
    const bad_ping: [8]u8 = @splat(0);
    try writeFrame(&writer.interface, .ping, 0, 1, &bad_ping);
    var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer ga.deinit(testing.allocator);
    const last_id = std.mem.readInt(u32, ga.payload[0..4], .big) & 0x7fff_ffff;
    try testing.expectEqual(@as(u32, 1), last_id);
}

test "graceful drain times out a stream stalled waiting on missing peer DATA" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2EchoHandler,
        .config = .{ .head_timeout_ms = 80, .idle_timeout_ms = 80 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var s0 = try readFrameAlloc(testing.allocator, &reader.interface);
    s0.deinit(testing.allocator);
    try writeFrame(&writer.interface, .settings, 0, 0, "");
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

    // POST / without END_STREAM -> worker blocks in streamRead; then send graceful GOAWAY
    // and keep socket open without ever sending DATA.
    const post_block = [_]u8{ 0x83, 0x87, 0x84 }; // :method POST, :scheme https, :path /
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post_block);
    var peer_ga: [8]u8 = @splat(0);
    try writeFrame(&writer.interface, .goaway, 0, 0, &peer_ga);

    const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    t.join(); // must exit promptly after the 80ms stall timeout without closing fds[1]!
    const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "graceful drain bounds stalled stream even when peer sends continuous PINGs" {
    const RunState = struct {
        var done = std.atomic.Value(bool).init(false);
        fn serve(srv: *Server, fd: std.posix.fd_t) void {
            serveRawH2OnFd(srv, fd);
            done.store(true, .release);
        }
    };
    const configs = [_]Config{
        .{ .head_timeout_ms = 120, .idle_timeout_ms = 120 },
        .{ .head_timeout_ms = 30_000, .idle_timeout_ms = 180_000, .drain_timeout_ms = 120 },
    };
    for (configs) |cfg| {
        RunState.done.store(false, .release);
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);

        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2EchoHandler,
            .config = cfg,
        };
        const t = try std.Thread.spawn(.{}, RunState.serve, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

        try writer.interface.writeAll(preface);
        try writer.interface.flush();
        var s0 = try readFrameAlloc(testing.allocator, &reader.interface);
        s0.deinit(testing.allocator);
        try writeFrame(&writer.interface, .settings, 0, 0, "");
        try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

        const post_block = [_]u8{ 0x83, 0x87, 0x84 }; // POST / without END_STREAM
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post_block);
        const peer_ga: [8]u8 = @splat(0);
        try writeFrame(&writer.interface, .goaway, 0, 0, &peer_ga);

        // Send PING every 25ms (< 120ms bound) while withholding DATA: server must
        // still enforce the anchored 120ms deadline and exit during the PING loop.
        const ping: [8]u8 = @splat(0x42);
        var exited_during_pings = false;
        var waited_ms: u64 = 0;
        while (waited_ms < 1_000) : (waited_ms += 25) {
            Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
            if (RunState.done.load(.acquire)) {
                exited_during_pings = true;
                break;
            }
            writeFrame(&writer.interface, .ping, 0, 0, &ping) catch {
                // EPIPE/closed peer socket means server exited right as we wrote.
                Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
                exited_during_pings = RunState.done.load(.acquire);
                break;
            };
        }
        try testing.expect(exited_during_pings);
    }
}

test "graceful drain bounds sendBody stall even when peer trickles conn WINDOW_UPDATEs" {
    const BigHandler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const body = try ctx.arena.alloc(u8, 200 * 1024);
            @memset(body, 'a');
            try ctx.res.send(200, "application/octet-stream", body);
        }
    };
    const RunState = struct {
        var done = std.atomic.Value(bool).init(false);
        fn serve(srv: *Server, fd: std.posix.fd_t) void {
            serveRawH2OnFd(srv, fd);
            done.store(true, .release);
        }
    };
    const configs = [_]Config{
        .{ .head_timeout_ms = 120, .idle_timeout_ms = 120 },
        .{ .head_timeout_ms = 30_000, .idle_timeout_ms = 180_000, .drain_timeout_ms = 120 },
    };
    for (configs) |cfg| {
        RunState.done.store(false, .release);
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);

        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = BigHandler.handle,
            .config = cfg,
        };
        const t = try std.Thread.spawn(.{}, RunState.serve, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Request a 200 KiB response and drain the initial 65535-byte window so
        // the stream's send_window hits 0 and the worker blocks in sendBody.
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        var rx_data: usize = 0;
        while (rx_data < 65535) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .data and f.header.sid == 1) rx_data += f.payload.len;
        }

        const peer_ga: [8]u8 = @splat(0);
        try writeFrame(&writer.interface, .goaway, 0, 0, &peer_ga);

        // Trickle WINDOW_UPDATE(0, 1) on connection stream 0 every 25ms (< 120ms bound)
        // without crediting stream 1: send_cond wakes each time while avail stays 0,
        // which must NOT reset peer_wait_since_ns.
        var wu_one: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu_one, 1, .big);
        var exited_during_trickle = false;
        var waited_ms: u64 = 0;
        while (waited_ms < 1_000) : (waited_ms += 25) {
            Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
            if (RunState.done.load(.acquire)) {
                exited_during_trickle = true;
                break;
            }
            writeFrame(&writer.interface, .window_update, 0, 0, &wu_one) catch {
                Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
                exited_during_trickle = RunState.done.load(.acquire);
                break;
            };
        }
        try testing.expect(exited_during_trickle);
    }
}

test "ConnWriter poisons subsequent writes after a partial write failure" {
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
    var cw: ConnWriter = .{ .io = testing.io, .w = &sink.writer };
    const zero_ping: [8]u8 = @splat(0);
    try testing.expectError(error.WriteFailed, cw.frame(.ping, 0, 0, &zero_ping));
    try testing.expect(cw.broken);
    // A tiny subsequent write that would otherwise fit (< 5 bytes) must still fail immediately.
    try testing.expectError(error.WriteFailed, cw.frame(.settings, flag_ack, 0, ""));
}

test "buildRequest coalesces 1000 cookie headers in O(N) memory (#34)" {
    // 1000 cookies of 40 bytes each = ~42 KiB joined. The old O(N²) concat
    // loop allocated ~21 MiB on the request arena; with a 256 KiB fixed buffer
    // O(N²) immediately hits OutOfMemory while O(N) succeeds cleanly.
    const cookie_count: usize = 1000;
    const cookie_val = "session_part=0123456789abcdef01234567890"; // 40 bytes
    var decoded: [4 + cookie_count]hpack.Header = undefined;
    decoded[0] = .{ .name = ":method", .value = "GET" };
    decoded[1] = .{ .name = ":scheme", .value = "https" };
    decoded[2] = .{ .name = ":path", .value = "/cookies" };
    decoded[3] = .{ .name = ":authority", .value = "example.com" };
    for (0..cookie_count) |i| {
        decoded[4 + i] = .{ .name = "cookie", .value = cookie_val };
    }

    const backing = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const req = try buildRequest(fba.allocator(), &decoded);

    const joined = req.get("cookie").?;
    const expected_len = cookie_count * cookie_val.len + (cookie_count - 1) * 2;
    try testing.expectEqual(expected_len, joined.len);
    try testing.expect(std.mem.startsWith(u8, joined, cookie_val ++ "; " ++ cookie_val));
    try testing.expect(std.mem.endsWith(u8, joined, "; " ++ cookie_val));
    try testing.expectEqual(@as(usize, 1), countHeaders(req.headers, "cookie"));
}

test "RxRing bounds memory across sustained wrapped streaming reads (#35)" {
    var ring: RxRing = .{};
    defer ring.deinit(testing.allocator);

    // Seed 500 bytes so `ring.len` NEVER drops to 0 during the entire 512 KiB stream.
    var seed: [500]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @truncate(i);
    try ring.appendSlice(testing.allocator, &seed);

    var write_seq: usize = seed.len;
    var read_seq: usize = 0;
    var wchunk: [700]u8 = undefined;
    var rchunk: [700]u8 = undefined;
    for (0..750) |_| {
        for (&wchunk) |*b| {
            b.* = @truncate(write_seq);
            write_seq += 1;
        }
        try ring.appendSlice(testing.allocator, &wchunk);
        const n = ring.read(&rchunk);
        try testing.expectEqual(rchunk.len, n);
        for (rchunk) |b| {
            try testing.expectEqual(@as(u8, @truncate(read_seq)), b);
            read_seq += 1;
        }
        try testing.expectEqual(@as(usize, 500), ring.len);
    }
    // Total streamed > 525 KiB with non-zero backlog throughout, yet backing
    // capacity stayed at the initial 4 KiB ring buffer!
    try testing.expect(ring.buf.len <= 8192);

    // Drain remaining 500 bytes and verify wrap-around growth preserves bytes.
    var tail: [500]u8 = undefined;
    try testing.expectEqual(@as(usize, 500), ring.read(&tail));
    for (tail) |b| {
        try testing.expectEqual(@as(u8, @truncate(read_seq)), b);
        read_seq += 1;
    }
    try testing.expectEqual(@as(usize, 0), ring.len);

    // Force growth while wrapped around the end of `ring.buf`.
    var pad: [3000]u8 = @splat('p');
    try ring.appendSlice(testing.allocator, &pad);
    var discard: [2500]u8 = undefined;
    try testing.expectEqual(@as(usize, 2500), ring.read(&discard)); // head=2500, len=500
    var wrap_part: [2000]u8 = @splat('w');
    try ring.appendSlice(testing.allocator, &wrap_part); // wraps past 4096
    var grow_part: [3000]u8 = @splat('g');
    try ring.appendSlice(testing.allocator, &grow_part); // triggers resize while wrapped
    try testing.expectEqual(@as(usize, 5500), ring.len);
    var out: [5500]u8 = undefined;
    try testing.expectEqual(@as(usize, 5500), ring.read(&out));
    try testing.expect(std.mem.allEqual(u8, out[0..500], 'p'));
    try testing.expect(std.mem.allEqual(u8, out[500..2500], 'w'));
    try testing.expect(std.mem.allEqual(u8, out[2500..5500], 'g'));
}

test "FloodGuard enforces sliding control-frame window and empty-DATA caps (#36)" {
    const cfg: Config = .{
        .max_control_frames_per_window = 5,
        .control_frame_window_ms = 1000,
        .max_empty_data_frames = 3,
    };
    var fg: FloodGuard = .{};
    const t0: i96 = 10 * std.time.ns_per_s;
    for (0..5) |_| try testing.expect(!fg.recordControl(t0, cfg));
    try testing.expect(fg.recordControl(t0, cfg)); // 6th in same window trips

    // After full windows elapse, slow periodic keepalive frames stay allowed.
    var fg2: FloodGuard = .{};
    var t: i96 = t0;
    for (0..20) |_| {
        try testing.expect(!fg2.recordControl(t, cfg));
        t += 2000 * std.time.ns_per_ms;
    }

    // Tail-of-window burst stays counted across a window boundary until a full
    // window elapses (PR #43 review #4).
    const big_cfg: Config = .{
        .max_control_frames_per_window = 500,
        .control_frame_window_ms = 10_000,
    };
    var fg_tail: FloodGuard = .{};
    const t_base: i96 = 100 * std.time.ns_per_s;
    try testing.expect(!fg_tail.recordControl(t_base, big_cfg)); // initializes at t=0s
    // 499 frames at t = 9.5s (total 500 within [0s, 10s]).
    for (0..499) |_| try testing.expect(!fg_tail.recordControl(t_base + 9_500 * std.time.ns_per_ms, big_cfg));
    // At t = 19.0s (9.5s after the 499 burst), those 499 are still inside the
    // 10s sliding window, so 2 more frames (total 501) must trip immediately.
    try testing.expect(!fg_tail.recordControl(t_base + 19_000 * std.time.ns_per_ms, big_cfg));
    try testing.expect(fg_tail.recordControl(t_base + 19_000 * std.time.ns_per_ms, big_cfg));
    // Once a full window past t = 9.5s elapses (t = 20.6s), the 499 burst has expired.
    try testing.expect(!fg_tail.recordControl(t_base + 20_600 * std.time.ns_per_ms, big_cfg));

    // Consecutive empty DATA caps at 3 and resets on non-empty DATA.
    var fg3: FloodGuard = .{};
    try testing.expect(!fg3.recordEmptyData(t0, cfg));
    try testing.expect(!fg3.recordEmptyData(t0, cfg));
    fg3.resetEmptyData();
    try testing.expect(!fg3.recordEmptyData(t0, cfg));
    try testing.expect(!fg3.recordEmptyData(t0, cfg));
    try testing.expect(!fg3.recordEmptyData(t0, cfg));
    try testing.expect(fg3.recordEmptyData(t0, cfg)); // 4th consecutive empty DATA trips
}

test "server GOAWAYs ENHANCE_YOUR_CALM on PING, SETTINGS, PRIORITY, and empty DATA floods (#36)" {
    const Case = enum { ping, settings, priority, empty_data, padded_empty_data };
    for ([_]Case{ .ping, .settings, .priority, .empty_data, .padded_empty_data }) |tc| {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);

        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2EchoHandler,
            .config = .{
                .max_control_frames_per_window = 8,
                .control_frame_window_ms = 10_000,
                .max_empty_data_frames = 4,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        switch (tc) {
            .ping => {
                const ping: [8]u8 = @splat(0x11);
                for (0..12) |_| writeFrame(&writer.interface, .ping, 0, 0, &ping) catch break;
            },
            .settings => {
                for (0..12) |_| writeFrame(&writer.interface, .settings, 0, 0, "") catch break;
            },
            .priority => {
                const prio: [5]u8 = .{ 0, 0, 0, 0, 16 };
                for (0..12) |_| writeFrame(&writer.interface, .priority, 0, 1, &prio) catch break;
            },
            .empty_data => {
                const post = [_]u8{ 0x83, 0x87, 0x84 };
                try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post);
                for (0..8) |_| writeFrame(&writer.interface, .data, 0, 1, "") catch break;
            },
            .padded_empty_data => {
                const post = [_]u8{ 0x83, 0x87, 0x84 };
                try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post);
                const pad_only = [_]u8{ 3, 0, 0, 0 }; // 0 unpadded body bytes
                for (0..8) |_| writeFrame(&writer.interface, .data, flag_padded, 1, &pad_only) catch break;
            },
        }

        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        const code = std.mem.readInt(u32, ga.payload[4..8], .big);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), code);
    }
}

test "server rejects te header in request trailers and non-tchar header names (#37)" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2EchoHandler,
        .config = .{},
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Stream 1: valid POST headers + trailing HEADERS containing `te: trailers` -> RST(PROTOCOL_ERROR).
    const post = [_]u8{ 0x83, 0x87, 0x84 };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post);
    var t_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer t_arena.deinit();
    var t_block: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeTrailersUnchecked(t_arena.allocator(), &t_block, &.{.{ .name = "te", .value = "trailers" }});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, t_block.items);

    var rst1 = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst1.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), rst1.header.sid);
    try testing.expectEqual(@backingInt(ErrorCode.protocol_error), std.mem.readInt(u32, rst1.payload[0..4], .big));

    // Stream 3: header name containing delimiter `=` -> RST(PROTOCOL_ERROR).
    var bad_block: std.ArrayList(u8) = .empty;
    try hpack.Encoder.encodeRequestUnchecked(t_arena.allocator(), &bad_block, "GET", "https", "/", "example.com", &.{
        .{ .name = "bad=name", .value = "1" },
    });
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, bad_block.items);

    var rst3 = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    defer rst3.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 3), rst3.header.sid);
    try testing.expectEqual(@backingInt(ErrorCode.protocol_error), std.mem.readInt(u32, rst3.payload[0..4], .big));
}

test "server SETTINGS clamps initial_window_size, advertises MAX_HEADER_LIST_SIZE, and catches in-order overflow (#38)" {
    // Part A: clamping initial_window_size > 2^31-1 and advertising MAX_HEADER_LIST_SIZE.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .initial_window_size = 0xffff_ffff },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var wbuf: [128]u8 = undefined;
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try writer.interface.writeAll(preface);
        try writer.interface.flush();

        var rbuf: [256]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var s = try readFrameAlloc(testing.allocator, &reader.interface);
        defer s.deinit(testing.allocator);
        try testing.expectEqual(FrameType.settings, s.header.ftype);

        var init_win: ?u32 = null;
        var max_hdr_list: ?u32 = null;
        var i: usize = 0;
        while (i + 6 <= s.payload.len) : (i += 6) {
            const id = std.mem.readInt(u16, s.payload[i..][0..2], .big);
            const val = std.mem.readInt(u32, s.payload[i + 2 ..][0..4], .big);
            if (id == set_initial_window_size) init_win = val;
            if (id == set_max_header_list_size) max_hdr_list = val;
        }
        try testing.expectEqual(@as(?u32, 0x7fff_ffff), init_win);
        try testing.expectEqual(@as(?u32, @intCast(hpack.default_max_header_list_size)), max_hdr_list);
    }

    // Part B: repeated INITIAL_WINDOW_SIZE in one SETTINGS frame catches intermediate overflow.
    {
        const HoldHandler = struct {
            var entered = std.atomic.Value(bool).init(false);
            var release = std.atomic.Value(bool).init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                entered.store(true, .release);
                while (!release.load(.acquire)) {
                    Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
                }
                try ctx.res.send(200, "text/plain", "ok");
            }
        };
        HoldHandler.entered.store(false, .release);
        HoldHandler.release.store(false, .release);

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = HoldHandler.handle,
            .config = .{},
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer {
            HoldHandler.release.store(true, .release);
            _ = c.close(fds[1]);
        }

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        while (!HoldHandler.entered.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
        }

        // Push stream 1's send_window to 2^31-1, then send a single SETTINGS frame
        // raising initial_window_size to 65536 (overflow!) followed immediately by
        // lowering it back to 65535.
        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 0x7fff_ffff - 65535, .big);
        try writeFrame(&writer.interface, .window_update, 0, 1, &wu);

        var s2: [12]u8 = undefined;
        putSetting(s2[0..6], set_initial_window_size, 65536);
        putSetting(s2[6..12], set_initial_window_size, 65535);
        try writeFrame(&writer.interface, .settings, 0, 0, &s2);

        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.flow_control_error), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // Part C: applyInitialWindow releases streams_mu and send_mu BEFORE writing GOAWAY.
    {
        const LockCheckWriter = struct {
            conn: *Connection = undefined,
            saw_write: bool = false,
            streams_unlocked: bool = false,
            send_unlocked: bool = false,
            writer: Io.Writer,

            fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
                _ = splat;
                const self: *@This() = @fieldParentPtr("writer", w);
                if (!self.saw_write) {
                    self.saw_write = true;
                    if (self.conn.streams_mu.tryLock()) {
                        self.streams_unlocked = true;
                        self.conn.streams_mu.unlock(testing.io);
                    }
                    if (self.conn.send_mu.tryLock()) {
                        self.send_unlocked = true;
                        self.conn.send_mu.unlock(testing.io);
                    }
                }
                w.end = 0;
                var total: usize = 0;
                if (data.len > 0) {
                    for (data[0 .. data.len - 1]) |s| total += s.len;
                    total += data[data.len - 1].len;
                }
                return total;
            }
        };
        var lcw: LockCheckWriter = .{
            .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = LockCheckWriter.drain } },
        };
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &lcw.writer },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        };
        defer conn.deinit();
        lcw.conn = &conn;

        const st = try testing.allocator.create(H2Stream);
        defer testing.allocator.destroy(st);
        st.* = .{
            .conn = &conn,
            .id = 1,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 0x7fff_ffff,
        };
        defer st.arena_state.deinit();
        try conn.streams.put(testing.allocator, 1, st);
        defer _ = conn.streams.remove(1);

        try testing.expect(!applyInitialWindow(&conn, 65536));
        try testing.expect(lcw.saw_write);
        try testing.expect(lcw.streams_unlocked);
        try testing.expect(lcw.send_unlocked);
    }
}

test "H2Sink coalesces Response.send and empty/204 responses into a single flush (#41)" {
    const CountingWriter = struct {
        flushes: usize = 0,
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            // Count each flush/drain that emits buffered output.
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

    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };

    // Case 1: Response.send with non-empty body -> HEADERS + DATA(END_STREAM) in 1 flush.
    {
        var buf: [4096]u8 = undefined;
        var cw_sink: CountingWriter = .{
            .writer = .{ .buffer = &buf, .vtable = &.{ .drain = CountingWriter.drain } },
        };
        defer cw_sink.bytes.deinit(testing.allocator);

        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &cw_sink.writer },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        };
        defer conn.deinit();

        var st: H2Stream = .{
            .conn = &conn,
            .id = 1,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = default_window,
        };
        defer st.arena_state.deinit();

        var h2: H2Sink = .{ .stream = &st };
        var res: types.Response = .{ .arena = st.arena(), .sink = h2.sink(), .minor_version = 0 };
        try res.send(200, "text/plain", "coalesced");
        try res.finish(); // idempotent no-op

        try testing.expectEqual(@as(usize, 1), cw_sink.flushes);
        try testing.expectEqual(@as(u64, 9), res.body_bytes);

        // Parse the two frames: HEADERS(END_HEADERS) + DATA(END_STREAM).
        const wire = cw_sink.bytes.items;
        const fh1 = parseHeader(wire[0..9]);
        try testing.expectEqual(FrameType.headers, fh1.ftype);
        try testing.expectEqual(@as(u8, 0), fh1.flags & flag_end_stream);
        const off2 = 9 + fh1.length;
        const fh2 = parseHeader(wire[off2..][0..9]);
        try testing.expectEqual(FrameType.data, fh2.ftype);
        try testing.expectEqual(flag_end_stream, fh2.flags & flag_end_stream);
        try testing.expectEqualStrings("coalesced", wire[off2 + 9 ..][0..fh2.length]);
        try testing.expectEqual(off2 + 9 + fh2.length, wire.len);
    }

    // Case 2: 204 No Content (finish without write) -> single HEADERS(END_STREAM) in 1 flush.
    {
        var buf: [4096]u8 = undefined;
        var cw_sink: CountingWriter = .{
            .writer = .{ .buffer = &buf, .vtable = &.{ .drain = CountingWriter.drain } },
        };
        defer cw_sink.bytes.deinit(testing.allocator);

        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &cw_sink.writer },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        };
        defer conn.deinit();

        var st: H2Stream = .{
            .conn = &conn,
            .id = 3,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = default_window,
        };
        defer st.arena_state.deinit();

        var h2: H2Sink = .{ .stream = &st };
        var res: types.Response = .{ .arena = st.arena(), .sink = h2.sink(), .minor_version = 0 };
        res.status(204);
        try res.finish();

        try testing.expectEqual(@as(usize, 1), cw_sink.flushes);
        const wire = cw_sink.bytes.items;
        const fh = parseHeader(wire[0..9]);
        try testing.expectEqual(FrameType.headers, fh.ftype);
        try testing.expectEqual(flag_end_headers | flag_end_stream, fh.flags);
        try testing.expectEqual(9 + fh.length, wire.len);
    }
}

test "Server.requestStop wakes idle connections immediately with GOAWAY(NO_ERROR) (#42)" {
    // Part A: completely idle connection with 60s idle_timeout_ms exits immediately.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .idle_timeout_ms = 60_000 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        // Give the server reader time to enter readIdleHeader on idle_timeout_ms=60s.
        Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

        const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();

        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
        t.join(); // exits cleanly without closing fds[1] first!
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }

    // Part B: connection with an in-flight slow handler emits GOAWAY immediately
    // on requestStop(), allows the handler to finish, and drains gracefully.
    {
        const SlowHandler = struct {
            var entered = std.atomic.Value(bool).init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                entered.store(true, .release);
                Io.sleep(ctx.io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake) catch {};
                try ctx.res.send(200, "text/plain", "drained-ok");
            }
        };
        SlowHandler.entered.store(false, .release);

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = SlowHandler.handle,
            .config = .{ .idle_timeout_ms = 60_000 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        while (!SlowHandler.entered.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
        }
        Io.sleep(testing.io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};

        const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();

        var saw_goaway = false;
        var saw_body = false;
        while (!(saw_goaway and saw_body)) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .goaway) {
                try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, f.payload[4..8], .big));
                saw_goaway = true;
            } else if (f.header.ftype == .data and f.header.sid == 1) {
                try testing.expectEqualStrings("drained-ok", f.payload);
                saw_body = true;
            }
        }
        t.join();
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }

    // Part C: a single `requestStop()` broadcasts to ALL idle connections (manual-reset Io.Event).
    {
        const conn_count = 3;
        var fds_arr: [conn_count][2]c_int = undefined;
        var threads: [conn_count]std.Thread = undefined;
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .idle_timeout_ms = 60_000 },
        };
        for (0..conn_count) |i| {
            fds_arr[i] = try newSocketPair();
            threads[i] = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds_arr[i][0] });
        }
        defer {
            for (0..conn_count) |i| _ = c.close(fds_arr[i][1]);
        }

        var rbufs: [conn_count][4096]u8 = undefined;
        var wbufs: [conn_count][4096]u8 = undefined;
        for (0..conn_count) |i| {
            var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
            var w = peerStream(fds_arr[i][1]).writer(testing.io, &wbufs[i]);
            try rawHandshake(&r.interface, &w.interface);
        }
        Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

        const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();

        for (0..conn_count) |i| {
            var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
            var ga = try readFrameOfType(testing.allocator, &r.interface, .goaway);
            defer ga.deinit(testing.allocator);
            try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
            threads[i].join();
        }
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }

    // Part D: async-signal-safe bare `srv.stop.store(true, .release)` (without
    // calling `requestStop()` and with a completely silent peer) still wakes an
    // idle connection promptly instead of sleeping for `idle_timeout_ms`.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .idle_timeout_ms = 60_000 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);
        Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

        const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.stop.store(true, .release);

        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
        t.join();
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }
}

test "H2Sink.sendComplete restores both stream and connection send windows on pre-wire StreamReset" {
    const NoopWriter = struct {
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
    var nw: NoopWriter = .{ .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = NoopWriter.drain } } };
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
    var conn: Connection = .{
        .srv = &srv,
        .gpa = testing.allocator,
        .io = testing.io,
        .cw = .{ .io = testing.io, .w = &nw.writer },
        .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
    };
    defer conn.deinit();

    var st: H2Stream = .{
        .conn = &conn,
        .id = 1,
        .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
        .req = .{},
        .send_window = default_window,
    };
    defer st.arena_state.deinit();

    // Hold cw.mu? No — simulate reset flipping right before writeHeadersWithData by
    // poisoning cw.lock? Instead test the pre-wire reset path directly via cw.lock race:
    // mark st.reset inside a concurrent thread isn't needed if we invoke writeHeadersWithData
    // check after deducting. Simplest deterministic check: call sendBodyImpl when reset flips
    // between send_mu and cw.mu via a wrapper, OR verify both windows equal default_window
    // when cw.frameForStream sees reset. We can hold cw.mu on another thread, set st.reset,
    // and release cw.mu so sendComplete enters writeHeadersWithData AFTER reserving first_n!
    const HoldCtx = struct {
        conn: *Connection,
        st: *H2Stream,
        locked: std.atomic.Value(bool) = .init(false),
        fn run(ctx: *@This()) void {
            ctx.conn.cw.lock();
            ctx.locked.store(true, .release);
            Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};
            ctx.st.reset.store(true, .release);
            ctx.conn.cw.unlock();
        }
    };
    var hctx: HoldCtx = .{ .conn = &conn, .st = &st };
    const th = try std.Thread.spawn(.{}, HoldCtx.run, .{&hctx});
    defer th.join();
    while (!hctx.locked.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }

    var h2: H2Sink = .{ .stream = &st };
    var res: types.Response = .{ .arena = st.arena(), .sink = h2.sink(), .minor_version = 0 };
    try testing.expectError(error.StreamReset, res.send(200, "text/plain", "hello world"));
    try testing.expectEqual(default_window, st.send_window);
    try testing.expectEqual(default_window, conn.send_window);
}

test "server flushes sub-threshold connection recv credit when a stream completes" {
    const DrainHandler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            if (ctx.body_reader) |br| {
                var tmp: [4096]u8 = undefined;
                while (true) {
                    const n = try br.read(&tmp);
                    if (n == 0) break;
                }
            }
            try ctx.res.send(200, "text/plain", "drained");
        }
    };

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = DrainHandler.handle,
        .config = .{ .connection_window_size = 1 << 20, .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [32768]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // Drain the initial handshake stream-0 WINDOW_UPDATE before starting stream 1.
    const ping: [8]u8 = @splat(0xaa);
    try writeFrame(&writer.interface, .ping, 0, 0, &ping);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const is_pong = f.header.ftype == .ping and (f.header.flags & flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_pong) break;
    }

    // Upload 20 KiB (far below 512 KiB half-window threshold). When the handler
    // finishes stream 1, the server must flush stream-0 WINDOW_UPDATE(20480).
    const post = [_]u8{ 0x83, 0x87, 0x84 };
    try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post);
    var payload: [10240]u8 = @splat('u');
    try writeFrame(&writer.interface, .data, 0, 1, &payload);
    try writeFrame(&writer.interface, .data, flag_end_stream, 1, &payload);

    var conn_wu: u32 = 0;
    var saw_end = false;
    while (!saw_end or conn_wu < 20480) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .window_update and f.header.sid == 0) {
            conn_wu += std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
        } else if (f.header.sid == 1 and (f.header.ftype == .data or f.header.ftype == .headers) and (f.header.flags & flag_end_stream != 0)) {
            saw_end = true;
        }
    }
    try testing.expectEqual(@as(u32, 20480), conn_wu);
}

test "runTimed handles huge millisecond timeout without u64 multiplication overflow" {
    const Noop = struct {
        fn work() anyerror!void {}
    };
    // Exceeds maxInt(u64) / ns_per_ms (~1.84e13); previously panicked in timerThunk.
    try runTimed(testing.io, std.math.maxInt(u64) / 2, Noop.work, .{});
}

test "server discards DATA, trailers, and WINDOW_UPDATE on an already-reset stream still unwinding" {
    const NoopHandler = struct {
        fn handle(_: *types.Context) anyerror!void {}
    };
    const fds = try newSocketPair();
    defer _ = c.close(fds[0]);
    defer _ = c.close(fds[1]);

    var wbuf: [4096]u8 = undefined;
    var rbuf: [4096]u8 = undefined;
    var writer = peerStream(fds[0]).writer(testing.io, &wbuf);
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = NoopHandler.handle,
        .config = .{ .max_empty_data_frames = 2 },
    };
    var conn: Connection = .{
        .srv = &srv,
        .gpa = testing.allocator,
        .io = testing.io,
        .cw = .{ .io = testing.io, .w = &writer.interface },
        .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        .highest_stream_id = 1,
        .conn_recv_window = 1 << 20,
    };
    defer conn.deinit();

    const st = try testing.allocator.create(H2Stream);
    defer {
        st.rx_buf.deinit(testing.allocator);
        st.arena_state.deinit();
        testing.allocator.destroy(st);
    }
    st.* = .{
        .conn = &conn,
        .id = 1,
        .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
        .req = .{
            .method = "POST",
            .target = "/",
            .minor_version = 0,
            .headers = &.{},
            .content_length = null,
            .keep_alive = true,
        },
        .send_window = 0x7fff_ffff,
        .recv_window = 65535,
        .reset = .init(true),
    };
    try conn.streams.put(testing.allocator, 1, st);

    // 1. DATA on the already-reset stream must NOT buffer into rx_buf or shrink
    //    st.recv_window; non-END_STREAM DATA batches connection credit (preventing
    //    1-byte WU amplification), and END_STREAM flushes the accumulated credit.
    var body: [1024]u8 = @splat('x');
    try testing.expect(handleData(&conn, .{ .length = body.len, .ftype = .data, .flags = 0, .sid = 1 }, &body));
    try testing.expectEqual(@as(usize, 0), st.rx_buf.len);
    try testing.expectEqual(@as(i64, 65535), st.recv_window);
    try testing.expectEqual(@as(i64, 1024), conn.conn_recv_pending);
    try testing.expect(handleData(&conn, .{ .length = body.len, .ftype = .data, .flags = flag_end_stream, .sid = 1 }, &body));
    try testing.expectEqual(@as(i64, 1 << 20), conn.conn_recv_window);
    var wu = try readFrameAlloc(testing.allocator, &reader.interface);
    defer wu.deinit(testing.allocator);
    try testing.expectEqual(FrameType.window_update, wu.header.ftype);
    try testing.expectEqual(@as(u31, 0), wu.header.sid);
    try testing.expectEqual(@as(u32, 2048), std.mem.readInt(u32, wu.payload[0..4], .big) & 0x7fff_ffff);

    // 2. Trailing HEADERS on the already-reset stream must advance HPACK without
    //    setting rx_eof or emitting another RST_STREAM.
    var trailer_block: std.ArrayList(u8) = .empty;
    defer trailer_block.deinit(testing.allocator);
    try hpack.Encoder.encodeTrailers(testing.allocator, &trailer_block, &.{.{ .name = "x-tr", .value = "1" }});
    try handleTrailingHeaders(&conn, .{ .length = @intCast(trailer_block.items.len), .ftype = .headers, .flags = flag_end_headers | flag_end_stream, .sid = 1 }, trailer_block.items);
    try testing.expect(!st.rx_eof);

    // 3. WINDOW_UPDATE and SETTINGS_INITIAL_WINDOW_SIZE ignore the already-reset
    //    stream (no false overflow on its max send_window).
    var wu_payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu_payload, 100, .big);
    try testing.expect(handleWindowUpdate(&conn, .{ .length = 4, .ftype = .window_update, .flags = 0, .sid = 1 }, &wu_payload));
    try testing.expectEqual(@as(i64, 0x7fff_ffff), st.send_window);
    try testing.expect(applyInitialWindow(&conn, 65536));
    try testing.expectEqual(@as(i64, 0x7fff_ffff), st.send_window);

    // 4. Empty DATA flood on an already-reset stream still trips ENHANCE_YOUR_CALM.
    try testing.expect(handleData(&conn, .{ .length = 0, .ftype = .data, .flags = 0, .sid = 1 }, ""));
    try testing.expect(handleData(&conn, .{ .length = 0, .ftype = .data, .flags = 0, .sid = 1 }, ""));
    try testing.expect(!handleData(&conn, .{ .length = 0, .ftype = .data, .flags = 0, .sid = 1 }, ""));
    var ga = try readFrameAlloc(testing.allocator, &reader.interface);
    defer ga.deinit(testing.allocator);
    try testing.expectEqual(FrameType.goaway, ga.header.ftype);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
}

test "idle leader handoff: bare srv.stop.store(true) wakes remaining idle connections after leader exits" {
    const conn_count = 4;
    var fds_arr: [conn_count][2]c_int = undefined;
    var threads: [conn_count]std.Thread = undefined;
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .idle_timeout_ms = 60_000 },
    };
    for (0..conn_count) |i| {
        fds_arr[i] = try newSocketPair();
        threads[i] = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds_arr[i][0] });
    }
    var closed_peer: [conn_count]bool = @splat(false);
    defer {
        for (0..conn_count) |i| {
            if (!closed_peer[i]) _ = c.close(fds_arr[i][1]);
        }
    }

    var rbufs: [conn_count][4096]u8 = undefined;
    var wbufs: [conn_count][4096]u8 = undefined;
    for (0..conn_count) |i| {
        var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
        var w = peerStream(fds_arr[i][1]).writer(testing.io, &wbufs[i]);
        try rawHandshake(&r.interface, &w.interface);
    }
    // Let all 4 connections settle into readIdleHeader (1 leader, 3 followers).
    Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

    // Close connections 0 and 1 so even if either held the single-poller token,
    // it exits and hands the token to one of connections 2..3.
    for (0..2) |i| {
        _ = c.close(fds_arr[i][1]);
        closed_peer[i] = true;
        threads[i].join();
    }
    Io.sleep(testing.io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};

    // Signal-safe bare store without calling requestStop(): the elected survivor
    // must detect it within ~200ms and broadcast to all remaining connections.
    const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    srv.stop.store(true, .release);

    for (2..conn_count) |i| {
        var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
        var ga = try readFrameOfType(testing.allocator, &r.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
        threads[i].join();
    }
    const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 1_000);
}

test "server batches multi-frame sendBody and sendComplete into bounded 64 KiB flushes" {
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
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };

    // Case 1: Response.send with 40 KiB (> 16 KiB frame limit, <= 64 KiB batch) -> 1 flush, HEADERS + 3 DATA.
    {
        var cw_sink: CountingWriter = .{
            .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } },
        };
        defer cw_sink.bytes.deinit(testing.allocator);

        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &cw_sink.writer, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
            .send_window = 256 * 1024,
        };
        conn.bindWriter();
        defer conn.deinit();

        var st: H2Stream = .{
            .conn = &conn,
            .id = 1,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 256 * 1024,
        };
        defer st.arena_state.deinit();

        const body = try testing.allocator.alloc(u8, 40_000);
        defer testing.allocator.free(body);
        for (body, 0..) |*b, i| b.* = @truncate(i *% 5);

        var h2: H2Sink = .{ .stream = &st };
        var res: types.Response = .{ .arena = st.arena(), .sink = h2.sink(), .minor_version = 0 };
        try res.send(200, "application/octet-stream", body);
        try testing.expectEqual(@as(usize, 1), cw_sink.flushes);

        var pos: usize = 0;
        const fh_hdr = parseHeader(cw_sink.bytes.items[0..9]);
        try testing.expectEqual(FrameType.headers, fh_hdr.ftype);
        pos = 9 + fh_hdr.length;

        var data_frames: usize = 0;
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        while (pos < cw_sink.bytes.items.len) {
            const fh = parseHeader(cw_sink.bytes.items[pos..][0..9]);
            pos += 9;
            try testing.expectEqual(FrameType.data, fh.ftype);
            try testing.expect(fh.length <= 16384);
            try got.appendSlice(testing.allocator, cw_sink.bytes.items[pos .. pos + fh.length]);
            pos += fh.length;
            data_frames += 1;
            const is_last = pos == cw_sink.bytes.items.len;
            try testing.expectEqual(is_last, (fh.flags & flag_end_stream) != 0);
        }
        try testing.expectEqual(@as(usize, 3), data_frames);
        try testing.expectEqualSlices(u8, body, got.items);
    }

    // Case 2: Streaming sendBodyImpl with 140 KiB -> 3 bounded 64 KiB flushes (9 DATA frames).
    {
        var cw_sink: CountingWriter = .{
            .writer = .{ .buffer = wbuf, .vtable = &.{ .drain = CountingWriter.drain } },
        };
        defer cw_sink.bytes.deinit(testing.allocator);

        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &cw_sink.writer, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
            .send_window = 256 * 1024,
        };
        conn.bindWriter();
        defer conn.deinit();

        var st: H2Stream = .{
            .conn = &conn,
            .id = 3,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 256 * 1024,
        };
        defer st.arena_state.deinit();

        const big = try testing.allocator.alloc(u8, 140_000);
        defer testing.allocator.free(big);
        for (big, 0..) |*b, i| b.* = @truncate(i *% 11);

        try st.sendBodyImpl(big, true);
        try testing.expectEqual(@as(usize, 3), cw_sink.flushes);
    }
}

test "ConnWriter piggybacks control frames without blocking when cw.mu is contended and enforces write_timeout_ms" {
    // Part A: non-blocking control piggybacking while a slow writer holds cw.mu.
    {
        const WireSink = struct {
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
        var buf: [4096]u8 = undefined;
        var ws: WireSink = .{ .writer = .{ .buffer = &buf, .vtable = &.{ .drain = WireSink.drain } } };
        defer ws.bytes.deinit(testing.allocator);

        var cw: ConnWriter = .{ .io = testing.io, .w = &ws.writer, .gpa = testing.allocator };
        defer cw.deinit();

        const Holder = struct {
            cw: *ConnWriter,
            locked: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                self.cw.lock();
                self.locked.store(true, .release);
                Io.sleep(testing.io, .{ .nanoseconds = 80 * std.time.ns_per_ms }, .awake) catch {};
                self.cw.finishAndUnlock(null) catch {};
            }
        };
        var h: Holder = .{ .cw = &cw };
        const th = try std.Thread.spawn(.{}, Holder.run, .{&h});
        while (!h.locked.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        const ping_payload: [8]u8 = @splat(0x77);
        try cw.frame(.ping, flag_ack, 0, &ping_payload);
        cw.writeWindowUpdates(1, 2048, 2048);
        const enqueue_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        // Must enqueue without waiting for the 80ms holder!
        try testing.expect(enqueue_ms < 50);

        th.join();
        // Holder's finishAndUnlock must have flushed PING(ACK) + both WINDOW_UPDATEs (17 + 13 + 13 = 43 B).
        try testing.expectEqual(@as(usize, 43), ws.bytes.items.len);
        const f1 = parseHeader(ws.bytes.items[0..9]);
        try testing.expectEqual(FrameType.ping, f1.ftype);
        try testing.expectEqual(flag_ack, f1.flags);
    }

    // Part B: write_timeout_ms aborts a stalled transport drain promptly.
    {
        const StallSink = struct {
            writer: Io.Writer,
            fn drain(_: *Io.Writer, _: []const []const u8, _: usize) Io.Writer.Error!usize {
                Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_s }, .awake) catch return error.WriteFailed;
                return error.WriteFailed;
            }
        };
        var ss: StallSink = .{ .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = StallSink.drain } } };
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &ss.writer, .gpa = testing.allocator, .write_timeout_ms = 50 },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        };
        conn.bindWriter();
        defer conn.deinit();

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        const p: [8]u8 = @splat(0);
        try testing.expectError(error.Timeout, conn.cw.frame(.ping, 0, 0, &p));
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
        try testing.expect(conn.cw.broken);
        try testing.expect(conn.closing.load(.acquire));
    }
}

test "server FloodGuard rejects 1-byte WINDOW_UPDATE silly-window floods while allowing normal increments" {
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2EchoHandler,
        .config = .{
            .max_control_frames_per_window = 6,
            .control_frame_window_ms = 10_000,
        },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // 15 normal >= 1024-byte WINDOW_UPDATEs must NOT trip FloodGuard.
    var normal_wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &normal_wu, 4096, .big);
    for (0..15) |_| try writeFrame(&writer.interface, .window_update, 0, 0, &normal_wu);

    const ping: [8]u8 = @splat(0x22);
    try writeFrame(&writer.interface, .ping, 0, 0, &ping);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const is_pong = f.header.ftype == .ping and (f.header.flags & flag_ack != 0);
        f.deinit(testing.allocator);
        if (is_pong) break;
    }

    // 1-byte WINDOW_UPDATE flood exceeds max_control_frames_per_window -> GOAWAY(ENHANCE_YOUR_CALM).
    var tiny_wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &tiny_wu, 1, .big);
    for (0..10) |_| writeFrame(&writer.interface, .window_update, 0, 0, &tiny_wu) catch break;

    var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer ga.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
}

test "idle follower broadcasts bare srv.stop.store(true) when woken by single-waiter handoff (#49)" {
    // Pre-claim `stop_poller = 1` so all 3 connections enter the follower path
    // with `idle_timeout_ms = 0` (unbounded), then flip bare `stop = true`,
    // release `stop_poller = 0`, and wake ONLY ONE follower (`futexWake(..., 1)`).
    // That single woken follower must broadcast and wake the other 2 followers!
    const conn_count = 3;
    var fds_arr: [conn_count][2]c_int = undefined;
    var threads: [conn_count]std.Thread = undefined;
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .idle_timeout_ms = 0 },
    };
    srv.stop_poller.store(1, .release);
    for (0..conn_count) |i| {
        fds_arr[i] = try newSocketPair();
        threads[i] = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds_arr[i][0] });
    }
    defer {
        for (0..conn_count) |i| _ = c.close(fds_arr[i][1]);
    }

    var rbufs: [conn_count][4096]u8 = undefined;
    var wbufs: [conn_count][4096]u8 = undefined;
    for (0..conn_count) |i| {
        var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
        var w = peerStream(fds_arr[i][1]).writer(testing.io, &wbufs[i]);
        try rawHandshake(&r.interface, &w.interface);
    }
    Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};

    const start = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    srv.stop.store(true, .release);
    srv.stop_poller.store(0, .release);
    // Simulate a leader exiting via cancellation right after bare `stop` was set:
    // wake only 1 follower via `forwardStopLeaderIfVacant` / single-waiter handoff.
    _ = srv.stop_wake.fetchAdd(1, .release);
    testing.io.futexWake(u32, &srv.stop_wake.raw, 1);

    for (0..conn_count) |i| {
        var r = peerStream(fds_arr[i][1]).reader(testing.io, &rbufs[i]);
        var ga = try readFrameOfType(testing.allocator, &r.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
        threads[i].join();
    }
    const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - start, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 1_000);
}

test "ConnWriter.writeWindowUpdates marks connection broken on ctrl_buf OOM instead of dropping credit (#49)" {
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
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
    var conn: Connection = .{
        .srv = &srv,
        .gpa = testing.allocator,
        .io = testing.io,
        .cw = .{ .io = testing.io, .w = &ns.writer, .gpa = testing.failing_allocator },
        .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
    };
    conn.bindWriter();
    defer conn.deinit();

    const Holder = struct {
        cw: *ConnWriter,
        locked: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.cw.lock();
            self.locked.store(true, .release);
            while (!self.release.load(.acquire)) {
                Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
            }
            self.cw.finishAndUnlock(null) catch |e| {
                self.err = e;
            };
        }
    };
    var h: Holder = .{ .cw = &conn.cw };
    const th = try std.Thread.spawn(.{}, Holder.run, .{&h});
    while (!h.locked.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }

    conn.cw.writeWindowUpdates(1, 4096, 4096);
    try testing.expect(conn.closing.load(.acquire));

    h.release.store(true, .release);
    th.join();
    try testing.expectEqual(@as(?anyerror, error.WriteFailed), h.err);
    try testing.expect(conn.cw.broken);
}

test "server stateful HPACK EncoderContext compresses repeated headers and skips reset streams" {
    // 1. Whitebox: a stream reset before `encodeAndWriteResponse` acquires `cw.mu`
    //    must NOT mutate `conn.cw.enc.dyn` (preventing HPACK desync on later streams).
    {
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
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{
                .io = testing.io,
                .w = &ns.writer,
                .gpa = testing.allocator,
                .enc = hpack.EncoderContext.initWithMaxSize(4096),
            },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
        };
        conn.bindWriter();
        defer conn.deinit();

        var st: H2Stream = .{
            .conn = &conn,
            .id = 1,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 65535,
        };
        defer st.arena_state.deinit();
        st.reset.store(true, .release);

        const hdrs = [_]types.Header{.{ .name = "x-should-not-index", .value = "nope" }};
        try testing.expectError(error.StreamReset, conn.encodeAndWriteResponse(&st, 200, &hdrs, 0, false, "", true, false));
        try testing.expectEqual(@as(usize, 0), conn.cw.enc.dyn.len());
    }

    // 2. End-to-end wire check: second response on same connection is compressed via dynamic table.
    const EdgeHandler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            try ctx.res.header("server", "zig-cdn-edge/2.0");
            try ctx.res.header("cache-control", "public, max-age=31536000, immutable");
            try ctx.res.header("x-edge-pop", "nrt-01");
            try ctx.res.header("set-cookie", "sid=secret-token");
            try ctx.res.send(200, "application/json", "{\"ok\":true}");
        }
    };
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = EdgeHandler.handle };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var dec = hpack.Decoder.init(testing.allocator, our_header_table_size);
    defer dec.deinit();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const req_block = [_]u8{ 0x82, 0x87, 0x84 }; // GET https /
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);
    var resp1_len: usize = 0;
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .headers and f.header.sid == 1) {
            resp1_len = f.payload.len;
            const hs1 = try dec.decode(arena, f.payload);
            try testing.expectEqualStrings("nrt-01", findHeaderValue(hs1, "x-edge-pop").?);
            try testing.expectEqualStrings("sid=secret-token", findHeaderValue(hs1, "set-cookie").?);
        } else if (f.header.ftype == .data and f.header.sid == 1 and (f.header.flags & flag_end_stream != 0)) {
            break;
        }
    }

    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &req_block);
    var resp2_len: usize = 0;
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .headers and f.header.sid == 3) {
            resp2_len = f.payload.len;
            const hs2 = try dec.decode(arena, f.payload);
            try testing.expectEqualStrings("zig-cdn-edge/2.0", findHeaderValue(hs2, "server").?);
            try testing.expectEqualStrings("public, max-age=31536000, immutable", findHeaderValue(hs2, "cache-control").?);
            try testing.expectEqualStrings("nrt-01", findHeaderValue(hs2, "x-edge-pop").?);
            try testing.expectEqualStrings("sid=secret-token", findHeaderValue(hs2, "set-cookie").?);
        } else if (f.header.ftype == .data and f.header.sid == 3 and (f.header.flags & flag_end_stream != 0)) {
            break;
        }
    }
    try testing.expect(resp2_len < resp1_len);
}

test "server per-stream send_cond wakes target stream and RST unblocks conn-window waiter" {
    const BigHandler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const payload: [32_768]u8 = @splat('x');
            try ctx.res.send(200, "application/octet-stream", &payload);
        }
    };
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = BigHandler.handle };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [16384]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

    try writer.interface.writeAll(preface);
    try writer.interface.flush();
    var srv_s = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    srv_s.deinit(testing.allocator);

    // Advertise peer INITIAL_WINDOW_SIZE = 16384 so each 32 KiB stream stalls at 16 KiB,
    // and enlarge connection send window to 128 KiB first.
    var st_iw: [6]u8 = undefined;
    putSetting(&st_iw, set_initial_window_size, 16_384);
    try writeFrame(&writer.interface, .settings, 0, 0, &st_iw);
    try writeFrame(&writer.interface, .settings, flag_ack, 0, "");
    var conn_wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &conn_wu, 128 * 1024, .big);
    try writeFrame(&writer.interface, .window_update, 0, 0, &conn_wu);

    const req_block = [_]u8{ 0x82, 0x87, 0x84 };
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &req_block);
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &req_block);

    // Drain initial 16 KiB from both streams.
    var got1: usize = 0;
    var got3: usize = 0;
    while (got1 < 16_384 or got3 < 16_384) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .data) {
            if (f.header.sid == 1) got1 += f.payload.len;
            if (f.header.sid == 3) got3 += f.payload.len;
        }
    }

    // Grant credit ONLY to stream 3; stream 3 must finish while stream 1 stays parked.
    var s_wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &s_wu, 16_384, .big);
    try writeFrame(&writer.interface, .window_update, 0, 3, &s_wu);
    while (got3 < 32_768) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .data) {
            try testing.expectEqual(@as(u31, 3), f.header.sid);
            got3 += f.payload.len;
        }
    }

    // Now grant credit to stream 1 so it finishes too.
    try writeFrame(&writer.interface, .window_update, 0, 1, &s_wu);
    while (got1 < 32_768) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .data and f.header.sid == 1) {
            got1 += f.payload.len;
        }
    }

    // Sub-case 2 (#50 review P3): exhaust `conn.send_window == 0` while per-stream
    // `send_window > 0` so senders park on `conn.send_cond` (`waiting_conn_window == true`);
    // verify stream-level WINDOW_UPDATE keeps them asleep, RST_STREAM wakes the reset
    // stream immediately, and connection-level WINDOW_UPDATE(0) wakes the survivor.
    {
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
        var w_srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &w_srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &ns.writer, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
            .send_window = 0, // connection send window exhausted
            .highest_stream_id = 7,
        };
        conn.bindWriter();
        defer conn.deinit();

        var st5: H2Stream = .{
            .conn = &conn,
            .id = 5,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 16_384,
        };
        defer st5.arena_state.deinit();
        var st7: H2Stream = .{
            .conn = &conn,
            .id = 7,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 16_384,
        };
        defer st7.arena_state.deinit();

        try conn.streams.put(testing.allocator, 5, &st5);
        try conn.streams.put(testing.allocator, 7, &st7);
        defer {
            _ = conn.streams.remove(5);
            _ = conn.streams.remove(7);
        }

        const Sender = struct {
            st: *H2Stream,
            err: ?anyerror = null,
            done: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                self.st.sendBodyImpl("conn-window-gated", true) catch |e| {
                    self.err = e;
                };
                self.done.store(true, .release);
            }
        };
        var w5: Sender = .{ .st = &st5 };
        var w7: Sender = .{ .st = &st7 };
        const th5 = try std.Thread.spawn(.{}, Sender.run, .{&w5});
        const th7 = try std.Thread.spawn(.{}, Sender.run, .{&w7});

        // Wait until both threads are parked on `conn.send_cond` (`waiting_conn_window == true`).
        while (true) {
            conn.send_mu.lockUncancelable(testing.io);
            const both_parked = st5.waiting_conn_window and st7.waiting_conn_window;
            conn.send_mu.unlock(testing.io);
            if (both_parked) break;
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        // Stream-level WINDOW_UPDATE on sid=5 (or sid=7) must NOT unblock either
        // sender while `conn.send_window` remains 0.
        var wu4k: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu4k, 4096, .big);
        try testing.expect(handleWindowUpdate(&conn, .{ .length = 4, .ftype = .window_update, .flags = 0, .sid = 5 }, &wu4k));
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
        try testing.expect(!w5.done.load(.acquire));
        try testing.expect(!w7.done.load(.acquire));

        // RST_STREAM(5) must wake `st5` out of `conn.send_cond` (`error.StreamReset`)
        // while `st7` stays parked waiting for connection-level credit.
        try testing.expect(resetStream(&conn, 5));
        th5.join();
        try testing.expectEqual(@as(?anyerror, error.StreamReset), w5.err);
        try testing.expect(!w7.done.load(.acquire));

        // Connection-level WINDOW_UPDATE(0) wakes `st7` to finish sending.
        try testing.expect(handleWindowUpdate(&conn, .{ .length = 4, .ftype = .window_update, .flags = 0, .sid = 0 }, &wu4k));
        th7.join();
        try testing.expectEqual(@as(?anyerror, null), w7.err);
    }
}

test "server refuseStream decodeDiscard preserves HPACK dynamic table for later streams" {
    const GateHandler = struct {
        var entered = std.atomic.Value(bool).init(false);
        var release = std.atomic.Value(bool).init(false);
        fn handle(ctx: *types.Context) anyerror!void {
            if (std.mem.eql(u8, ctx.req.path(), "/hold")) {
                entered.store(true, .release);
                while (!release.load(.acquire)) {
                    Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
                }
                try ctx.res.send(200, "text/plain", "held");
                return;
            }
            try ctx.res.send(200, "text/plain", ctx.req.get("x-origin-pool") orelse "missing");
        }
    };
    GateHandler.entered.store(false, .release);
    GateHandler.release.store(false, .release);

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = GateHandler.handle,
        .config = .{ .max_concurrent_streams = 1 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var enc = hpack.EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(testing.allocator);

    // Stream 1 occupies the single concurrency slot.
    try enc.encodeRequest(testing.allocator, &req_buf, "GET", "https", "/hold", "cdn.test", &.{});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_buf.items);
    while (!GateHandler.entered.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Stream 3 exceeds max_concurrent_streams -> refused via `decodeDiscard`,
    // yet seeds `x-origin-pool: primary` into the server's HPACK dynamic table!
    req_buf.clearRetainingCapacity();
    try enc.encodeRequest(testing.allocator, &req_buf, "GET", "https", "/refused", "cdn.test", &.{
        .{ .name = "x-origin-pool", .value = "primary" },
    });
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req_buf.items);
    var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
    try testing.expectEqual(@as(u31, 3), rst.header.sid);
    rst.deinit(testing.allocator);

    // Release Stream 1 and drain its response.
    GateHandler.release.store(true, .release);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const done1 = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
        f.deinit(testing.allocator);
        if (done1) break;
    }

    // Stream 5 references `x-origin-pool: primary` as a 1-byte dynamic index!
    req_buf.clearRetainingCapacity();
    try enc.encodeRequest(testing.allocator, &req_buf, "GET", "https", "/check", "cdn.test", &.{
        .{ .name = "x-origin-pool", .value = "primary" },
    });
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, req_buf.items);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .data and f.header.sid == 5) {
            try testing.expectEqualStrings("primary", f.payload);
            break;
        }
    }
}

test "server sliding-window reset & REFUSED_STREAM flood protection and configurable max_header_list_size" {
    // 1. Long-lived NAT/proxy connection (`streams_opened = 50_000`) cannot dilute a
    // sudden Rapid Reset burst: 6th reset within window trips `ENHANCE_YOUR_CALM`.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2EchoHandler,
            .config = .{
                .max_stream_resets_per_window = 5,
                .stream_reset_window_ms = 10_000,
                .max_header_list_size = 1024,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);

        try writer.interface.writeAll(preface);
        try writer.interface.flush();
        var s = try readFrameOfType(testing.allocator, &reader.interface, .settings);
        var adv_mhls: ?u32 = null;
        var adv_no_7540: ?u32 = null;
        var si: usize = 0;
        while (si + 6 <= s.payload.len) : (si += 6) {
            const id = std.mem.readInt(u16, s.payload[si..][0..2], .big);
            const val = std.mem.readInt(u32, s.payload[si + 2 ..][0..4], .big);
            if (id == set_max_header_list_size) adv_mhls = val;
            if (id == set_no_rfc7540_priorities) adv_no_7540 = val;
        }
        s.deinit(testing.allocator);
        try testing.expectEqual(@as(?u32, 1024), adv_mhls);
        try testing.expectEqual(@as(?u32, 1), adv_no_7540);

        try writeFrame(&writer.interface, .settings, 0, 0, "");
        try writeFrame(&writer.interface, .settings, flag_ack, 0, "");

        // First complete 20 normal requests (would have allowed 10+ resets under old > opened/2 ratio).
        const req_block = [_]u8{ 0x82, 0x87, 0x84 };
        var sid: u31 = 1;
        for (0..20) |_| {
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, &req_block);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                const es = f.header.sid == sid and (f.header.flags & flag_end_stream != 0);
                f.deinit(testing.allocator);
                if (es) break;
            }
            sid += 2;
        }

        // Now fire 6 rapid resets -> must trip GOAWAY(ENHANCE_YOUR_CALM) despite 20 prior streams.
        var rst_payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &rst_payload, @backingInt(ErrorCode.cancel), .big);
        for (0..6) |_| {
            writeFrame(&writer.interface, .headers, flag_end_headers, sid, &req_block) catch break;
            writeFrame(&writer.interface, .rst_stream, 0, sid, &rst_payload) catch break;
            sid += 2;
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 2. Exceeding configured `max_header_list_size` sends GOAWAY(ENHANCE_YOUR_CALM).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_header_list_size = 256 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var blk: std.ArrayList(u8) = .empty;
        const big_val: [300]u8 = @splat('v');
        try hpack.Encoder.encodeRequest(arena_state.allocator(), &blk, "GET", "https", "/", "example.com", &.{
            .{ .name = "x-big", .value = &big_val },
        });
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, blk.items);
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 3. Overloaded REFUSED_STREAM flood above `max_concurrent_streams` trips ENHANCE_YOUR_CALM.
    {
        const Hold = struct {
            var entered = std.atomic.Value(bool).init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                entered.store(true, .release);
                var buf: [16]u8 = undefined;
                if (ctx.body_reader) |br| _ = br.read(&buf) catch {};
            }
        };
        Hold.entered.store(false, .release);

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Hold.handle,
            .config = .{
                .max_concurrent_streams = 1,
                .max_stream_resets_per_window = 4,
                .stream_reset_window_ms = 10_000,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const req_block = [_]u8{ 0x82, 0x87, 0x84 };
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &req_block);
        while (!Hold.entered.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }
        // Flood 5 excess streams while stream 1 pins the concurrency cap -> 5th trips GOAWAY.
        var sid: u31 = 3;
        for (0..5) |_| {
            writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, &req_block) catch break;
            sid += 2;
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }
}

test "server RFC 9218 extensible priority scheduler preempts low-urgency streams and round-robins incremental peers" {
    const PrioHandler = struct {
        var ready_count = std.atomic.Value(u32).init(0);
        fn handle(ctx: *types.Context) anyerror!void {
            if (std.mem.eql(u8, ctx.req.path(), "/drain")) {
                const drain_body: [65_535]u8 = @splat('z');
                try ctx.res.send(200, "application/octet-stream", &drain_body);
                return;
            }
            const ch: u8 = switch (ctx.req.priority.urgency) {
                0 => 'A',
                2 => if (std.mem.eql(u8, ctx.req.path(), "/inc1")) 'B' else 'C',
                else => 'D',
            };
            const body: [32_768]u8 = @splat(ch);
            try ctx.res.flushHead();
            _ = ready_count.fetchAdd(1, .acq_rel);
            try ctx.res.write(&body);
        }
    };
    PrioHandler.ready_count.store(0, .release);

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = PrioHandler.handle,
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [16384]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var enc = hpack.EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var hbuf: std.ArrayList(u8) = .empty;
    defer hbuf.deinit(testing.allocator);

    // Exhaust the server's initial 65535-byte `conn.send_window` on sid=1 while
    // keeping `INITIAL_WINDOW_SIZE = 65535` so subsequent streams have per-stream
    // window > 0 and deterministically queue inside `conn.sched` waiting for conn credit!
    try enc.encodeRequest(testing.allocator, &hbuf, "GET", "https", "/drain", "cdn.test", &.{});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, hbuf.items);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const done1 = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
        f.deinit(testing.allocator);
        if (done1) break;
    }

    // Pre-open PRIORITY_UPDATE for future stream 9 (overrides its `Priority: u=7` header to `u=0`!).
    var pre_pu: [7]u8 = undefined;
    std.mem.writeInt(u32, pre_pu[0..4], 9, .big);
    @memcpy(pre_pu[4..7], "u=0");
    try writeFrame(&writer.interface, .priority_update, 0, 0, &pre_pu);

    // Open sid=3 (u=6 low), sid=5 (u=2, i), sid=7 (u=2, i), sid=9 (header u=7, overridden to u=0 by pre_pu).
    const specs = [_]struct { sid: u31, path: []const u8, prio: []const u8 }{
        .{ .sid = 3, .path = "/low", .prio = "u=6" },
        .{ .sid = 5, .path = "/inc1", .prio = "u=2, i" },
        .{ .sid = 7, .path = "/inc2", .prio = "u=2, i" },
        .{ .sid = 9, .path = "/crit", .prio = "u=7" },
    };
    for (specs) |sp| {
        hbuf.clearRetainingCapacity();
        try enc.encodeRequest(testing.allocator, &hbuf, "GET", "https", sp.path, "cdn.test", &.{
            .{ .name = "priority", .value = sp.prio },
        });
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sp.sid, hbuf.items);
    }

    while (PrioHandler.ready_count.load(.acquire) < 4) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }
    Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

    // Grant 128 KiB connection send credit now that all 4 streams are queued in `conn.sched`!
    var cwu: [4]u8 = undefined;
    std.mem.writeInt(u32, &cwu, 128 * 1024, .big);
    try writeFrame(&writer.interface, .window_update, 0, 0, &cwu);

    var order: [8]u31 = @splat(0);
    var order_len: usize = 0;
    var done_streams: usize = 0;
    var bytes_per_sid: [10]usize = @splat(0);
    while (done_streams < 4) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .data and f.payload.len > 0) {
            bytes_per_sid[f.header.sid] += f.payload.len;
            if (order_len < order.len) {
                order[order_len] = f.header.sid;
                order_len += 1;
            }
        }
        if ((f.header.ftype == .data or f.header.ftype == .headers) and (f.header.flags & flag_end_stream != 0)) {
            done_streams += 1;
        }
    }
    // Critical stream 9 (`u=0`, non-incremental) MUST send both of its 16 KiB frames BEFORE
    // lower-urgency stream 3 (`u=6`), and incremental streams 5 & 7 (`u=2, i`) interleave before 3!
    try testing.expectEqual(@as(usize, 32_768), bytes_per_sid[9]);
    try testing.expectEqual(@as(usize, 32_768), bytes_per_sid[5]);
    try testing.expectEqual(@as(usize, 32_768), bytes_per_sid[7]);
    try testing.expectEqual(@as(usize, 32_768), bytes_per_sid[3]);
    // First two DATA frames belong to u=0 stream 9; last two DATA frames belong to u=6 stream 3;
    // middle four DATA frames alternate between u=2,i streams 5 and 7!
    try testing.expectEqual(@as(u31, 9), order[0]);
    try testing.expectEqual(@as(u31, 9), order[1]);
    try testing.expect(order[2] == 5 or order[2] == 7);
    try testing.expect(order[3] != order[2] and (order[3] == 5 or order[3] == 7));
    try testing.expectEqual(@as(u31, 3), order[6]);
    try testing.expectEqual(@as(u31, 3), order[7]);
}

test "PR 51 review regressions: early_closed HEADERS one-shot, draining HEADERS flood, malformed PRIORITY_UPDATE, and NO_RFC7540_PRIORITIES downgrade" {
    // 1. [P2] Repeated HEADERS on an `early_closed` stream: first late trailer is excused
    // and clears the slot; subsequent HEADERS on the same `sid` count toward `recordReset`
    // and trip `GOAWAY(ENHANCE_YOUR_CALM)`.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = earlyRespondHandler,
            .config = .{
                .max_stream_resets_per_window = 3,
                .stream_reset_window_ms = 10_000,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Stream 1 opened without END_STREAM -> earlyRespondHandler finishes early -> `sid=1` enters `early_closed`.
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (es) break;
        }
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

        // Send 5 closed-stream HEADERS on `sid=1`: 1st is excused (clears slot), next 4 hit `recordReset` (> 3) -> GOAWAY!
        const t_block = [_]u8{ 0x00, 3, 'x', '-', 't', 1, '1' };
        for (0..5) |_| {
            writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &t_block) catch break;
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 2. Peer-triggered `draining` (`GOAWAY(NO_ERROR)`) while a stream is open still bounds `HEADERS` floods.
    {
        const Hold = struct {
            var entered = std.atomic.Value(bool).init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                entered.store(true, .release);
                var buf: [16]u8 = undefined;
                if (ctx.body_reader) |br| _ = br.read(&buf) catch {};
            }
        };
        Hold.entered.store(false, .release);

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Hold.handle,
            .config = .{
                .max_stream_resets_per_window = 3,
                .stream_reset_window_ms = 10_000,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        while (!Hold.entered.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }
        const ga_ok: [8]u8 = @splat(0);
        try writeFrame(&writer.interface, .goaway, 0, 0, &ga_ok);
        var sid: u31 = 3;
        for (0..4) |_| {
            writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, &trailers_req_block) catch break;
            sid += 2;
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 3. [P3] Malformed `PRIORITY_UPDATE` is ignored without resetting active or idle stream urgency to 3,
    // and `SETTINGS_NO_RFC7540_PRIORITIES` `1 -> 0` downgrade is rejected with `GOAWAY(PROTOCOL_ERROR)`.
    {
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
        var w_srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &w_srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &ns.writer, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, our_header_table_size),
            .highest_stream_id = 1,
        };
        conn.bindWriter();
        defer conn.deinit();

        var st1: H2Stream = .{
            .conn = &conn,
            .id = 1,
            .arena_state = std.heap.ArenaAllocator.init(testing.allocator),
            .req = .{},
            .send_window = 16_384,
            .priority = .{ .urgency = 0, .incremental = true },
        };
        defer st1.arena_state.deinit();
        try conn.streams.put(testing.allocator, 1, &st1);
        defer _ = conn.streams.remove(1);

        // Malformed SF syntax ("u=0, " and "u=0, \"unclosed") on open sid=1 MUST keep `u=0, i=true`.
        var bad_open: [9]u8 = undefined;
        std.mem.writeInt(u32, bad_open[0..4], 1, .big);
        @memcpy(bad_open[4..9], "u=0, ");
        try testing.expect(handlePriorityUpdate(&conn, &bad_open));
        try testing.expectEqual(StreamPriority{ .urgency = 0, .incremental = true }, st1.priority);

        // Malformed SF syntax on idle sid=5 MUST NOT insert `.default` into `pending_priorities`.
        var bad_idle: [9]u8 = undefined;
        std.mem.writeInt(u32, bad_idle[0..4], 5, .big);
        @memcpy(bad_idle[4..9], "u=0, ");
        try testing.expect(handlePriorityUpdate(&conn, &bad_idle));
        try testing.expectEqual(@as(?StreamPriority, null), conn.takePendingPriority(5));

        // SETTINGS_NO_RFC7540_PRIORITIES: 1 -> 0 downgrade on Server is PROTOCOL_ERROR.
        var set1: [6]u8 = undefined;
        putSetting(&set1, set_no_rfc7540_priorities, 1);
        try testing.expect(handleSettings(&conn, .{ .length = 6, .ftype = .settings, .flags = 0, .sid = 0 }, &set1));
        var set0: [6]u8 = undefined;
        putSetting(&set0, set_no_rfc7540_priorities, 0);
        try testing.expect(!handleSettings(&conn, .{ .length = 6, .ftype = .settings, .flags = 0, .sid = 0 }, &set0));
    }
}

test "Phase 4 server: fallback thread join safety under 50-stream stress, stream_pool reuse, corking, and writeVec" {
    // 1. 50-stream stress under `concurrent_limit = .nothing` (every worker + watchdog
    // uses `spawnFallbackThread` and is joined before `Connection` stack frame exits).
    {
        const FallbackHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                ctx.setDeadlineIn(500 * std.time.ns_per_ms);
                try ctx.res.setCork(true);
                try ctx.res.header("x-scheme", ctx.req.scheme);
                try ctx.res.header("x-auth", ctx.req.authority);
                const parts = [_][]const u8{ "ok:", ctx.req.path() };
                try ctx.res.writeVec(&parts);
                try ctx.res.finish();
            }
        };

        var no_conc: Io.Threaded = .init(testing.allocator, .{
            .concurrent_limit = .nothing,
            .environ = .empty,
        });
        defer no_conc.deinit();

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = no_conc.io(),
            .gpa = testing.allocator,
            .handler = FallbackHandler.handle,
            .config = .{ .head_timeout_ms = 0, .write_timeout_ms = 0, .idle_timeout_ms = 0 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });

        var closed_peer = false;
        defer {
            if (!closed_peer) _ = c.close(fds[1]);
            th.join();
        }

        var rbuf: [8192]u8 = undefined;
        var wbuf: [8192]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var enc = hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var hbuf: std.ArrayList(u8) = .empty;
        defer hbuf.deinit(testing.allocator);

        var sid: u31 = 1;
        for (0..50) |i| {
            var pbuf: [24]u8 = undefined;
            const path = std.fmt.bufPrint(&pbuf, "/fb/{d}", .{i}) catch unreachable;
            hbuf.clearRetainingCapacity();
            try enc.encodeRequest(testing.allocator, &hbuf, "GET", "https", path, "edge.test:8443", &.{});
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, hbuf.items);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                if (f.header.ftype == .rst_stream or f.header.ftype == .goaway) {
                    f.deinit(testing.allocator);
                    return error.UnexpectedStreamReset;
                }
                const done = f.header.sid == sid and (f.header.flags & flag_end_stream != 0);
                f.deinit(testing.allocator);
                if (done) break;
            }
            sid += 2;
        }
        try testing.expectEqual(@as(u32, 0), srv.activeStreams());
        _ = c.close(fds[1]);
        closed_peer = true;
    }

    // 2. Scatter-gather `writeVec` across frame boundaries + `req.getAll` + `req.scheme`/`req.authority`.
    {
        const VecHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                ctx.res.status(200);
                try ctx.res.header("x-req-scheme", ctx.req.scheme);
                try ctx.res.header("x-req-auth", ctx.req.authority);
                var count: usize = 0;
                var it = ctx.req.getAll("accept");
                while (it.next()) |_| count += 1;
                var cbuf: [8]u8 = undefined;
                try ctx.res.header("x-accept-count", std.fmt.bufPrint(&cbuf, "{d}", .{count}) catch "0");
                try ctx.res.flushHead();

                const part_a: [10_000]u8 = @splat('a');
                const part_b: [10_000]u8 = @splat('b');
                const part_c = "tail";
                const vecs = [_][]const u8{ &part_a, "", &part_b, part_c };
                try ctx.res.writeVec(&vecs);
                try ctx.res.flush();
                try ctx.res.finish();
            }
        };

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = VecHandler.handle };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer th.join();
        defer _ = c.close(fds[1]);

        var rbuf: [16384]u8 = undefined;
        var wbuf: [8192]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var enc = hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var dec = hpack.Decoder.init(testing.allocator, our_header_table_size);
        defer dec.deinit();
        var hbuf: std.ArrayList(u8) = .empty;
        defer hbuf.deinit(testing.allocator);
        try enc.encodeRequest(testing.allocator, &hbuf, "GET", "https", "/vec", "cdn.example.org:443", &.{
            .{ .name = "accept", .value = "text/html" },
            .{ .name = "accept", .value = "application/xhtml+xml" },
        });
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, hbuf.items);

        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var body_acc: std.ArrayList(u8) = .empty;
        defer body_acc.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .headers and f.header.sid == 1) {
                const hs = try dec.decode(arena_state.allocator(), f.payload);
                try testing.expectEqualStrings("https", findHeaderValue(hs, "x-req-scheme").?);
                try testing.expectEqualStrings("cdn.example.org:443", findHeaderValue(hs, "x-req-auth").?);
                try testing.expectEqualStrings("2", findHeaderValue(hs, "x-accept-count").?);
            } else if (f.header.ftype == .data and f.header.sid == 1) {
                try body_acc.appendSlice(testing.allocator, f.payload);
                if (f.header.flags & flag_end_stream != 0) break;
            }
        }
        try testing.expectEqual(@as(usize, 20_004), body_acc.items.len);
        try testing.expectEqual(@as(u8, 'a'), body_acc.items[0]);
        try testing.expectEqual(@as(u8, 'b'), body_acc.items[10_000]);
        try testing.expectEqualStrings("tail", body_acc.items[20_000..20_004]);
    }
}

test "Phase 4 server: max_global_streams cap across connections, max_decoder_table_size, and active keepalive PING" {
    // 1. `max_global_streams = 2` enforces global limit across two separate connections
    // and `max_decoder_table_size = 0` advertises `SETTINGS_HEADER_TABLE_SIZE = 0`.
    {
        const HoldGate = struct {
            var active_in_handler = std.atomic.Value(u32).init(0);
            var release = std.atomic.Value(bool).init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/hold")) {
                    _ = active_in_handler.fetchAdd(1, .acq_rel);
                    while (!release.load(.acquire)) {
                        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
                    }
                }
                try ctx.res.send(200, "text/plain", "ok");
            }
        };
        HoldGate.active_in_handler.store(0, .release);
        HoldGate.release.store(false, .release);

        const fds_a = try newSocketPair();
        errdefer _ = c.close(fds_a[1]);
        const fds_b = try newSocketPair();
        errdefer _ = c.close(fds_b[1]);

        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = HoldGate.handle,
            .config = .{
                .max_global_streams = 2,
                .max_decoder_table_size = 0,
            },
        };
        const th_a = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds_a[0] });
        const th_b = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds_b[0] });
        defer {
            HoldGate.release.store(true, .release);
            _ = c.close(fds_a[1]);
            _ = c.close(fds_b[1]);
            th_a.join();
            th_b.join();
        }

        var rbuf_a: [4096]u8 = undefined;
        var wbuf_a: [4096]u8 = undefined;
        var ra = peerStream(fds_a[1]).reader(testing.io, &rbuf_a);
        var wa = peerStream(fds_a[1]).writer(testing.io, &wbuf_a);

        try wa.interface.writeAll(preface);
        try wa.interface.flush();
        var sa = try readFrameOfType(testing.allocator, &ra.interface, .settings);
        var saw_hts_zero = false;
        var si: usize = 0;
        while (si + 6 <= sa.payload.len) : (si += 6) {
            const id = std.mem.readInt(u16, sa.payload[si..][0..2], .big);
            const val = std.mem.readInt(u32, sa.payload[si + 2 ..][0..4], .big);
            if (id == set_header_table_size and val == 0) saw_hts_zero = true;
        }
        sa.deinit(testing.allocator);
        try testing.expect(saw_hts_zero);
        try writeFrame(&wa.interface, .settings, 0, 0, "");
        try writeFrame(&wa.interface, .settings, flag_ack, 0, "");

        var rbuf_b: [4096]u8 = undefined;
        var wbuf_b: [4096]u8 = undefined;
        var rb = peerStream(fds_b[1]).reader(testing.io, &rbuf_b);
        var wb = peerStream(fds_b[1]).writer(testing.io, &wbuf_b);
        try rawHandshake(&rb.interface, &wb.interface);

        var hbuf: std.ArrayList(u8) = .empty;
        defer hbuf.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &hbuf, "GET", "https", "/hold", "a.test", &.{});
        try writeFrame(&wa.interface, .headers, flag_end_headers | flag_end_stream, 1, hbuf.items);
        try writeFrame(&wa.interface, .headers, flag_end_headers | flag_end_stream, 3, hbuf.items);
        while (HoldGate.active_in_handler.load(.acquire) < 2) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }
        try testing.expectEqual(@as(u32, 2), srv.activeStreams());

        // Connection B attempts to open sid=1 while global cap (2) is full -> REFUSED_STREAM!
        hbuf.clearRetainingCapacity();
        try hpack.Encoder.encodeRequest(testing.allocator, &hbuf, "GET", "https", "/fast", "b.test", &.{});
        try writeFrame(&wb.interface, .headers, flag_end_headers | flag_end_stream, 1, hbuf.items);
        var rst = try readFrameOfType(testing.allocator, &rb.interface, .rst_stream);
        try testing.expectEqual(@as(u31, 1), rst.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.refused_stream), std.mem.readInt(u32, rst.payload[0..4], .big));
        rst.deinit(testing.allocator);

        // Release connection A's 2 streams; connection B can now open sid=3 cleanly!
        HoldGate.release.store(true, .release);
        var done_a: usize = 0;
        while (done_a < 2) {
            var f = try readFrameAlloc(testing.allocator, &ra.interface);
            if ((f.header.sid == 1 or f.header.sid == 3) and (f.header.flags & flag_end_stream != 0)) done_a += 1;
            f.deinit(testing.allocator);
        }
        while (srv.activeStreams() != 0) {
            Io.sleep(testing.io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
        }

        try writeFrame(&wb.interface, .headers, flag_end_headers | flag_end_stream, 3, hbuf.items);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &rb.interface);
            const es = f.header.sid == 3 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (es) break;
        }
    }

    // 2. Server active keepalive PING (`keepalive_time_ms = 40, keepalive_timeout_ms = 40, idle_timeout_ms = 0`):
    //    emits PING when idle, stays open when ACKed, and closes dead silent peers promptly.
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .idle_timeout_ms = 0,
                .keepalive_time_ms = 40,
                .keepalive_timeout_ms = 40,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Wait for the server's active keepalive PING and ACK it -> connection stays healthy!
        var ping1 = try readFrameOfType(testing.allocator, &reader.interface, .ping);
        try testing.expectEqual(@as(u8, 0), ping1.header.flags & flag_ack);
        try writeFrame(&writer.interface, .ping, flag_ack, 0, ping1.payload);
        ping1.deinit(testing.allocator);

        // Next keepalive PING arrives: do NOT reply -> server closes dead connection within ~80ms!
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        var ping2 = try readFrameOfType(testing.allocator, &reader.interface, .ping);
        ping2.deinit(testing.allocator);
        th.join();
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }

    // 3. [P1-1 regression] Aggressive `keepalive_time_ms = 1` (+ `write_timeout_ms = 500`)
    //    raced against 1,500 rapid 1-byte DATA frames must NEVER poison `FrameWriter`
    //    when `readIdleHeader` cancels `.wait` while a keepalive PING is in flight.
    {
        const FullDrain = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                var buf: [256]u8 = undefined;
                var total: usize = 0;
                if (ctx.body_reader) |br| {
                    while (true) {
                        const n = try br.read(&buf);
                        if (n == 0) break;
                        total += n;
                    }
                }
                var out: [32]u8 = undefined;
                const msg = std.fmt.bufPrint(&out, "{d}", .{total}) catch unreachable;
                try ctx.res.send(200, "text/plain", msg);
            }
        };
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = FullDrain.handle,
            .config = .{
                .idle_timeout_ms = 0,
                .keepalive_time_ms = 1,
                .keepalive_timeout_ms = 500,
                .write_timeout_ms = 500,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        var closed_peer = false;
        defer {
            if (!closed_peer) _ = c.close(fds[1]);
            th.join();
        }

        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const post_block = [_]u8{ 0x83, 0x87, 0x84 };
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &post_block);

        // Drain server PINGs / WINDOW_UPDATEs concurrently while sending 1,500 1-byte DATA frames.
        const ReaderDrainer = struct {
            r: *Io.Reader,
            body_buf: [32]u8 = undefined,
            body_len: usize = 0,
            err: ?anyerror = null,
            fn run(self: *@This()) void {
                while (true) {
                    var f = readFrameAlloc(testing.allocator, self.r) catch |e| {
                        self.err = e;
                        return;
                    };
                    defer f.deinit(testing.allocator);
                    if (f.header.ftype == .goaway or f.header.ftype == .rst_stream) {
                        self.err = error.UnexpectedAbort;
                        return;
                    }
                    if (f.header.ftype == .data and f.header.sid == 1) {
                        const copy_n = @min(f.payload.len, self.body_buf.len - self.body_len);
                        @memcpy(self.body_buf[self.body_len .. self.body_len + copy_n], f.payload[0..copy_n]);
                        self.body_len += copy_n;
                        if (f.header.flags & flag_end_stream != 0) return;
                    }
                }
            }
        };
        var drainer: ReaderDrainer = .{ .r = &reader.interface };
        const drainer_th = try std.Thread.spawn(.{}, ReaderDrainer.run, .{&drainer});

        for (0..1500) |i| {
            const b = [1]u8{@truncate(i)};
            try writeFrame(&writer.interface, .data, if (i == 1499) flag_end_stream else 0, 1, &b);
            if (i % 5 == 0) {
                Io.sleep(testing.io, .{ .nanoseconds = 700 * std.time.ns_per_us }, .awake) catch {};
            }
        }
        drainer_th.join();
        try testing.expectEqual(@as(?anyerror, null), drainer.err);
        try testing.expectEqualStrings("1500", drainer.body_buf[0..drainer.body_len]);
        _ = c.close(fds[1]);
        closed_peer = true;
    }
}

test "Batch 1 server regressions: keepalive PING does not defeat idle_timeout_ms and MadeYouReset malformed HEADERS flood triggers GOAWAY" {
    // 1. Active keepalive (`keepalive_time_ms = 25` < `idle_timeout_ms = 100`): even when
    //    the peer ACKs every keepalive PING, `idle_timeout_ms` MUST still close the idle conn.
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .idle_timeout_ms = 100,
                .keepalive_time_ms = 25,
                .keepalive_timeout_ms = 500,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        var pings_acked: usize = 0;
        while (true) {
            var f = readFrameAlloc(testing.allocator, &reader.interface) catch break;
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .ping and (f.header.flags & flag_ack) == 0) {
                writeFrame(&writer.interface, .ping, flag_ack, 0, f.payload) catch break;
                pings_acked += 1;
            }
        }
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(pings_acked >= 1);
        try testing.expect(elapsed_ms < 1_000);
    }

    // 2. MadeYouReset: flooding malformed 0-byte HEADERS (each provoking server-initiated
    //    RST_STREAM(PROTOCOL_ERROR)) MUST trip FloodGuard and emit GOAWAY(ENHANCE_YOUR_CALM).
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .max_stream_resets_per_window = 5,
                .stream_reset_window_ms = 10_000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var sid: u31 = 1;
        for (0..8) |_| {
            writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, "") catch break;
            sid += 2;
        }
        var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer goaway.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, goaway.payload[4..8], .big));
    }
}

test "Batch 2 server regressions: plain CONNECT, strict authority, HEAD/204/304 suppression, early_closed trailers, half-closed initial window, wakeable drain, and CONTINUATION deadline" {
    // 1. Plain RFC 9113 §8.5 CONNECT & strict authority validation in buildRequest.
    {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const ok_connect = [_]hpack.Header{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":authority", .value = "tunnel.example:443" },
        };
        const req = try buildRequest(arena, &ok_connect);
        try testing.expectEqualStrings("CONNECT", req.method);
        try testing.expectEqualStrings("tunnel.example:443", req.authority);
        try testing.expectEqualStrings("", req.scheme);
        try testing.expectEqualStrings("", req.target);

        // Plain CONNECT with :scheme or :path MUST be rejected.
        try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "tunnel.example:443" },
        }));
        try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":path", .value = "/" },
            .{ .name = ":authority", .value = "tunnel.example:443" },
        }));
        // Invalid :authority / host containing `/` or `?` MUST be rejected.
        try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":path", .value = "/" },
            .{ .name = ":authority", .value = "evil.com/injected" },
        }));
        try testing.expectError(error.BadRequest, buildRequest(arena, &[_]hpack.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":path", .value = "/" },
            .{ .name = "host", .value = "evil.com?q=1" },
        }));
    }

    // 2. H2Sink suppresses DATA on HEAD/204/304 and omits content-length on 204.
    {
        const Handlers = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.target, "/head")) {
                    ctx.res.setContentLength(5);
                    try ctx.res.write("hello");
                    try ctx.res.finish();
                } else if (std.mem.eql(u8, ctx.req.target, "/204")) {
                    ctx.res.status(204);
                    ctx.res.setContentLength(5);
                    try ctx.res.write("never");
                    try ctx.res.finish();
                } else {
                    try ctx.res.send(304, "text/plain", "not-modified-body");
                }
            }
        };
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Handlers.handle,
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var dec = hpack.Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var req_enc: std.ArrayList(u8) = .empty;
        defer req_enc.deinit(testing.allocator);

        // Stream 1: HEAD /head -> content-length: 5 present, 0 DATA bytes.
        try hpack.Encoder.encodeRequest(testing.allocator, &req_enc, "HEAD", "https", "/head", "test.local", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_enc.items);
        var data_bytes_1: usize = 0;
        var cl_1: ?[]const u8 = null;
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid != 1) continue;
            if (f.header.ftype == .headers) {
                const hs = try dec.decode(arena_state.allocator(), f.payload);
                for (hs) |h| if (std.mem.eql(u8, h.name, "content-length")) {
                    cl_1 = h.value;
                };
            } else if (f.header.ftype == .data) {
                data_bytes_1 += f.payload.len;
            }
            if (f.header.flags & flag_end_stream != 0) break;
        }
        try testing.expectEqual(@as(usize, 0), data_bytes_1);
        try testing.expectEqualStrings("5", cl_1.?);

        // Stream 3: GET /204 -> status 204, no content-length, 0 DATA bytes.
        req_enc.clearRetainingCapacity();
        try hpack.Encoder.encodeRequest(testing.allocator, &req_enc, "GET", "https", "/204", "test.local", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req_enc.items);
        var data_bytes_3: usize = 0;
        var has_cl_3 = false;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid != 3) continue;
            if (f.header.ftype == .headers) {
                const hs = try dec.decode(arena_state.allocator(), f.payload);
                for (hs) |h| if (std.mem.eql(u8, h.name, "content-length")) {
                    has_cl_3 = true;
                };
            } else if (f.header.ftype == .data) {
                data_bytes_3 += f.payload.len;
            }
            if (f.header.flags & flag_end_stream != 0) break;
        }
        try testing.expectEqual(@as(usize, 0), data_bytes_3);
        try testing.expect(!has_cl_3);

        // Stream 5: GET /304 -> status 304 via sendComplete, 0 DATA bytes.
        req_enc.clearRetainingCapacity();
        try hpack.Encoder.encodeRequest(testing.allocator, &req_enc, "GET", "https", "/304", "test.local", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, req_enc.items);
        var data_bytes_5: usize = 0;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid != 5) continue;
            if (f.header.ftype == .headers) {
                _ = try dec.decode(arena_state.allocator(), f.payload);
            } else if (f.header.ftype == .data) {
                data_bytes_5 += f.payload.len;
            }
            if (f.header.flags & flag_end_stream != 0) break;
        }
        try testing.expectEqual(@as(usize, 0), data_bytes_5);
    }

    // 3. early_closed trailing HEADERS(END_STREAM) emits NO RST_STREAM and keeps HPACK synced.
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = earlyRespondHandler,
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Stream 1: open without END_STREAM -> server responds early -> sid=1 in early_closed.
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (es) break;
        }
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

        // Send valid trailing HEADERS(END_STREAM) on sid=1, then a PING to fence ordering.
        const late_trailer = [_]u8{ 0x40, 3, 'x', '-', 't', 2, 'o', 'k' }; // indexed insertion -> tests HPACK sync
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &late_trailer);
        const ping_p = [_]u8{ 'e', 'a', 'r', 'l', 'y', 't', 'r', 'l' };
        try writeFrame(&writer.interface, .ping, 0, 0, &ping_p);

        var saw_rst_1 = false;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .rst_stream and f.header.sid == 1) saw_rst_1 = true;
            if (f.header.ftype == .ping and (f.header.flags & flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_p)) break;
        }
        try testing.expect(!saw_rst_1);

        // Stream 3: early_closed + malformed trailing HEADERS(END_STREAM) carrying pseudo-header `:method`
        // MUST emit RST_STREAM(PROTOCOL_ERROR) (RFC 9113 §8.1).
        try writeFrame(&writer.interface, .headers, flag_end_headers, 3, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 3 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (es) break;
        }
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
        const bad_trailer = [_]u8{0x82}; // indexed `:method: GET` (forbidden in trailers)
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &bad_trailer);
        const ping_p2 = [_]u8{ 'b', 'a', 'd', 't', 'r', 'l', 'r', '3' };
        try writeFrame(&writer.interface, .ping, 0, 0, &ping_p2);
        var rst_3_code: ?u32 = null;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .rst_stream and f.header.sid == 3) {
                rst_3_code = std.mem.readInt(u32, f.payload[0..4], .big);
            }
            if (f.header.ftype == .ping and (f.header.flags & flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping_p2)) break;
        }
        try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.protocol_error)), rst_3_code);
    }

    // 4. applyInitialWindow skips half-closed (local) streams (no spurious FLOW_CONTROL_ERROR).
    {
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var sink_buf: [256]u8 = undefined;
        var discard_w = Io.Writer.fixed(&sink_buf);
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &discard_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        const st = conn.acquireStream(1, null).?;
        defer conn.recycleStream(st);
        st.send_window = 0x7fff_ff00;
        st.close_flags.store(H2Stream.close_flag_tx, .release);
        try conn.streams.put(testing.allocator, 1, st);
        // Raising initial window by +1024 would overflow st.send_window if not skipped!
        try testing.expect(applyInitialWindow(&conn, 65535 + 1024));
        try testing.expectEqual(@as(i64, 0x7fff_ff00), st.send_window);
    }

    // 5. drainTimerThunk wakes promptly when notePeerWaitBegin tightens deadline under a long drain_timeout_ms.
    {
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .drain_timeout_ms = 30_000,
                .head_timeout_ms = 50,
                .idle_timeout_ms = 5_000,
            },
        };
        var sink_buf: [256]u8 = undefined;
        var discard_w = Io.Writer.fixed(&sink_buf);
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &discard_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
            .active_workers = .init(1),
        };
        defer conn.deinit();
        conn.enterDraining();

        const Waker = struct {
            c: *Connection,
            fn run(self: *@This()) void {
                Io.sleep(self.c.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
                _ = self.c.notePeerWaitBegin();
            }
        };
        var waker: Waker = .{ .c = &conn };
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        const wt = try std.Thread.spawn(.{}, Waker.run, .{&waker});
        const expired = drainTimerThunk(&conn);
        wt.join();
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(expired);
        try testing.expect(elapsed_ms < 1_000);
    }

    // 6. CONTINUATION total deadline bounds trickled empty CONTINUATION frames within head_timeout_ms.
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .head_timeout_ms = 90,
                .idle_timeout_ms = 5_000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        // HEADERS without END_HEADERS, then trickle empty CONTINUATION frames every 25ms.
        try writeFrame(&writer.interface, .headers, flag_end_stream, 1, &[_]u8{0x82});
        const Trickler = struct {
            io: Io,
            w: *Io.Writer,
            stop: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                for (0..40) |_| {
                    if (self.stop.load(.acquire)) break;
                    Io.sleep(self.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch break;
                    if (self.stop.load(.acquire)) break;
                    writeFrame(self.w, .continuation, 0, 1, "") catch break;
                }
            }
        };
        var tr: Trickler = .{ .io = testing.io, .w = &writer.interface };
        const tr_th = try std.Thread.spawn(.{}, Trickler.run, .{&tr});
        defer {
            tr.stop.store(true, .release);
            tr_th.join();
        }
        // Server must close the connection once total CONTINUATION time exceeds head_timeout_ms (90ms).
        while (true) {
            var f = readFrameAlloc(testing.allocator, &reader.interface) catch break;
            f.deinit(testing.allocator);
        }
        const elapsed_ms = @divFloor(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 800);
        tr.stop.store(true, .release);
    }
}

test "Batch 3 server regressions: unknown-frame and unsolicited ACK flood guards and rx_scratch shrink" {
    // 1. Unknown extension frame type (0xfe) flood trips FloodGuard -> GOAWAY(ENHANCE_YOUR_CALM).
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .max_control_frames_per_window = 4,
                .control_frame_window_ms = 10_000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const ext_type: FrameType = @fromBackingInt(0xfe);
        for (0..6) |_| {
            writeFrame(&writer.interface, ext_type, 0, 0, "ext") catch break;
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 2. Unsolicited SETTINGS(ACK) and PING(ACK) flood trips FloodGuard -> GOAWAY(ENHANCE_YOUR_CALM).
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .max_control_frames_per_window = 4,
                .control_frame_window_ms = 10_000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const fake_ping = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
        for (0..6) |i| {
            if (i % 2 == 0) {
                writeFrame(&writer.interface, .settings, flag_ack, 0, "") catch break;
            } else {
                writeFrame(&writer.interface, .ping, flag_ack, 0, &fake_ping) catch break;
            }
        }
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    }

    // 3. Connection.releaseScratch shrinks oversized transient rx_scratch (> 64 KiB) back to 0.
    {
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var sink_buf: [64]u8 = undefined;
        var discard_w = Io.Writer.fixed(&sink_buf);
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &discard_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        const small = try conn.borrowScratch(4096);
        try testing.expectEqual(@as(usize, 4096), small.len);
        conn.releaseScratch();
        try testing.expect(conn.rx_scratch.capacity >= our_max_frame_size); // <= 64 KiB retained
        const big = try conn.borrowScratch(96 * 1024);
        try testing.expectEqual(@as(usize, 96 * 1024), big.len);
        conn.releaseScratch();
        try testing.expectEqual(@as(usize, 0), conn.rx_scratch.capacity); // > 64 KiB freed
    }
}

test "R2 Batch 1 server regressions: 2xx CONNECT omits CL, early_closed enforces recv_window without 1B WU amplification, and DATA/trailers respect control-frame order" {
    // 1. 2xx response to CONNECT MUST NOT emit content-length (RFC 9110 §8.6).
    {
        const ConnectHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                ctx.res.status(200);
                try ctx.res.header("content-length", "0");
                ctx.res.setContentLength(0);
                try ctx.res.flushHead();
                try ctx.res.finish();
            }
        };
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = ConnectHandler.handle };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_enc: std.ArrayList(u8) = .empty;
        defer req_enc.deinit(testing.allocator);
        try hpack.Encoder.encodeRequestEx(testing.allocator, &req_enc, "CONNECT", "", "", "tunnel.example:443", null, &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, req_enc.items);

        var dec = hpack.Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var saw_status_200 = false;
        var saw_cl = false;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid != 1) continue;
            if (f.header.ftype == .headers) {
                const hs = try dec.decode(arena_state.allocator(), f.payload);
                for (hs) |h| {
                    if (std.mem.eql(u8, h.name, ":status") and std.mem.eql(u8, h.value, "200")) saw_status_200 = true;
                    if (std.mem.eql(u8, h.name, "content-length")) saw_cl = true;
                }
            }
            if (f.header.flags & flag_end_stream != 0) break;
        }
        try testing.expect(saw_status_200);
        try testing.expect(!saw_cl);
    }

    // 2. early_closed enforces stream recv_window (RFC 9113 §6.9) and batches conn WU credit (no 1B WU flood).
    {
        const fds = try newSocketPair();
        var th_spawned = false;
        errdefer if (!th_spawned) {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        };
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = earlyRespondHandler,
            .config = .{
                .initial_window_size = 64,
                .connection_window_size = 65535,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        th_spawned = true;
        defer {
            _ = c.close(fds[1]);
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Open stream 1 without END_STREAM -> server responds early -> sid=1 enters early_closed with recv_window=64.
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (es) break;
        }
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

        // Send 32 x 1-byte DATA frames (<= 64B stream window) + PING fence:
        // must emit 0 stream-0 WINDOW_UPDATEs and 0 RST_STREAMs.
        const one_b = [_]u8{'a'};
        for (0..32) |_| try writeFrame(&writer.interface, .data, 0, 1, &one_b);
        const ping1 = [_]u8{ 'e', 'c', 'f', 'c', '0', '0', '0', '1' };
        try writeFrame(&writer.interface, .ping, 0, 0, &ping1);
        var wu_count: usize = 0;
        var rst_early = false;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .window_update and f.header.sid == 0) wu_count += 1;
            if (f.header.ftype == .rst_stream and f.header.sid == 1) rst_early = true;
            if (f.header.ftype == .ping and (f.header.flags & flag_ack) != 0 and std.mem.eql(u8, f.payload, &ping1)) break;
        }
        try testing.expectEqual(@as(usize, 0), wu_count);
        try testing.expect(!rst_early);

        // Now send 40 more bytes (32 + 40 = 72 > 64) -> MUST emit RST_STREAM(FLOW_CONTROL_ERROR).
        const overflow_b: [40]u8 = @splat('b');
        try writeFrame(&writer.interface, .data, 0, 1, &overflow_b);
        var rst_code: ?u32 = null;
        while (rst_code == null) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .rst_stream and f.header.sid == 1) {
                rst_code = std.mem.readInt(u32, f.payload[0..4], .big);
            }
        }
        try testing.expectEqual(@as(?u32, @backingInt(ErrorCode.flow_control_error)), rst_code);
    }

    // 3. Wire order: queued SETTINGS(ACK) in ctrl_buf lands AFTER pre-reserved DATA,
    //    and queued RST_STREAM(sid) + st.reset aborts encodeAndWriteTrailers cleanly.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        const st = conn.acquireStream(1, null).?;
        defer conn.recycleStream(st);

        // Pre-queue a SETTINGS(ACK) frame into ctrl_buf.
        var ack_hdr: [9]u8 = undefined;
        proto2.putHeader(&ack_hdr, 0, .settings, flag_ack, 0);
        try conn.cw.ctrl_buf.appendSlice(testing.allocator, &ack_hdr);

        const slices = [_][]const u8{"abc"};
        var idx: usize = 0;
        var off: usize = 0;
        try testing.expect(try conn.writeDataVecBatchForStream(st, &slices, &idx, &off, 3, false, 0));

        // First frame on wire MUST be DATA(sid=1, len=3), second frame MUST be SETTINGS(ACK).
        const written = fixed_w.buffered();
        try testing.expectEqual(@as(usize, 9 + 3 + 9), written.len);
        const f1 = parseHeader(written[0..9]);
        const f2 = parseHeader(written[12..21]);
        try testing.expectEqual(FrameType.data, f1.ftype);
        try testing.expectEqual(@as(u32, 3), f1.length);
        try testing.expectEqual(FrameType.settings, f2.ftype);
        try testing.expectEqual(flag_ack, f2.flags);

        // Queue RST_STREAM(1) and mark st.reset = true: encodeAndWriteTrailers must flush
        // RST_STREAM(1) and return error.StreamReset without emitting trailers.
        fixed_w.end = 0;
        var rst_frame: [13]u8 = undefined;
        proto2.putHeader(rst_frame[0..9], 4, .rst_stream, 0, 1);
        std.mem.writeInt(u32, rst_frame[9..13], @backingInt(ErrorCode.cancel), .big);
        try conn.cw.ctrl_buf.appendSlice(testing.allocator, &rst_frame);
        st.reset.store(true, .release);
        try testing.expectError(error.StreamReset, conn.encodeAndWriteTrailers(st, &.{.{ .name = "x-tr", .value = "1" }}));
        const written2 = fixed_w.buffered();
        try testing.expectEqual(@as(usize, 13), written2.len);
        try testing.expectEqual(FrameType.rst_stream, parseHeader(written2[0..9]).ftype);
    }
}

test "R2 Batch 2: idleWaitThunk reloads last_activity_ns, early_closed trailing HEADERS flood, and plain CONNECT port" {
    // 1. `idleWaitThunk` reloads updated `last_activity_ns` from `recycleStream`
    //    so a handler completing while parked in `readIdleHeader` extends idle_timeout_ms.
    {
        const SlowHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/slow")) {
                    Io.sleep(testing.io, .{ .nanoseconds = 150 * std.time.ns_per_ms }, .awake) catch {};
                }
                try ctx.res.send(200, "text/plain", "ok");
            }
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = SlowHandler.handle,
            .config = .{ .idle_timeout_ms = 220 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req1: std.ArrayList(u8) = .empty;
        defer req1.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req1, "GET", "https", "/slow", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req1.items);

        // Wait for stream 1 response (~150ms -> recycleStream refreshes last_activity_ns).
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const done = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
            f.deinit(testing.allocator);
            if (done) break;
        }
        // Sleep 120ms (~270ms since t=0, well past original 220ms deadline, but only
        // ~120ms since recycleStream < 220ms). Connection must still be alive.
        Io.sleep(testing.io, .{ .nanoseconds = 120 * std.time.ns_per_ms }, .awake) catch {};
        var req2: std.ArrayList(u8) = .empty;
        defer req2.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req2, "GET", "https", "/fast", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req2.items);

        var saw_s3_end = false;
        while (!saw_s3_end) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream != 0)) saw_s3_end = true;
        }
    }

    // 2. `early_closed` trailing HEADERS without END_STREAM returns PROTOCOL_ERROR and charges reset flood.
    {
        const EarlyHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                try ctx.res.send(200, "text/plain", "done");
            }
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = EarlyHandler.handle,
            .config = .{
                .max_stream_resets_per_window = 2,
                .stream_reset_window_ms = 10_000,
                .max_control_frames_per_window = 50,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_blk: std.ArrayList(u8) = .empty;
        defer req_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "POST", "https", "/early", "example.com", &.{});
        var tr_blk: std.ArrayList(u8) = .empty;
        defer tr_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeTrailers(testing.allocator, &tr_blk, &.{.{ .name = "x-tr", .value = "1" }});

        // Open 3 early-closed streams (1, 3, 5) and send one non-END_STREAM trailing
        // HEADERS on each: every one must hit `was_early_closed`, emit RST_STREAM(PROTOCOL_ERROR),
        // and charge `recordServerResetFlood` until the 3rd trips GOAWAY(ENHANCE_YOUR_CALM).
        var proto_rst_count: usize = 0;
        var saw_calm = false;
        for ([_]u31{ 1, 3, 5 }) |sid| {
            try writeFrame(&writer.interface, .headers, flag_end_headers, sid, req_blk.items);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                const done = f.header.sid == sid and (f.header.flags & flag_end_stream != 0);
                f.deinit(testing.allocator);
                if (done) break;
            }
            Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
            try writeFrame(&writer.interface, .headers, flag_end_headers, sid, tr_blk.items);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                defer f.deinit(testing.allocator);
                if (f.header.ftype == .rst_stream and f.header.sid == sid) {
                    try testing.expectEqual(@backingInt(ErrorCode.protocol_error), std.mem.readInt(u32, f.payload[0..4], .big));
                    proto_rst_count += 1;
                    if (sid < 5) break;
                }
                if (f.header.ftype == .goaway) {
                    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                    saw_calm = true;
                    break;
                }
            }
        }
        try testing.expectEqual(@as(usize, 3), proto_rst_count);
        try testing.expect(saw_calm);
    }

    // 3. Plain CONNECT requires `host:port` `:authority` in `buildRequestEx`.
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const no_port = [_]hpack.Header{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":authority", .value = "proxy.example" },
        };
        try testing.expectError(error.BadRequest, buildRequestEx(arena.allocator(), &no_port, true));

        const with_port = [_]hpack.Header{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":authority", .value = "proxy.example:443" },
        };
        const req = try buildRequestEx(arena.allocator(), &with_port, true);
        try testing.expectEqualStrings("proxy.example:443", req.authority);
    }
}

test "R3 Batch 1 server regressions: drainWorkers cancel safety, receive-window deadlock, SETTINGS wire-order refund, and FloodGuard bypasses" {
    // 1. P0-2: Cancelling a `serveConn` Io task while a worker is active must still wait for
    //    `worker_group.await` under `CancelProtection.blocked` before popping stack-local `conn`.
    {
        const State = struct {
            var started: Io.Event = .unset;
            var finished: std.atomic.Value(bool) = .init(false);
            fn handle(ctx: *types.Context) anyerror!void {
                started.set(testing.io);
                Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};
                finished.store(true, .release);
                ctx.res.send(200, "text/plain", "ok") catch {};
            }
            fn runServe(srv: *Server, fd: c_int) void {
                serveRawH2OnFd(srv, fd);
            }
        };
        State.started = .unset;
        State.finished.store(false, .release);

        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = State.handle,
            .config = .{ .idle_timeout_ms = 5_000 },
        };
        var serve_fut = try testing.io.concurrent(State.runServe, .{ &srv, fds[0] });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_blk: std.ArrayList(u8) = .empty;
        defer req_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "GET", "https", "/cancel-serve", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_blk.items);

        try State.started.wait(testing.io);
        serve_fut.cancel(testing.io);
        try testing.expect(State.finished.load(.acquire));
    }

    // 2. P1-1: Connection receive flow-control must NOT deadlock when unread streams pin > cwnd / 2.
    {
        const HoldState = struct {
            var release: Io.Event = .unset;
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/hold")) {
                    release.waitUncancelable(testing.io);
                    try ctx.res.send(200, "text/plain", "held");
                    return;
                }
                var buf: [8192]u8 = undefined;
                var total: usize = 0;
                while (true) {
                    const n = try ctx.body_reader.?.read(&buf);
                    if (n == 0) break;
                    total += n;
                }
                var out_buf: [32]u8 = undefined;
                const s = std.fmt.bufPrint(&out_buf, "{d}", .{total}) catch unreachable;
                try ctx.res.send(200, "text/plain", s);
            }
        };
        HoldState.release = .unset;

        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = HoldState.handle,
            .config = .{
                .connection_window_size = 65535,
                .initial_window_size = 40000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            HoldState.release.set(testing.io);
            srv.requestStop();
            th.join();
        }

        var rbuf: [8192]u8 = undefined;
        var wbuf: [16384]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var h_hold: std.ArrayList(u8) = .empty;
        defer h_hold.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &h_hold, "POST", "https", "/hold", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, h_hold.items);

        // Pin 35,000 bytes (> 65535/2 = 32767) unread in stream 1's rx_buf.
        const c16k: [16000]u8 = @splat('h');
        const c3k: [3000]u8 = @splat('h');
        try writeFrame(&writer.interface, .data, 0, 1, &c16k);
        try writeFrame(&writer.interface, .data, 0, 1, &c16k);
        try writeFrame(&writer.interface, .data, 0, 1, &c3k);

        var h_stream: std.ArrayList(u8) = .empty;
        defer h_stream.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &h_stream, "POST", "https", "/stream", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 3, h_stream.items);

        // Send 30,000 bytes on stream 3 (leaving only 535 bytes of conn_recv_window).
        const c15k: [15000]u8 = @splat('s');
        try writeFrame(&writer.interface, .data, 0, 3, &c15k);
        try writeFrame(&writer.interface, .data, 0, 3, &c15k);
        var peer_conn_win: usize = 65535 - 35_000 - 30_000;
        var peer_stream_win: usize = 40_000 - 30_000;

        // Stream 30,000 more bytes (END_STREAM) using real replenished windows
        // while 35,000 > cwnd/2 bytes stay pinned unread on stream 1.
        var rem_send: usize = 30_000;
        var saw_conn_wu = false;
        while (rem_send > 0) {
            while (peer_conn_win == 0 or peer_stream_win == 0) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                defer f.deinit(testing.allocator);
                if (f.header.ftype == .window_update) {
                    const inc = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7fff_ffff;
                    if (f.header.sid == 0) {
                        peer_conn_win += inc;
                        saw_conn_wu = true;
                    } else if (f.header.sid == 3) {
                        peer_stream_win += inc;
                    }
                }
            }
            const send_n = @min(@min(rem_send, @min(peer_conn_win, peer_stream_win)), c15k.len);
            const flags: u8 = if (send_n == rem_send) flag_end_stream else 0;
            try writeFrame(&writer.interface, .data, flags, 3, c15k[0..send_n]);
            peer_conn_win -= send_n;
            peer_stream_win -= send_n;
            rem_send -= send_n;
        }
        try testing.expect(saw_conn_wu);

        var resp_body: std.ArrayList(u8) = .empty;
        defer resp_body.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid == 3 and f.header.ftype == .data) {
                try resp_body.appendSlice(testing.allocator, f.payload);
            }
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream != 0)) break;
        }
        try testing.expectEqualStrings("60000", resp_body.items);
    }

    // 3. P1-2: `writeDataVecBatchForStream` detects unlocked-gap SETTINGS_INITIAL_WINDOW_SIZE
    //    reduction, refunds credit, and emits 0 over-window DATA bytes.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
            .send_window = 65535 - 16384,
        };
        defer conn.deinit();
        const st = conn.acquireStream(1, null).?;
        defer conn.recycleStream(st);
        st.send_window = 65535 - 16384;
        try conn.streams.put(testing.allocator, 1, st);

        const iw_gen = conn.peer_iw_reduce_gen.load(.monotonic);
        try testing.expect(applyInitialWindow(&conn, 0));
        try testing.expectEqual(@as(i64, -16384), st.send_window);

        const payload: [16384]u8 = @splat('d');
        const slices = [_][]const u8{&payload};
        var idx: usize = 0;
        var off: usize = 0;
        const wrote = try conn.writeDataVecBatchForStream(st, &slices, &idx, &off, payload.len, false, iw_gen);
        try testing.expect(!wrote);
        try testing.expectEqual(@as(usize, 0), fixed_w.buffered().len);
        try testing.expectEqual(@as(i64, 0), st.send_window);
        try testing.expectEqual(@as(i64, 65535), conn.send_window);
        _ = conn.streams.remove(1);
    }

    // 4. P1-3: FloodGuard on closed-stream WINDOW_UPDATE(>=1024), peer-reset post-reset
    //    DATA/HEADERS (emitting STREAM_CLOSED + flood), and repeated GOAWAY(NO_ERROR).
    {
        // 4a. Closed-stream WINDOW_UPDATE(incr = 4096) flood triggers GOAWAY(ENHANCE_YOUR_CALM).
        {
            const fds = try newSocketPair();
            defer _ = c.close(fds[1]);
            var srv: Server = .{
                .io = testing.io,
                .gpa = testing.allocator,
                .handler = h2TestHandler,
                .config = .{
                    .max_control_frames_per_window = 4,
                    .control_frame_window_ms = 10_000,
                },
            };
            const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
            defer {
                srv.requestStop();
                th.join();
            }
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
            var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
            try rawHandshake(&reader.interface, &writer.interface);

            var req_blk: std.ArrayList(u8) = .empty;
            defer req_blk.deinit(testing.allocator);
            try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "GET", "https", "/done", "example.com", &.{});
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_blk.items);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                const done = f.header.sid == 1 and (f.header.flags & flag_end_stream != 0);
                f.deinit(testing.allocator);
                if (done) break;
            }
            Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};

            var wu4k: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu4k, 4096, .big);
            for (0..6) |_| writeFrame(&writer.interface, .window_update, 0, 1, &wu4k) catch break;

            var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
            defer ga.deinit(testing.allocator);
            try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
        }

        // 4b. Peer RST_STREAM while handler unwinds -> subsequent DATA & HEADERS emit
        //     RST_STREAM(STREAM_CLOSED) and trip GOAWAY(ENHANCE_YOUR_CALM).
        {
            const UnwindHandler = struct {
                var entered: Io.Event = .unset;
                var release: Io.Event = .unset;
                fn handle(_: *types.Context) anyerror!void {
                    entered.set(testing.io);
                    release.waitUncancelable(testing.io);
                }
            };
            UnwindHandler.entered = .unset;
            UnwindHandler.release = .unset;

            const fds = try newSocketPair();
            defer _ = c.close(fds[1]);
            var srv: Server = .{
                .io = testing.io,
                .gpa = testing.allocator,
                .handler = UnwindHandler.handle,
                .config = .{
                    .max_stream_resets_per_window = 3,
                    .stream_reset_window_ms = 10_000,
                },
            };
            const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
            defer {
                UnwindHandler.release.set(testing.io);
                srv.requestStop();
                th.join();
            }
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
            var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
            try rawHandshake(&reader.interface, &writer.interface);

            var req_blk: std.ArrayList(u8) = .empty;
            defer req_blk.deinit(testing.allocator);
            try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "POST", "https", "/unwind", "example.com", &.{});
            try writeFrame(&writer.interface, .headers, flag_end_headers, 1, req_blk.items);
            try UnwindHandler.entered.wait(testing.io);

            // Peer resets stream 1 (reset #1), then sends post-reset DATA + HEADERS while st stays in conn.streams.
            var rst_p: [4]u8 = undefined;
            std.mem.writeInt(u32, &rst_p, @backingInt(ErrorCode.cancel), .big);
            try writeFrame(&writer.interface, .rst_stream, 0, 1, &rst_p);

            var tr_blk: std.ArrayList(u8) = .empty;
            defer tr_blk.deinit(testing.allocator);
            try hpack.Encoder.encodeTrailers(testing.allocator, &tr_blk, &.{.{ .name = "x-post", .value = "1" }});
            try writeFrame(&writer.interface, .data, 0, 1, "x");
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, tr_blk.items);
            writeFrame(&writer.interface, .data, 0, 1, "y") catch {};

            var sc_rst_count: usize = 0;
            var saw_calm = false;
            while (!saw_calm) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                defer f.deinit(testing.allocator);
                if (f.header.ftype == .rst_stream and f.header.sid == 1) {
                    try testing.expectEqual(@backingInt(ErrorCode.stream_closed), std.mem.readInt(u32, f.payload[0..4], .big));
                    sc_rst_count += 1;
                }
                if (f.header.ftype == .goaway) {
                    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, f.payload[4..8], .big));
                    saw_calm = true;
                }
            }
            try testing.expect(sc_rst_count >= 2);
        }

        // 4c. Repeated GOAWAY(NO_ERROR) while draining triggers GOAWAY(ENHANCE_YOUR_CALM).
        {
            const DrainHold = struct {
                var entered: Io.Event = .unset;
                var release: Io.Event = .unset;
                fn handle(ctx: *types.Context) anyerror!void {
                    entered.set(testing.io);
                    release.waitUncancelable(testing.io);
                    ctx.res.send(200, "text/plain", "ok") catch {};
                }
            };
            DrainHold.entered = .unset;
            DrainHold.release = .unset;

            const fds = try newSocketPair();
            defer _ = c.close(fds[1]);
            var srv: Server = .{
                .io = testing.io,
                .gpa = testing.allocator,
                .handler = DrainHold.handle,
                .config = .{
                    .max_control_frames_per_window = 4,
                    .control_frame_window_ms = 10_000,
                },
            };
            const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
            defer {
                DrainHold.release.set(testing.io);
                srv.requestStop();
                th.join();
            }
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
            var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
            try rawHandshake(&reader.interface, &writer.interface);

            var req_blk: std.ArrayList(u8) = .empty;
            defer req_blk.deinit(testing.allocator);
            try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "GET", "https", "/drain-ga", "example.com", &.{});
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_blk.items);
            try DrainHold.entered.wait(testing.io);

            const ga_noerr: [8]u8 = @splat(0);
            for (0..7) |_| writeFrame(&writer.interface, .goaway, 0, 0, &ga_noerr) catch break;

            var saw_calm = false;
            while (!saw_calm) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                defer f.deinit(testing.allocator);
                if (f.header.ftype == .goaway and std.mem.readInt(u32, f.payload[4..8], .big) == @backingInt(ErrorCode.enhance_your_calm)) {
                    saw_calm = true;
                }
            }
        }
    }
}

test "R3 Batch 2 server regressions: idle_timeout vs active streams, preface head_timeout, reset slot release, and SETTINGS/peer_reset" {
    // 1. P2-1: `idle_timeout_ms` must NOT kill an active slow handler or active SSE stream,
    //    and still closes once the connection becomes idle afterwards.
    {
        const StreamHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/slow")) {
                    Io.sleep(testing.io, .{ .nanoseconds = 180 * std.time.ns_per_ms }, .awake) catch {};
                    try ctx.res.send(200, "text/plain", "slow-ok");
                    return;
                }
                for (0..4) |_| {
                    Io.sleep(testing.io, .{ .nanoseconds = 55 * std.time.ns_per_ms }, .awake) catch {};
                    try ctx.res.write("ev\n");
                    try ctx.res.flush();
                }
                try ctx.res.finish();
            }
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = StreamHandler.handle,
            .config = .{ .idle_timeout_ms = 90 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // 1a. Slow handler (180ms > 90ms idle_timeout_ms) finishes cleanly.
        var req1: std.ArrayList(u8) = .empty;
        defer req1.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req1, "GET", "https", "/slow", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req1.items);
        var body1: std.ArrayList(u8) = .empty;
        defer body1.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.sid == 1 and f.header.ftype == .data) try body1.appendSlice(testing.allocator, f.payload);
            if (f.header.sid == 1 and (f.header.flags & flag_end_stream != 0)) break;
        }
        try testing.expectEqualStrings("slow-ok", body1.items);

        // 1b. Active streaming handler (~220ms > 90ms idle_timeout_ms) finishes cleanly.
        var req2: std.ArrayList(u8) = .empty;
        defer req2.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req2, "GET", "https", "/sse", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req2.items);
        var body2: std.ArrayList(u8) = .empty;
        defer body2.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.sid == 3 and f.header.ftype == .data) try body2.appendSlice(testing.allocator, f.payload);
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream != 0)) break;
        }
        try testing.expectEqualStrings("ev\nev\nev\nev\n", body2.items);
    }

    // 2. P2-2: Client preface SETTINGS stall is bounded by `head_timeout_ms` even when
    //    `idle_timeout_ms == 0`, and emits 0 pre-preface keepalive PING frames.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .head_timeout_ms = 90,
                .idle_timeout_ms = 0,
                .keepalive_time_ms = 25,
                .keepalive_timeout_ms = 500,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        // Send ONLY the 24-byte preface magic, then stall without sending client SETTINGS.
        try writer.interface.writeAll(preface);
        try writer.interface.flush();

        var saw_ping = false;
        while (true) {
            var f = readFrameAlloc(testing.allocator, &reader.interface) catch break;
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .ping) saw_ping = true;
        }
        try testing.expect(!saw_ping);
    }

    // 3. P2-3: Server-initiated RST_STREAM immediately releases the concurrency slot
    //    so a replacement stream opens cleanly even while the reset handler unwinds.
    {
        const SlowBody = struct {
            var entered: Io.Event = .unset;
            var release: Io.Event = .unset;
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/rst")) {
                    entered.set(testing.io);
                    release.waitUncancelable(testing.io);
                    return;
                }
                try ctx.res.send(200, "text/plain", "replaced");
            }
        };
        SlowBody.entered = .unset;
        SlowBody.release = .unset;

        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = SlowBody.handle,
            .config = .{
                .max_concurrent_streams = 1,
                .initial_window_size = 16,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            SlowBody.release.set(testing.io);
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var r1: std.ArrayList(u8) = .empty;
        defer r1.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &r1, "POST", "https", "/rst", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, r1.items);
        try SlowBody.entered.wait(testing.io);

        // Overflow stream 1's 16B window -> server emits RST_STREAM(FLOW_CONTROL_ERROR) and releases slot.
        const over: [32]u8 = @splat('x');
        try writeFrame(&writer.interface, .data, 0, 1, &over);
        var rst1 = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
        defer rst1.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 1), rst1.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.flow_control_error), std.mem.readInt(u32, rst1.payload[0..4], .big));

        // Immediately open stream 3 while stream 1's handler is still blocked -> MUST succeed (not REFUSED_STREAM).
        var r3: std.ArrayList(u8) = .empty;
        defer r3.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &r3, "GET", "https", "/ok", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, r3.items);
        var b3: std.ArrayList(u8) = .empty;
        defer b3.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(!(f.header.ftype == .rst_stream and f.header.sid == 3));
            if (f.header.sid == 3 and f.header.ftype == .data) try b3.appendSlice(testing.allocator, f.payload);
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream != 0)) break;
        }
        try testing.expectEqualStrings("replaced", b3.items);
    }

    // 4. P2-7 / P3-1 / #60 P3: single-frame HTS raise-then-lower sets pending TSU, invalid SETTINGS
    //    does not publish intermediate max_frame_size, and late peer RST on server-reset stream preserves peer_reset=false.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
            .highest_stream_id = 1,
        };
        defer conn.deinit();

        // 4a. Single-frame raise (8192) then lower (4096) triggers pending TSU.
        var s_hts: [12]u8 = undefined;
        proto2.putSetting(s_hts[0..6], set_header_table_size, 8192);
        proto2.putSetting(s_hts[6..12], set_header_table_size, 4096);
        try testing.expect(handleSettings(&conn, .{ .length = 12, .ftype = .settings, .flags = 0, .sid = 0 }, &s_hts));
        try testing.expectEqual(@as(?usize, 4096), conn.cw.enc.pending_target_size);

        // 4b. Late peer RST on already server-reset stream must NOT flip `st.peer_reset = true`.
        const st = conn.acquireStream(1, null).?;
        defer conn.recycleStream(st);
        st.reset.store(true, .release);
        try conn.streams.put(testing.allocator, 1, st);
        try testing.expect(resetStream(&conn, 1));
        try testing.expect(!st.peer_reset.load(.acquire));
        _ = conn.streams.remove(1);

        // 4c. Invalid SETTINGS entry after MAX_FRAME_SIZE=65536 must NOT publish intermediate 65536.
        var s_bad: [12]u8 = undefined;
        proto2.putSetting(s_bad[0..6], set_max_frame_size, 65536);
        proto2.putSetting(s_bad[6..12], set_enable_push, 2);
        try testing.expect(!handleSettings(&conn, .{ .length = 12, .ftype = .settings, .flags = 0, .sid = 0 }, &s_bad));
        try testing.expectEqual(@as(u32, 16384), conn.peer.max_frame_size.load(.acquire));
    }
}

test "R4: header-only DeadlineExceeded recovery, noteWriteFailure without global thundering herd, preface stop wakeup, and optional early-response RST" {
    // 1. Header-only gRPC Trailers-Only DEADLINE_EXCEEDED (`res.header` + `res.finish()` via sendComplete)
    //    and empty `res.send(504, ...)` succeed after `DeadlineExceeded` without emitting RST_STREAM.
    {
        const RecoveryHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                ctx.setDeadlineIn(30 * std.time.ns_per_ms);
                var tmp: [16]u8 = undefined;
                _ = ctx.body_reader.?.read(&tmp) catch |err| {
                    if (err == error.DeadlineExceeded) {
                        if (std.mem.eql(u8, ctx.req.target, "/grpc-to")) {
                            ctx.res.status(200);
                            try ctx.res.header("content-type", "application/grpc");
                            try ctx.res.header("grpc-status", "4");
                            try ctx.res.finish();
                            return;
                        }
                        try ctx.res.send(504, "text/plain", "");
                        return;
                    }
                    return err;
                };
            }
        };

        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = RecoveryHandler.handle };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var enc_blk: std.ArrayList(u8) = .empty;
        defer enc_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &enc_blk, "POST", "https", "/grpc-to", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, enc_blk.items);

        enc_blk.clearRetainingCapacity();
        try hpack.Encoder.encodeRequest(testing.allocator, &enc_blk, "POST", "https", "/504", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 3, enc_blk.items);

        var dec = hpack.Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var got_1 = false;
        var got_3 = false;
        var saw_rst = false;
        while (!got_1 or !got_3) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .rst_stream) saw_rst = true;
            if (f.header.ftype == .headers and (f.header.flags & flag_end_stream != 0)) {
                const hs = try dec.decode(arena.allocator(), f.payload);
                if (f.header.sid == 1) {
                    var saw_grpc = false;
                    for (hs) |h| if (std.mem.eql(u8, h.name, "grpc-status") and std.mem.eql(u8, h.value, "4")) {
                        saw_grpc = true;
                    };
                    try testing.expect(saw_grpc);
                    got_1 = true;
                } else if (f.header.sid == 3) {
                    var saw_504 = false;
                    for (hs) |h| if (std.mem.eql(u8, h.name, ":status") and std.mem.eql(u8, h.value, "504")) {
                        saw_504 = true;
                    };
                    try testing.expect(saw_504);
                    got_3 = true;
                }
            }
        }
        try testing.expect(!saw_rst);
    }

    // 2. `Connection.noteWriteFailure` wakes a leader connection blocked in `readIdleHeader`
    //    immediately (< 120ms, not 200ms `stop_poll_ns`), AND a follower connection's write
    //    failure wakes immediately WITHOUT bumping `srv.stop_wake` (zero global thundering herd).
    {
        // 2a. Leader connection wakes immediately on `noteWriteFailure`.
        {
            const fds = try newSocketPair();
            defer _ = c.close(fds[0]);
            defer _ = c.close(fds[1]);
            var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
            var rbuf: [64]u8 = undefined;
            var wbuf: [64]u8 = undefined;
            var sr = peerStream(fds[0]).reader(testing.io, &rbuf);
            var sw = peerStream(fds[0]).writer(testing.io, &wbuf);
            var conn: Connection = .{
                .srv = &srv,
                .gpa = testing.allocator,
                .io = testing.io,
                .cw = .{ .io = testing.io, .w = &sw.interface, .gpa = testing.allocator },
                .decoder = hpack.Decoder.init(testing.allocator, 4096),
            };
            defer conn.deinit();

            const Trigger = struct {
                fn run(cptr: *Connection) void {
                    var spins: usize = 0;
                    while (cptr.srv.stop_poller.load(.acquire) == 0 and spins < 100) : (spins += 1) {
                        Io.sleep(cptr.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
                    }
                    cptr.noteWriteFailure();
                }
            };
            const trig = try std.Thread.spawn(.{}, Trigger.run, .{&conn});
            defer trig.join();

            var hb: [9]u8 = undefined;
            const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
            const res = readIdleHeader(&conn, &sr.interface, &hb, 5_000, false);
            const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
            try testing.expectError(error.WriteFailed, res);
            try testing.expect(elapsed_ms < 120);
        }

        // 2b. Follower connection (`stop_poller` already held by another leader) wakes
        //     immediately on `noteWriteFailure` with ZERO increments to global `srv.stop_wake`.
        {
            const fds = try newSocketPair();
            defer _ = c.close(fds[0]);
            defer _ = c.close(fds[1]);
            var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
            // Pretend another healthy idle connection holds the leader token.
            srv.stop_poller.store(1, .release);
            var rbuf: [64]u8 = undefined;
            var wbuf: [64]u8 = undefined;
            var sr = peerStream(fds[0]).reader(testing.io, &rbuf);
            var sw = peerStream(fds[0]).writer(testing.io, &wbuf);
            var conn: Connection = .{
                .srv = &srv,
                .gpa = testing.allocator,
                .io = testing.io,
                .cw = .{ .io = testing.io, .w = &sw.interface, .gpa = testing.allocator },
                .decoder = hpack.Decoder.init(testing.allocator, 4096),
            };
            defer conn.deinit();

            const Trigger = struct {
                fn run(cptr: *Connection) void {
                    Io.sleep(cptr.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
                    cptr.noteWriteFailure();
                }
            };
            const before_wake = srv.stop_wake.load(.acquire);
            const trig = try std.Thread.spawn(.{}, Trigger.run, .{&conn});
            defer trig.join();

            var hb: [9]u8 = undefined;
            const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
            const res = readIdleHeader(&conn, &sr.interface, &hb, 5_000, false);
            const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
            try testing.expectError(error.WriteFailed, res);
            try testing.expect(elapsed_ms < 120);
            try testing.expectEqual(before_wake, srv.stop_wake.load(.acquire));
        }
    }

    // 3. `serveConn` stalled before the client preface wakes promptly on `Server.requestStop()`.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 30_000 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        Io.sleep(testing.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();
        th.join();
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 500);
    }

    // 4. `Config.reset_early_response_streams = true` emits RST_STREAM(NO_ERROR) after an early response.
    {
        const EarlyOk = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                try ctx.res.send(401, "text/plain", "denied");
            }
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = EarlyOk.handle,
            .config = .{ .reset_early_response_streams = true },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_blk: std.ArrayList(u8) = .empty;
        defer req_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "POST", "https", "/upload", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, req_blk.items);

        var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
        defer rst.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 1), rst.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, rst.payload[0..4], .big));
    }
}

test "R5: drain write-abort, keepalive PING(ACK) race, idle no-op guard, mux idle work, preface leader, and HEAD/finish deadline" {
    // 1. P1-2: `readDrainHeader` wakes immediately on `noteWriteFailure` even with
    //    `drain_timeout_ms == 0` and an active worker + silent peer.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[0]);
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .drain_timeout_ms = 0, .head_timeout_ms = 0, .idle_timeout_ms = 0 },
        };
        var rbuf: [64]u8 = undefined;
        var wbuf: [64]u8 = undefined;
        var sr = peerStream(fds[0]).reader(testing.io, &rbuf);
        var sw = peerStream(fds[0]).writer(testing.io, &wbuf);
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &sw.interface, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        conn.enterDraining();
        conn.active_workers.store(1, .release);

        const Trigger = struct {
            fn run(cptr: *Connection) void {
                Io.sleep(cptr.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch {};
                cptr.noteWriteFailure();
            }
        };
        const trig = try std.Thread.spawn(.{}, Trigger.run, .{&conn});
        defer trig.join();

        var hb: [9]u8 = undefined;
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        const res = readDrainHeader(&conn, &sr.interface, &hb);
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expectError(error.WriteFailed, res);
        try testing.expect(elapsed_ms < 200);
    }

    // 2. P2-1: An in-flight substantive frame arriving BEFORE the peer's RFC 9113 §6.7
    //    keepalive `PING(ACK)` must NOT cause that `PING(ACK)` to trip `FloodGuard`.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .idle_timeout_ms = 5_000,
                .keepalive_time_ms = 25,
                .keepalive_timeout_ms = 500,
                .max_control_frames_per_window = 2,
                .control_frame_window_ms = 10_000,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_blk: std.ArrayList(u8) = .empty;
        defer req_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "GET", "https", "/ok", "example.com", &.{});

        var sid: u31 = 1;
        for (0..4) |_| {
            // Wait for server keepalive PING.
            var ping_f = try readFrameOfType(testing.allocator, &reader.interface, .ping);
            defer ping_f.deinit(testing.allocator);
            try testing.expectEqual(@as(u8, 0), ping_f.header.flags & flag_ack);

            // Send a substantive HEADERS frame FIRST, then the matching PING(ACK).
            try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, sid, req_blk.items);
            try writeFrame(&writer.interface, .ping, flag_ack, 0, ping_f.payload);

            // Drain response for `sid` and verify no GOAWAY(ENHANCE_YOUR_CALM) was sent.
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &reader.interface);
                defer f.deinit(testing.allocator);
                try testing.expect(f.header.ftype != .goaway);
                if (f.header.sid == sid and (f.header.flags & flag_end_stream) != 0) break;
            }
            sid += 2;
        }
    }

    // 3. P2-2: Low-frequency no-op frames (closed-stream PRIORITY_UPDATE / RST_STREAM,
    //    empty non-ACK SETTINGS) must NOT defeat `idle_timeout_ms`.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{
                .idle_timeout_ms = 90,
                .keepalive_time_ms = 0,
            },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Complete stream 1 so stream 1 is closed.
        var req_blk: std.ArrayList(u8) = .empty;
        defer req_blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_blk, "GET", "https", "/done", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_blk.items);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0) break;
        }

        // Periodically send closed-stream PRIORITY_UPDATE and empty SETTINGS well
        // within `idle_timeout_ms` (90ms). Connection must still close via idle timeout.
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        var closed = false;
        var pu: [7]u8 = undefined;
        std.mem.writeInt(u32, pu[0..4], 1, .big);
        @memcpy(pu[4..7], "u=0");
        for (0..15) |i| {
            Io.sleep(testing.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
            const send_res = if (i % 2 == 0)
                writeFrame(&writer.interface, .priority_update, 0, 0, &pu)
            else
                writeFrame(&writer.interface, .settings, 0, 0, "");
            if (send_res) |_| {} else |_| {
                closed = true;
                break;
            }
            if (i % 2 == 1) {
                var f = readFrameAlloc(testing.allocator, &reader.interface) catch {
                    closed = true;
                    break;
                };
                defer f.deinit(testing.allocator);
                try testing.expect(f.header.ftype != .goaway);
            }
        }
        if (!closed) {
            // Drain until EOF from idle close.
            while (true) {
                var f = readFrameAlloc(testing.allocator, &reader.interface) catch {
                    closed = true;
                    break;
                };
                defer f.deinit(testing.allocator);
                try testing.expect(f.header.ftype != .goaway);
            }
        }
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(closed);
        try testing.expect(elapsed_ms < 500);
    }

    // 4. P2-3: Multiplexed connection with 1 computing RPC and 1 peer-blocked bidi
    //    stream (`active_stream_slots == 2 > peer_waiters == 1`) must NOT be killed
    //    by `idle_timeout_ms` while the computing RPC is still running.
    {
        const MuxHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.path(), "/wait")) {
                    var buf: [32]u8 = undefined;
                    while (true) {
                        const n = try ctx.body_reader.?.read(&buf);
                        if (n == 0) break;
                    }
                    try ctx.res.send(200, "text/plain", "wait-ok");
                    return;
                }
                Io.sleep(ctx.io, .{ .nanoseconds = 180 * std.time.ns_per_ms }, .awake) catch {};
                try ctx.res.send(200, "text/plain", "compute-ok");
            }
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = MuxHandler.handle,
            .config = .{ .idle_timeout_ms = 90 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        var req_wait: std.ArrayList(u8) = .empty;
        defer req_wait.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_wait, "POST", "https", "/wait", "example.com", &.{});
        var req_comp: std.ArrayList(u8) = .empty;
        defer req_comp.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_comp, "GET", "https", "/compute", "example.com", &.{});

        // Open peer-blocked stream 1 (no END_STREAM) and computing stream 3 together.
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, req_wait.items);
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req_comp.items);

        // Stream 3 must complete cleanly past 90ms idle_timeout_ms.
        var body3: std.ArrayList(u8) = .empty;
        defer body3.deinit(testing.allocator);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.sid == 3 and f.header.ftype == .data) try body3.appendSlice(testing.allocator, f.payload);
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream) != 0) break;
        }
        try testing.expectEqualStrings("compute-ok", body3.items);

        // Now finish stream 1 cleanly.
        try writeFrame(&writer.interface, .data, flag_end_stream, 1, "");
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0) break;
        }
    }

    // 5. P2-5: Multiple pre-preface connections share `stop_poller` leader election and
    //    both wake promptly on bare `srv.stop.store(true, .release)`.
    {
        const fds1 = try newSocketPair();
        defer _ = c.close(fds1[1]);
        const fds2 = try newSocketPair();
        defer _ = c.close(fds2[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 30_000 },
        };
        const th1 = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds1[0] });
        const th2 = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds2[0] });

        var spins: usize = 0;
        while (srv.stop_poller.load(.acquire) == 0 and spins < 100) : (spins += 1) {
            Io.sleep(testing.io, .{ .nanoseconds = 5 * std.time.ns_per_ms }, .awake) catch {};
        }
        try testing.expectEqual(@as(u32, 1), srv.stop_poller.load(.acquire));

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.stop.store(true, .release);
        th1.join();
        th2.join();
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_000);
    }

    // 6. P3-1 & P3-2: Implicit `res.finish()` after corked deadline expiry emits
    //    RST_STREAM(CANCEL) (not INTERNAL_ERROR), and HEAD `writeBody`/`writeBodyVec`
    //    propagate `error.DeadlineExceeded` instead of silently succeeding.
    {
        const HeadDeadlineState = struct {
            write_err: ?anyerror = null,
            vec_err: ?anyerror = null,
        };
        const DeadlineHandlers = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                if (std.mem.eql(u8, ctx.req.method, "HEAD")) {
                    const st: *HeadDeadlineState = @ptrCast(@alignCast(ctx.userdata.?));
                    ctx.setDeadlineIn(20 * std.time.ns_per_ms);
                    try ctx.res.flushHead();
                    Io.sleep(ctx.io, .{ .nanoseconds = 45 * std.time.ns_per_ms }, .awake) catch {};
                    st.write_err = if (ctx.res.write("ignored")) |_| null else |e| e;
                    st.vec_err = if (ctx.res.writeVec(&.{"ignored"})) |_| null else |e| e;
                    try ctx.res.finish();
                    return;
                }
                // Implicit `res.finish()` path (P3-1): corked bytes expire after handler returns
                // while send window is 0 so deadline fires *during* implicit `res.finish()`.
                ctx.setDeadlineIn(30 * std.time.ns_per_ms);
                try ctx.res.setCork(true);
                try ctx.res.write("corked-payload");
                // Return without calling `res.finish()` so `runStream` calls it implicitly.
            }
        };
        var hd_state: HeadDeadlineState = .{};
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = DeadlineHandlers.handle,
            .userdata = &hd_state,
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Set peer INITIAL_WINDOW_SIZE = 0 so the corked GET response blocks inside
        // implicit `res.finish()` until its 30ms deadline expires.
        var set_iw0: [6]u8 = undefined;
        putSetting(&set_iw0, set_initial_window_size, 0);
        try writeFrame(&writer.interface, .settings, 0, 0, &set_iw0);
        var ack_f = try readFrameOfType(testing.allocator, &reader.interface, .settings);
        defer ack_f.deinit(testing.allocator);

        var req_get: std.ArrayList(u8) = .empty;
        defer req_get.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_get, "GET", "https", "/cork-timeout", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, req_get.items);

        var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
        defer rst.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 1), rst.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.cancel), std.mem.readInt(u32, rst.payload[0..4], .big));

        // Now send HEAD request and verify write/writeVec return DeadlineExceeded.
        var req_head: std.ArrayList(u8) = .empty;
        defer req_head.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &req_head, "HEAD", "https", "/head-timeout", "example.com", &.{});
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, req_head.items);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream) != 0) break;
        }
        try testing.expectEqual(@as(?anyerror, error.DeadlineExceeded), hd_state.write_err);
        try testing.expectEqual(@as(?anyerror, error.DeadlineExceeded), hd_state.vec_err);
    }
}

test "RFC 9113 §5.1.1: HEADERS on never-opened smaller stream ID is GOAWAY(PROTOCOL_ERROR)" {
    // 1. Unit test OpenedRange ring: contiguous compaction, gaps, ring wrap-around, u31 max.
    {
        var wire_buf: [64]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();

        conn.recordOpenedStreamId(1);
        conn.recordOpenedStreamId(3);
        conn.recordOpenedStreamId(5);
        try testing.expectEqual(@as(usize, 1), conn.opened_range_count);
        try testing.expect(conn.wasStreamOpened(1));
        try testing.expect(conn.wasStreamOpened(3));
        try testing.expect(conn.wasStreamOpened(5));
        try testing.expect(!conn.wasStreamOpened(0));
        try testing.expect(!conn.wasStreamOpened(2));
        try testing.expect(!conn.wasStreamOpened(7));

        // Introduce a gap: skip 7, open 9 and 11.
        conn.recordOpenedStreamId(9);
        conn.recordOpenedStreamId(11);
        try testing.expectEqual(@as(usize, 2), conn.opened_range_count);
        try testing.expect(!conn.wasStreamOpened(7));
        try testing.expect(conn.wasStreamOpened(9));
        try testing.expect(conn.wasStreamOpened(11));

        // Wrap past all 64 disjoint slots and verify maxInt(u31) does not overflow.
        var sid: u31 = 15;
        for (0..70) |_| {
            conn.recordOpenedStreamId(sid);
            sid += 4;
        }
        try testing.expectEqual(conn.opened_ranges.len, conn.opened_range_count);
        try testing.expect(conn.opened_evicted_hi >= 11);
        try testing.expect(conn.wasStreamOpened(1)); // below opened_evicted_hi after ring eviction
        try testing.expect(conn.wasStreamOpened(sid - 4));
        try testing.expect(!conn.wasStreamOpened(sid - 6));

        conn.recordOpenedStreamId(std.math.maxInt(u31));
        try testing.expect(conn.wasStreamOpened(std.math.maxInt(u31)));
        try testing.expect(!conn.wasStreamOpened(std.math.maxInt(u31) - 2));
    }

    // 2. Wire-level test (h2spec 5.1.1 #2): open stream 5 (skipping 1, 3), verify
    //    closed stream 5 still yields RST_STREAM(STREAM_CLOSED), then HEADERS on
    //    never-opened stream 3 yields GOAWAY(PROTOCOL_ERROR).
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            th.join();
        }
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Open stream 5 (skipping 1 and 3) and drain its response to END_STREAM.
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 5 and (f.header.flags & flag_end_stream) != 0 and
                (f.header.ftype == .data or f.header.ftype == .headers);
            f.deinit(testing.allocator);
            if (es) break;
        }

        // Re-using previously-opened, now-closed stream 5 -> RST_STREAM(STREAM_CLOSED), conn stays alive.
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 5, &trailers_req_block);
        var rst = try readFrameOfType(testing.allocator, &reader.interface, .rst_stream);
        defer rst.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 5), rst.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.stream_closed), std.mem.readInt(u32, rst.payload[0..4], .big));

        // Sending HEADERS on never-opened smaller odd stream 3 -> GOAWAY(PROTOCOL_ERROR).
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);
        var goaway = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer goaway.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 0), goaway.header.sid);
        try testing.expectEqual(@as(u31, 5), @as(u31, @truncate(std.mem.readInt(u32, goaway.payload[0..4], .big))));
        try testing.expectEqual(@backingInt(ErrorCode.protocol_error), std.mem.readInt(u32, goaway.payload[4..8], .big));
    }
}

/// Non-blocking C `poll()` + `read()` transport reader modeled after BoringSSL /
/// OpenSSL C TLS shims whose blocking waits live outside `std.Io` cancellation.
/// Supports millisecond-rounded relative deadlines (matching C `poll(2)`),
/// optional wakeup pipe (`wake_read`), and fatal-error injection.
const PollDeadlineReader = struct {
    io: Io,
    fd: std.posix.fd_t,
    wake_r: std.posix.fd_t = -1,
    wake_w: std.posix.fd_t = -1,
    deadline_ns: ?i96 = null,
    timed_out: bool = false,
    inject_fatal: std.atomic.Value(bool) = .init(false),
    fatal_returned: std.atomic.Value(bool) = .init(false),
    calls_after_fatal: std.atomic.Value(u32) = .init(0),
    bytes_read: std.atomic.Value(usize) = .init(0),
    in_poll: std.atomic.Value(bool) = .init(false),
    first_poll_entered: Io.Event = .unset,
    last_armed_ns: u64 = std.math.maxInt(u64),
    interface: Io.Reader,

    fn init(io: Io, fd: std.posix.fd_t, buf: []u8, with_wake_pipe: bool) !PollDeadlineReader {
        // Put socket in non-blocking mode so `read(2)` never blocks past `poll()`.
        const flags = std.c.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
        if (flags < 0) return error.FcntlFailed;
        const o_nonblock: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
        if (std.c.fcntl(fd, std.posix.F.SETFL, flags | o_nonblock) < 0) return error.FcntlFailed;

        var wr: std.posix.fd_t = -1;
        var ww: std.posix.fd_t = -1;
        if (with_wake_pipe) {
            var p: [2]c_int = undefined;
            if (std.c.pipe(&p) != 0) return error.PipeFailed;
            for (p) |pfd| {
                const pf = std.c.fcntl(pfd, std.posix.F.GETFL, @as(c_int, 0));
                if (pf >= 0) _ = std.c.fcntl(pfd, std.posix.F.SETFL, pf | o_nonblock);
            }
            wr = p[0];
            ww = p[1];
        }
        return .{
            .io = io,
            .fd = fd,
            .wake_r = wr,
            .wake_w = ww,
            .interface = .{
                .vtable = &.{ .stream = streamImpl },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn deinit(self: *PollDeadlineReader) void {
        if (self.wake_r >= 0) _ = c.close(self.wake_r);
        if (self.wake_w >= 0) _ = c.close(self.wake_w);
        self.wake_r = -1;
        self.wake_w = -1;
    }

    fn hooks(self: *PollDeadlineReader, poll_slice_ms: u64) ReadDeadline {
        return .{
            .ctx = self,
            .set_deadline_ns = setDeadlineNs,
            .take_timeout = takeTimeout,
            .wake_read = if (self.wake_w >= 0) wakeRead else null,
            .poll_slice_ms = poll_slice_ms,
        };
    }

    fn setDeadlineNs(raw: *anyopaque, duration_ns: u64) void {
        const self: *PollDeadlineReader = @ptrCast(@alignCast(raw));
        self.last_armed_ns = duration_ns;
        if (duration_ns == 0) {
            self.deadline_ns = null;
            return;
        }
        // Round up to >= 1ms like a millisecond-resolution C poll() transport.
        const ms = std.math.divCeil(u64, duration_ns, std.time.ns_per_ms) catch std.math.maxInt(u64);
        const now = Io.Timestamp.now(self.io, .awake).nanoseconds;
        self.deadline_ns = now + @as(i96, ms) * std.time.ns_per_ms;
    }

    fn takeTimeout(raw: *anyopaque) bool {
        const self: *PollDeadlineReader = @ptrCast(@alignCast(raw));
        const was = self.timed_out;
        self.timed_out = false;
        return was;
    }

    fn wakeRead(raw: *anyopaque) void {
        const self: *PollDeadlineReader = @ptrCast(@alignCast(raw));
        if (self.wake_w >= 0) {
            const b = [1]u8{1};
            _ = std.c.write(self.wake_w, &b, 1);
        }
    }

    fn drainWakePipe(self: *PollDeadlineReader) void {
        if (self.wake_r < 0) return;
        var tmp: [16]u8 = undefined;
        while (std.c.read(self.wake_r, &tmp, tmp.len) > 0) {}
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *PollDeadlineReader = @alignCast(@fieldParentPtr("interface", io_r));
        if (self.fatal_returned.load(.acquire)) {
            _ = self.calls_after_fatal.fetchAdd(1, .acq_rel);
        }
        if (self.inject_fatal.load(.acquire)) {
            self.fatal_returned.store(true, .release);
            return error.ReadFailed;
        }
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        if (dest.len == 0) return 0;

        while (true) {
            if (self.inject_fatal.load(.acquire)) {
                self.fatal_returned.store(true, .release);
                return error.ReadFailed;
            }
            const n = std.c.read(self.fd, dest.ptr, dest.len);
            if (n > 0) {
                _ = self.bytes_read.fetchAdd(@intCast(n), .acq_rel);
                io_w.advance(@intCast(n));
                return @intCast(n);
            }
            if (n == 0) return error.EndOfStream;
            const eno: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
            if (eno == .INTR) continue;
            if (eno != .AGAIN) {
                self.fatal_returned.store(true, .release);
                return error.ReadFailed;
            }

            var timeout_ms: c_int = -1;
            if (self.deadline_ns) |dl| {
                const rem_ns = dl - Io.Timestamp.now(self.io, .awake).nanoseconds;
                if (rem_ns <= 0) {
                    self.timed_out = true;
                    return error.ReadFailed;
                }
                const rem_ms = std.math.divCeil(u64, @intCast(rem_ns), std.time.ns_per_ms) catch std.math.maxInt(u64);
                timeout_ms = @intCast(@min(rem_ms, @as(u64, std.math.maxInt(c_int))));
            }
            var pfds: [2]std.posix.pollfd = .{
                .{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 },
                .{ .fd = self.wake_r, .events = std.posix.POLL.IN, .revents = 0 },
            };
            const nfds: std.posix.nfds_t = if (self.wake_r >= 0) 2 else 1;
            self.in_poll.store(true, .release);
            self.first_poll_entered.set(self.io);
            const rc = std.c.poll(&pfds, nfds, timeout_ms);
            self.in_poll.store(false, .release);
            if (rc < 0) {
                const poll_eno: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                if (poll_eno == .INTR) continue;
                self.fatal_returned.store(true, .release);
                return error.ReadFailed;
            }
            if (rc == 0) {
                self.timed_out = true;
                return error.ReadFailed;
            }
            if ((pfds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) {
                self.fatal_returned.store(true, .release);
                return error.ReadFailed;
            }
            if (self.inject_fatal.load(.acquire)) {
                if (nfds == 2 and (pfds[1].revents & std.posix.POLL.IN) != 0) {
                    self.drainWakePipe();
                }
                self.fatal_returned.store(true, .release);
                return error.ReadFailed;
            }
            if (nfds == 2 and (pfds[1].revents & std.posix.POLL.IN) != 0) {
                self.drainWakePipe();
                self.timed_out = true;
                return error.ReadFailed;
            }
        }
    }
};

test "serveConnWithOptions: isolates per-connection conn_userdata on shared Server with ReadDeadline" {
    const SharedState = struct { tag: []const u8 };
    const PerConnState = struct { fp: u64 };
    const Handler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const shared: *const SharedState = @ptrCast(@alignCast(ctx.userdata.?));
            const per_conn: *const PerConnState = @ptrCast(@alignCast(ctx.conn_userdata.?));
            var buf: [64]u8 = undefined;
            const body = try std.fmt.bufPrint(&buf, "{s}:{x}", .{ shared.tag, per_conn.fp });
            try ctx.res.send(200, "text/plain", body);
        }
    };

    var shared: SharedState = .{ .tag = "edge" };
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = Handler.handle,
        .userdata = &shared,
        .config = .{ .head_timeout_ms = 2_000, .idle_timeout_ms = 2_000 },
    };

    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, per: *PerConnState, final_armed: *u64) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, false) catch return;
            defer pr.deinit();
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .client_ip = "198.51.100.7",
                .scheme = "https",
                .conn_userdata = per,
                .read_deadline = pr.hooks(20),
                .write_timeout_ms = 0,
            });
            final_armed.* = pr.last_armed_ns;
        }
    };

    var per1: PerConnState = .{ .fp = 0x1111_2222 };
    var per2: PerConnState = .{ .fp = 0xaaaa_bbbb };
    var armed1: u64 = 999;
    var armed2: u64 = 999;

    const fds1 = try newSocketPair();
    const fds2 = try newSocketPair();
    const th1 = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds1[0], &per1, &armed1 });
    const th2 = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds2[0], &per2, &armed2 });

    const expectReply = struct {
        fn check(fd: std.posix.fd_t, want: []const u8) !void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var r = peerStream(fd).reader(testing.io, &rbuf);
            var w = peerStream(fd).writer(testing.io, &wbuf);
            try rawHandshake(&r.interface, &w.interface);
            try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(testing.allocator);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &r.interface);
                defer f.deinit(testing.allocator);
                if (f.header.sid != 1) continue;
                if (f.header.ftype == .data) try body.appendSlice(testing.allocator, f.payload);
                if ((f.header.flags & flag_end_stream) != 0) break;
            }
            try testing.expectEqualStrings(want, body.items);
        }
    }.check;

    try expectReply(fds1[1], "edge:11112222");
    try expectReply(fds2[1], "edge:aaaabbbb");
    th1.join();
    th2.join();
    // Deadline must be cleared (0) before serveConnWithOptions returns.
    try testing.expectEqual(@as(u64, 0), armed1);
    try testing.expectEqual(@as(u64, 0), armed2);
}

test "serveConnWithOptions: ReadDeadline enforces whole-slice anti-slowloris deadlines on preface, header, payload, and CONTINUATION" {
    const Sync = struct {
        pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
        ready: Io.Event = .unset,
        done: std.atomic.Value(bool) = .init(false),
    };
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, sync: *Sync) void {
            defer sync.done.store(true, .release);
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, false) catch return;
            defer pr.deinit();
            sync.pr.store(&pr, .release);
            sync.ready.set(s.io);
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(20),
                .write_timeout_ms = 0,
            });
        }
    };

    const budget_ms: u64 = 120;
    const step_ns: i96 = 35 * std.time.ns_per_ms;

    // 1. Preface 1-byte trickle: wait until server enters `readPreface` poll
    //    before writing byte 0 so all 24 bytes can never be buffered ahead of entry.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = budget_ms, .idle_timeout_ms = 5_000 },
        };
        var sync: Sync = .{};
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &sync });

        sync.ready.waitUncancelable(testing.io);
        sync.pr.load(.acquire).?.first_poll_entered.waitUncancelable(testing.io);

        var sent: usize = 0;
        for (preface) |b| {
            if (sync.done.load(.acquire)) break;
            const one = [1]u8{b};
            if (std.c.write(fds[1], &one, 1) <= 0) break;
            sent += 1;
            Io.sleep(testing.io, .{ .nanoseconds = step_ns }, .awake) catch {};
        }
        th.join();
        try testing.expect(sent < preface.len);
    }

    // 2. Partial 9-byte frame header trickle after handshake.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = budget_ms, .idle_timeout_ms = 5_000 },
        };
        var sync: Sync = .{};
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &sync });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        const hdr = [9]u8{ 0, 0, 8, @backingInt(FrameType.ping), 0, 0, 0, 0, 0 };
        var sent: usize = 0;
        for (hdr) |b| {
            if (sync.done.load(.acquire)) break;
            const one = [1]u8{b};
            if (std.c.write(fds[1], &one, 1) <= 0) break;
            sent += 1;
            Io.sleep(testing.io, .{ .nanoseconds = step_ns }, .awake) catch {};
        }
        th.join();
        try testing.expect(sent < hdr.len);
    }

    // 3. Declared frame payload 1-byte trickle (24B payload announced on stream 1 HEADERS).
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = budget_ms, .idle_timeout_ms = 5_000 },
        };
        var sync: Sync = .{};
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &sync });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        var hdr: [9]u8 = .{ 0, 0, 24, @backingInt(FrameType.headers), flag_end_headers | flag_end_stream, 0, 0, 0, 1 };
        try w.interface.writeAll(&hdr);
        try w.interface.flush();

        var sent: usize = 0;
        while (sent < 24) : (sent += 1) {
            if (sync.done.load(.acquire)) break;
            const one = [1]u8{0x82};
            if (std.c.write(fds[1], &one, 1) <= 0) break;
            Io.sleep(testing.io, .{ .nanoseconds = step_ns }, .awake) catch {};
        }
        th.join();
        try testing.expect(sent < 24);
    }

    // 4. Stalled CONTINUATION sequence exceeds head_timeout_ms.
    {
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = budget_ms, .idle_timeout_ms = 5_000 },
        };
        var sync: Sync = .{};
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &sync });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        // HEADERS without END_HEADERS, then go silent -> CONTINUATION wait must time out.
        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        try writeFrame(&w.interface, .headers, flag_end_stream, 1, &trailers_req_block);
        th.join();
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 2_000);
    }
}

test "serveConnWithOptions: ReadDeadline wakes promptly on Server.requestStop() during preface and idle" {
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, false) catch return;
            defer pr.deinit();
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(20),
                .write_timeout_ms = 0,
            });
        }
    };

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .head_timeout_ms = 60_000, .idle_timeout_ms = 60_000 },
    };

    // Connection 1: silent pre-preface.
    const fds_pre = try newSocketPair();
    defer _ = c.close(fds_pre[1]);
    const th_pre = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds_pre[0] });

    // Connection 2: completed handshake, parked idle.
    const fds_idle = try newSocketPair();
    defer _ = c.close(fds_idle[1]);
    const th_idle = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds_idle[0] });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = peerStream(fds_idle[1]).reader(testing.io, &rbuf);
    var w = peerStream(fds_idle[1]).writer(testing.io, &wbuf);
    try rawHandshake(&r.interface, &w.interface);

    // Let both connections settle into their wait loops, then stop the server.
    Io.sleep(testing.io, .{ .nanoseconds = 40 * std.time.ns_per_ms }, .awake) catch {};
    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    srv.requestStop();

    var goaway = try readFrameOfType(testing.allocator, &r.interface, .goaway);
    defer goaway.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, goaway.payload[4..8], .big));

    th_pre.join();
    th_idle.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "serveConnWithOptions: ReadDeadline drives active server keepalive PING and closes on silent peer" {
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, false) catch return;
            defer pr.deinit();
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(15),
                .write_timeout_ms = 0,
            });
        }
    };

    const fds = try newSocketPair();
    defer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{
            .head_timeout_ms = 5_000,
            .idle_timeout_ms = 60_000,
            .keepalive_time_ms = 60,
            .keepalive_timeout_ms = 90,
        },
    };
    const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0] });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = peerStream(fds[1]).reader(testing.io, &rbuf);
    var w = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&r.interface, &w.interface);

    // 1. Expect server-initiated keepalive PING; answer with PING(ACK).
    var ping = try readFrameOfType(testing.allocator, &r.interface, .ping);
    defer ping.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), ping.header.flags & flag_ack);
    try writeFrame(&w.interface, .ping, flag_ack, 0, ping.payload);

    // 2. Connection stays healthy and serves a request after ACK.
    try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &r.interface);
        const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
        f.deinit(testing.allocator);
        if (es) break;
    }

    // 3. Now ignore the next keepalive PING -> server closes connection promptly.
    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    var ping2 = try readFrameOfType(testing.allocator, &r.interface, .ping);
    ping2.deinit(testing.allocator);
    th.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "serveConnWithOptions: wake_read unblocks graceful drain and write-abort immediately without waiting for poll_slice_ms" {
    // 1. Graceful drain: client sends GOAWAY(NO_ERROR) while a handler is in flight.
    //    `poll_slice_ms = 10_000` proves wakeup comes from `wake_read`, not slice expiry.
    {
        const SlowState = struct {
            started: Io.Event = .unset,
            release: Io.Event = .unset,
        };
        const Handler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                const st: *SlowState = @ptrCast(@alignCast(ctx.userdata.?));
                st.started.set(ctx.io);
                st.release.waitUncancelable(ctx.io);
                try ctx.res.send(200, "text/plain", "drained");
            }
        };
        const Runner = struct {
            fn run(s: *Server, fd: std.posix.fd_t) void {
                defer _ = c.close(fd);
                var rbuf: [4096]u8 = undefined;
                var wbuf: [4096]u8 = undefined;
                var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
                defer pr.deinit();
                var sw = peerStream(fd).writer(s.io, &wbuf);
                serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                    .scheme = "https",
                    .read_deadline = pr.hooks(10_000),
                    .write_timeout_ms = 0,
                });
            }
        };

        var state: SlowState = .{};
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Handler.handle,
            .userdata = &state,
            .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 10_000, .drain_timeout_ms = 10_000 },
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0] });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        state.started.waitUncancelable(testing.io);

        // Peer initiates graceful GOAWAY(NO_ERROR) -> server enters draining read loop.
        var gp: [8]u8 = @splat(0);
        try writeFrame(&w.interface, .goaway, 0, 0, &gp);
        Io.sleep(testing.io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        state.release.set(testing.io);
        // Drain response on stream 1; server must exit immediately via wake_read (not 10s!).
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &r.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
            f.deinit(testing.allocator);
            if (es) break;
        }
        th.join();
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 2_000);
    }

    // 2. Write abort: failing writer triggers `noteWriteFailure` -> `wake_read`
    //    unblocks `readIdleHeaderTransport` immediately despite `poll_slice_ms = 10_000`.
    {
        const FailWriter = struct {
            fail_now: std.atomic.Value(bool) = .init(false),
            inner: *Io.Writer,
            interface: Io.Writer,

            fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("interface", w));
                if (self.fail_now.load(.acquire)) return error.WriteFailed;
                if (w.end > 0) {
                    try self.inner.writeAll(w.buffer[0..w.end]);
                    w.end = 0;
                }
                var n: usize = 0;
                if (data.len > 0) {
                    for (data[0 .. data.len - 1]) |d| {
                        try self.inner.writeAll(d);
                        n += d.len;
                    }
                    const last = data[data.len - 1];
                    for (0..splat) |_| {
                        try self.inner.writeAll(last);
                        n += last.len;
                    }
                }
                try self.inner.flush();
                return n;
            }
        };
        const AbortState = struct {
            trigger: Io.Event = .unset,
            fw: *FailWriter = undefined,
        };
        const Handler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                const st: *AbortState = @ptrCast(@alignCast(ctx.userdata.?));
                st.trigger.waitUncancelable(ctx.io);
                st.fw.fail_now.store(true, .release);
                try ctx.res.send(200, "text/plain", "boom");
            }
        };
        const Runner = struct {
            fn run(s: *Server, fd: std.posix.fd_t, st: *AbortState) void {
                defer _ = c.close(fd);
                var rbuf: [4096]u8 = undefined;
                var raw_wbuf: [4096]u8 = undefined;
                var fw_buf: [4096]u8 = undefined;
                var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
                defer pr.deinit();
                var raw_sw = peerStream(fd).writer(s.io, &raw_wbuf);
                var fw = FailWriter{
                    .inner = &raw_sw.interface,
                    .interface = .{
                        .vtable = &.{ .drain = FailWriter.drain },
                        .buffer = &fw_buf,
                        .end = 0,
                    },
                };
                st.fw = &fw;
                serveConnWithOptions(s, &pr.interface, &fw.interface, .{
                    .scheme = "https",
                    .read_deadline = pr.hooks(10_000),
                    .write_timeout_ms = 0,
                });
            }
        };

        var state: AbortState = .{};
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Handler.handle,
            .userdata = &state,
            .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 10_000 },
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &state });

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        Io.sleep(testing.io, .{ .nanoseconds = 30 * std.time.ns_per_ms }, .awake) catch {};

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        state.trigger.set(testing.io);
        th.join();
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 2_000);
    }
}

test "serveConnWithOptions: fatal ReadFailed with take_timeout == false tears down on the same return without retrying" {
    const State = struct {
        pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
        ready: Io.Event = .unset,
        fatal_returned: bool = false,
        calls_after_fatal: u32 = 999,
    };
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, st: *State) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
            defer pr.deinit();
            st.pr.store(&pr, .release);
            st.ready.set(s.io);
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(10_000),
                .write_timeout_ms = 0,
            });
            st.fatal_returned = pr.fatal_returned.load(.acquire);
            st.calls_after_fatal = pr.calls_after_fatal.load(.acquire);
        }
    };

    var st: State = .{};
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 60_000 },
    };
    const fds = try newSocketPair();
    defer _ = c.close(fds[1]);
    const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &st });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = peerStream(fds[1]).reader(testing.io, &rbuf);
    var w = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&r.interface, &w.interface);

    st.ready.waitUncancelable(testing.io);
    const pr = st.pr.load(.acquire).?;
    while (!pr.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }
    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    // Inject fatal ReadFailed (take_timeout stays false) and wake the active poll.
    // On this exact same `streamImpl` return, server must tear down with zero retries.
    pr.inject_fatal.store(true, .release);
    PollDeadlineReader.wakeRead(pr);
    th.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
    try testing.expect(st.fatal_returned);
    try testing.expectEqual(@as(u32, 0), st.calls_after_fatal);
}

test "ReadDeadline.setDeadlineNs clamps positive sub-millisecond durations up to 1ms" {
    const Capture = struct {
        last: u64 = std.math.maxInt(u64),
        fn set(raw: *anyopaque, duration_ns: u64) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.last = duration_ns;
        }
        fn take(_: *anyopaque) bool {
            return false;
        }
    };
    var cap: Capture = .{};
    const rd: ReadDeadline = .{
        .ctx = &cap,
        .set_deadline_ns = Capture.set,
        .take_timeout = Capture.take,
    };
    rd.setDeadlineNs(0);
    try testing.expectEqual(@as(u64, 0), cap.last);
    rd.setDeadlineNs(1);
    try testing.expectEqual(@as(u64, std.time.ns_per_ms), cap.last);
    rd.setDeadlineNs(500_000);
    try testing.expectEqual(@as(u64, std.time.ns_per_ms), cap.last);
    rd.setDeadlineNs(2_500_000);
    try testing.expectEqual(@as(u64, 2_500_000), cap.last);
}

test "serveConnWithOptions: partial header during drain exits immediately when active_workers hits 0" {
    const SlowState = struct {
        started: Io.Event = .unset,
        release: Io.Event = .unset,
        pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
        ready: Io.Event = .unset,
    };
    const Handler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const st: *SlowState = @ptrCast(@alignCast(ctx.userdata.?));
            st.started.set(ctx.io);
            st.release.waitUncancelable(ctx.io);
            try ctx.res.send(200, "text/plain", "done");
        }
    };
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, st: *SlowState) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
            defer pr.deinit();
            st.pr.store(&pr, .release);
            st.ready.set(s.io);
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(10_000),
                .write_timeout_ms = 0,
            });
        }
    };

    var state: SlowState = .{};
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = Handler.handle,
        .userdata = &state,
        .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 10_000, .drain_timeout_ms = 10_000 },
    };
    const fds = try newSocketPair();
    defer _ = c.close(fds[1]);
    const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &state });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = peerStream(fds[1]).reader(testing.io, &rbuf);
    var w = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&r.interface, &w.interface);

    try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    state.started.waitUncancelable(testing.io);

    // Enter draining via GOAWAY(NO_ERROR), then send 1 byte of a partial frame header and stall.
    state.ready.waitUncancelable(testing.io);
    const pr = state.pr.load(.acquire).?;
    const before_goaway = pr.bytes_read.load(.acquire);
    var gp: [8]u8 = @splat(0);
    try writeFrame(&w.interface, .goaway, 0, 0, &gp);
    while (pr.bytes_read.load(.acquire) < before_goaway + 17 or !pr.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }
    const before_partial = pr.bytes_read.load(.acquire);
    const one = [1]u8{0x00};
    try testing.expectEqual(@as(isize, 1), std.c.write(fds[1], &one, 1));
    while (pr.bytes_read.load(.acquire) <= before_partial or !pr.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Release the sole worker; connection must exit immediately via wake_read,
    // without waiting 10s for head_timeout_ms or poll_slice_ms.
    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    state.release.set(testing.io);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &r.interface);
        const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
        f.deinit(testing.allocator);
        if (es) break;
    }
    th.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "serveConnWithOptions: requestStop wakes wake_read idle and partial-header connections immediately despite poll_slice_ms = 10s" {
    const ConnSync = struct {
        pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
        ready: Io.Event = .unset,
    };
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, sync: *ConnSync) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
            defer pr.deinit();
            sync.pr.store(&pr, .release);
            sync.ready.set(s.io);
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(10_000),
                .write_timeout_ms = 0,
            });
        }
    };

    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 60_000 },
    };

    // Connection 1: idle after handshake.
    const fds_idle = try newSocketPair();
    defer _ = c.close(fds_idle[1]);
    var sync_idle: ConnSync = .{};
    const th_idle = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds_idle[0], &sync_idle });

    var rbuf1: [4096]u8 = undefined;
    var wbuf1: [4096]u8 = undefined;
    var r1 = peerStream(fds_idle[1]).reader(testing.io, &rbuf1);
    var w1 = peerStream(fds_idle[1]).writer(testing.io, &wbuf1);
    try rawHandshake(&r1.interface, &w1.interface);

    // Connection 2: sends 1 byte of a partial frame header and stalls (0 active workers).
    const fds_part = try newSocketPair();
    defer _ = c.close(fds_part[1]);
    var sync_part: ConnSync = .{};
    const th_part = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds_part[0], &sync_part });

    var rbuf2: [4096]u8 = undefined;
    var wbuf2: [4096]u8 = undefined;
    var r2 = peerStream(fds_part[1]).reader(testing.io, &rbuf2);
    var w2 = peerStream(fds_part[1]).writer(testing.io, &wbuf2);
    try rawHandshake(&r2.interface, &w2.interface);

    sync_idle.ready.waitUncancelable(testing.io);
    sync_part.ready.waitUncancelable(testing.io);
    const pr_idle = sync_idle.pr.load(.acquire).?;
    const pr_part = sync_part.pr.load(.acquire).?;
    while (!pr_idle.in_poll.load(.acquire) or !pr_part.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }

    const before_part = pr_part.bytes_read.load(.acquire);
    const one = [1]u8{0x00};
    try testing.expectEqual(@as(isize, 1), std.c.write(fds_part[1], &one, 1));
    while (pr_part.bytes_read.load(.acquire) <= before_part or !pr_part.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }

    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    srv.requestStop();

    var ga1 = try readFrameOfType(testing.allocator, &r1.interface, .goaway);
    defer ga1.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga1.payload[4..8], .big));

    var ga2 = try readFrameOfType(testing.allocator, &r2.interface, .goaway);
    defer ga2.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga2.payload[4..8], .big));

    th_idle.join();
    th_part.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "serveConnWithOptions: notePeerWaitBegin during drain wakes readDrainHeaderTransport outside locks" {
    const State = struct {
        started: Io.Event = .unset,
        start_read: Io.Event = .unset,
        pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
        ready: Io.Event = .unset,
    };
    const Handler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const st: *State = @ptrCast(@alignCast(ctx.userdata.?));
            st.started.set(ctx.io);
            st.start_read.waitUncancelable(ctx.io);
            var buf: [64]u8 = undefined;
            _ = try ctx.body_reader.?.read(&buf);
            try ctx.res.send(200, "text/plain", "ok");
        }
    };
    const Runner = struct {
        fn run(s: *Server, fd: std.posix.fd_t, st: *State) void {
            defer _ = c.close(fd);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [4096]u8 = undefined;
            var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
            defer pr.deinit();
            st.pr.store(&pr, .release);
            st.ready.set(s.io);
            var sw = peerStream(fd).writer(s.io, &wbuf);
            serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                .scheme = "https",
                .read_deadline = pr.hooks(10_000),
                .write_timeout_ms = 0,
            });
        }
    };

    var st: State = .{};
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = Handler.handle,
        .userdata = &st,
        .config = .{ .head_timeout_ms = 120, .idle_timeout_ms = 10_000, .drain_timeout_ms = 10_000 },
    };
    const fds = try newSocketPair();
    defer _ = c.close(fds[1]);
    const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &st });

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = peerStream(fds[1]).reader(testing.io, &rbuf);
    var w = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&r.interface, &w.interface);

    // Open stream 1 WITHOUT END_STREAM so body_reader.read() will stall waiting for peer DATA.
    try writeFrame(&w.interface, .headers, flag_end_headers, 1, &trailers_req_block);
    st.started.waitUncancelable(testing.io);

    // Enter drain while worker is NOT yet blocked on body_reader (so poll arms 10s).
    st.ready.waitUncancelable(testing.io);
    const pr = st.pr.load(.acquire).?;
    const before_goaway = pr.bytes_read.load(.acquire);
    var gp: [8]u8 = @splat(0);
    try writeFrame(&w.interface, .goaway, 0, 0, &gp);
    while (pr.bytes_read.load(.acquire) < before_goaway + 17 or !pr.in_poll.load(.acquire)) {
        Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
    }

    // Now worker enters body_reader.read() -> notePeerWaitBegin -> wake_read unblocks
    // the 10s poll so the 120ms peer-wait deadline takes effect immediately.
    const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
    st.start_read.set(testing.io);
    th.join();
    const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 2_000);
}

test "Issues #66 & #69: server SETTINGS single-pass coalescing, ReadDeadline mid-payload requestStop drain, and FallbackThread cap/reaping" {
    // 1. Issue #66: 500 repeated SETTINGS_INITIAL_WINDOW_SIZE entries coalesce into one delta,
    //    intermediate wire-order overflow triggers FLOW_CONTROL_ERROR, and 1->0 ECP fails.
    {
        var wire_buf: [256]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = testing.io,
            .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();

        const st = conn.acquireStream(1, null).?;
        try conn.streams.put(testing.allocator, 1, st);
        defer {
            _ = conn.streams.remove(1);
            conn.recycleStream(st);
        }

        var set_buf: [500 * 6]u8 = undefined;
        for (0..499) |i| {
            const val: u32 = if (i % 2 == 0) 90_000 else 30_000;
            putSetting(set_buf[i * 6 ..][0..6], set_initial_window_size, val);
        }
        putSetting(set_buf[499 * 6 ..][0..6], set_initial_window_size, 40_000);

        try testing.expect(handleSettings(&conn, .{ .length = set_buf.len, .ftype = .settings, .flags = 0, .sid = 0 }, &set_buf));
        try testing.expectEqual(@as(u32, 40_000), conn.peer.initial_window_size);
        try testing.expectEqual(@as(i64, 40_000), st.send_window);
        try testing.expectEqual(@as(u64, 1), conn.peer_iw_reduce_gen.load(.acquire));

        st.send_window += 50_000;
        fixed_w.end = 0;
        var ovf_buf: [12]u8 = undefined;
        putSetting(ovf_buf[0..6], set_initial_window_size, 0x7fff_ffff);
        putSetting(ovf_buf[6..12], set_initial_window_size, 40_000);
        try testing.expect(!handleSettings(&conn, .{ .length = ovf_buf.len, .ftype = .settings, .flags = 0, .sid = 0 }, &ovf_buf));

        fixed_w.end = 0;
        var ecp_buf: [12]u8 = undefined;
        putSetting(ecp_buf[0..6], set_enable_connect_protocol, 1);
        putSetting(ecp_buf[6..12], set_enable_connect_protocol, 0);
        try testing.expect(!handleSettings(&conn, .{ .length = ecp_buf.len, .ftype = .settings, .flags = 0, .sid = 0 }, &ecp_buf));
    }

    // 2. Issue #69: ReadDeadline mid-payload stall with active worker enters draining on requestStop()
    //    and terminates within drain_timeout_ms (120ms) instead of waiting head_timeout_ms (10s).
    {
        const HoldState = struct {
            started: Io.Event = .unset,
            release: Io.Event = .unset,
            pr: std.atomic.Value(?*PollDeadlineReader) = .init(null),
            ready: Io.Event = .unset,
        };
        const Handler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                const hs: *HoldState = @ptrCast(@alignCast(ctx.userdata.?));
                hs.started.set(ctx.io);
                var buf: [16]u8 = undefined;
                _ = try ctx.body_reader.?.read(&buf);
                try ctx.res.send(200, "text/plain", "ok");
            }
        };
        const Runner = struct {
            fn run(s: *Server, fd: std.posix.fd_t, hs: *HoldState) void {
                defer _ = c.close(fd);
                var rbuf: [4096]u8 = undefined;
                var wbuf: [4096]u8 = undefined;
                var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
                defer pr.deinit();
                hs.pr.store(&pr, .release);
                hs.ready.set(s.io);
                var sw = peerStream(fd).writer(s.io, &wbuf);
                serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                    .scheme = "https",
                    .read_deadline = pr.hooks(10_000),
                    .write_timeout_ms = 0,
                });
            }
        };

        var hs: HoldState = .{};
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = Handler.handle,
            .userdata = &hs,
            .config = .{ .head_timeout_ms = 10_000, .idle_timeout_ms = 10_000, .drain_timeout_ms = 120 },
        };
        const fds = try newSocketPair();
        defer _ = c.close(fds[1]);
        var joined = false;
        const th = try std.Thread.spawn(.{}, Runner.run, .{ &srv, fds[0], &hs });
        defer {
            hs.release.set(testing.io);
            if (!joined) th.join();
        }

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        try writeFrame(&w.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        hs.started.waitUncancelable(testing.io);
        hs.ready.waitUncancelable(testing.io);
        const pr = hs.pr.load(.acquire).?;

        const before_b = pr.bytes_read.load(.acquire);
        var partial_ping: [11]u8 = undefined;
        putHeader(partial_ping[0..9], 8, .ping, 0, 0);
        partial_ping[9] = 0xaa;
        partial_ping[10] = 0xbb;
        try w.interface.writeAll(&partial_ping);
        try w.interface.flush();
        while (pr.bytes_read.load(.acquire) < before_b + partial_ping.len or !pr.in_poll.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
        }

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();

        var goaway_count: usize = 0;
        while (true) {
            var f = readFrameAlloc(testing.allocator, &r.interface) catch break;
            defer f.deinit(testing.allocator);
            if (f.header.ftype == .goaway) goaway_count += 1;
        }
        hs.release.set(testing.io);
        th.join();
        joined = true;
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expectEqual(@as(usize, 1), goaway_count);
        try testing.expect(elapsed_ms < 2_000);
    }

    // 3. Issue #69: FallbackThread cap rejects excess tasks cleanly and reaps exited threads before idle.
    {
        var no_conc: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing, .environ = .empty });
        defer no_conc.deinit();

        const Gate = struct {
            release: Io.Event = .unset,
            started: std.atomic.Value(u32) = .init(0),
            fn work(g: *@This(), c_ptr: *Connection, io: Io) void {
                defer c_ptr.decrementActiveWorkers();
                _ = g.started.fetchAdd(1, .acq_rel);
                g.release.waitUncancelable(io);
            }
        };
        var gate: Gate = .{};
        var wire_buf: [128]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{
            .io = no_conc.io(),
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_concurrent_streams = 2 },
        };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = no_conc.io(),
            .cw = .{ .io = no_conc.io(), .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();

        for (0..8) |_| {
            try testing.expect(spawnTask(&conn, Gate.work, .{ &gate, &conn, testing.io }));
        }
        try testing.expectEqual(@as(u32, 8), conn.fallback_live.load(.acquire));
        try testing.expect(!spawnTask(&conn, Gate.work, .{ &gate, &conn, testing.io }));
        try testing.expectEqual(@as(u32, 8), conn.active_workers.load(.acquire));

        gate.release.set(testing.io);
        while (conn.active_workers.load(.acquire) > 0) {
            Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
        }
        while (conn.fallback_live.load(.acquire) > 0) {
            reapExitedFallbackThreads(&conn);
            if (conn.fallback_live.load(.acquire) > 0) {
                Io.sleep(testing.io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
            }
        }
        try testing.expectEqual(@as(u32, 0), conn.fallback_live.load(.acquire));
        try testing.expectEqual(@as(usize, 0), conn.fallback_threads.items.len);
    }
}

test "Server P1-2: spawnFallbackThread rejects non-Threaded Io" {
    {
        var non_threaded_vt = testing.io.vtable.*;
        const non_threaded_io: Io = .{
            .userdata = testing.io.userdata,
            .vtable = &non_threaded_vt,
        };
        try testing.expect(!proto2.isThreadedIo(non_threaded_io));

        const Dummy = struct {
            fn work() void {}
        };
        var wire_buf: [64]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{ .io = non_threaded_io, .gpa = testing.allocator, .handler = h2TestHandler };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = non_threaded_io,
            .cw = .{ .io = non_threaded_io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        conn.active_workers.store(1, .release);
        try testing.expect(!spawnFallbackThread(&conn, Dummy.work, .{}));
        try testing.expectEqual(@as(u32, 0), conn.active_workers.load(.acquire));
        try testing.expectEqual(@as(u32, 0), conn.fallback_live.load(.acquire));
    }
}

test "Server P1-4: half-closed (local) WINDOW_UPDATE ignores huge incr and caps floods" {
    {
        const HalfClosedState = struct {
            head_sent: Io.Event = .unset,
            release: Io.Event = .unset,
            fn handle(ctx: *types.Context) anyerror!void {
                const st: *@This() = @ptrCast(@alignCast(ctx.userdata.?));
                try ctx.res.send(200, "text/plain", "done");
                st.head_sent.set(testing.io);
                st.release.waitUncancelable(testing.io);
            }
        };
        var st: HalfClosedState = .{};
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = HalfClosedState.handle,
            .userdata = &st,
            .config = .{ .max_control_frames_per_window = 4, .control_frame_window_ms = 10_000 },
        };
        var joined = false;
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            st.release.set(testing.io);
            if (!joined) th.join();
        }
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Open stream 1 WITHOUT END_STREAM -> handler sends full END_STREAM response (`close_flag_tx` set)
        // while staying parked before returning so stream 1 remains in `half-closed (local)`.
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
            f.deinit(testing.allocator);
            if (es) break;
        }
        st.head_sent.waitUncancelable(testing.io);

        var wu_max: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu_max, 0x7fff_ffff, .big);
        try writeFrame(&writer.interface, .window_update, 0, 1, &wu_max);
        const ping_p: [8]u8 = @splat(0x31);
        try writeFrame(&writer.interface, .ping, 0, 0, &ping_p);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .rst_stream);
            if (f.header.ftype == .ping and (f.header.flags & flag_ack) != 0) break;
        }

        // Flooding 5 more non-small WINDOW_UPDATEs on the half-closed(local) stream trips ENHANCE_YOUR_CALM.
        var wu4k: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu4k, 4096, .big);
        for (0..5) |_| writeFrame(&writer.interface, .window_update, 0, 1, &wu4k) catch break;
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
        st.release.set(testing.io);
        th.join();
        joined = true;
    }
}

test "Server P1-5: server-reset EarlyClosedSlot absorbs pipelined DATA within recv_window" {
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_control_frames_per_window = 4, .control_frame_window_ms = 10_000 },
        };
        var joined = false;
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            if (!joined) th.join();
        }
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // Stream 1: BadRequest (missing :path/:scheme, only `:method: GET` = 0x82, NO END_STREAM)
        // triggers 1 RST_STREAM(PROTOCOL_ERROR) + `server_reset = true` EarlyClosedSlot.
        const bad_hdr = [_]u8{0x82};
        try writeFrame(&writer.interface, .headers, flag_end_headers, 1, &bad_hdr);
        // Pipeline 6 valid in-flight DATA frames (> max_control_frames_per_window = 4).
        for (0..5) |_| try writeFrame(&writer.interface, .data, 0, 1, "inflight!!");
        try writeFrame(&writer.interface, .data, flag_end_stream, 1, "final!");
        // Follow with valid stream 3 to prove connection survived and only 1 RST_STREAM(1) arrived.
        try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);

        var rst1_count: usize = 0;
        var s3_done = false;
        while (!s3_done) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.ftype == .rst_stream and f.header.sid == 1) rst1_count += 1;
            if (f.header.sid == 3 and (f.header.flags & flag_end_stream) != 0) s3_done = true;
        }
        try testing.expectEqual(@as(usize, 1), rst1_count);
        srv.requestStop();
        th.join();
        joined = true;
    }
}

test "Server P1-6: readIdleHeaderTransport wakes promptly on stop mid-header" {
    {
        const PartialHdrRunner = struct {
            fn run(s: *Server, fd: std.posix.fd_t, pr_out: *std.atomic.Value(?*PollDeadlineReader), ready: *Io.Event) void {
                defer _ = c.close(fd);
                var rbuf: [4096]u8 = undefined;
                var wbuf: [4096]u8 = undefined;
                var pr = PollDeadlineReader.init(s.io, fd, &rbuf, true) catch return;
                defer pr.deinit();
                pr_out.store(&pr, .release);
                ready.set(s.io);
                var sw = peerStream(fd).writer(s.io, &wbuf);
                serveConnWithOptions(s, &pr.interface, &sw.interface, .{
                    .scheme = "https",
                    .read_deadline = pr.hooks(10_000),
                    .write_timeout_ms = 0,
                });
            }
        };
        var pr_ptr: std.atomic.Value(?*PollDeadlineReader) = .init(null);
        var ready: Io.Event = .unset;
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 5_000, .idle_timeout_ms = 5_000, .drain_timeout_ms = 120 },
        };
        const fds = try newSocketPair();
        var joined = false;
        const th = try std.Thread.spawn(.{}, PartialHdrRunner.run, .{ &srv, fds[0], &pr_ptr, &ready });
        defer if (!joined) {
            srv.requestStop();
            th.join();
        };
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &r.interface);
            const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
            f.deinit(testing.allocator);
            if (es) break;
        }

        ready.waitUncancelable(testing.io);
        const pr = pr_ptr.load(.acquire).?;
        const before_b = pr.bytes_read.load(.acquire);
        try w.interface.writeAll(&[_]u8{ 0x00, 0x00, 0x10 }); // 3 of 9 frame header bytes
        try w.interface.flush();
        while (pr.bytes_read.load(.acquire) < before_b + 3 or !pr.in_poll.load(.acquire)) {
            Io.sleep(testing.io, .{ .nanoseconds = 2 * std.time.ns_per_ms }, .awake) catch {};
        }

        const t0 = Io.Timestamp.now(testing.io, .awake).nanoseconds;
        srv.requestStop();
        var ga = try readFrameOfType(testing.allocator, &r.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.no_error), std.mem.readInt(u32, ga.payload[4..8], .big));
        th.join();
        joined = true;
        const elapsed_ms = @divTrunc(Io.Timestamp.now(testing.io, .awake).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(elapsed_ms < 1_500);
    }
}

test "Server P2-2: 0.5-RTT max_decoder_table_size = 0 allows pre-ACK dynamic entries then enforces 0" {
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_decoder_table_size = 0 },
        };
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer th.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try w.interface.writeAll(preface);
        try w.interface.flush();
        var srv_s = try readFrameOfType(testing.allocator, &r.interface, .settings);
        srv_s.deinit(testing.allocator);
        try writeFrame(&w.interface, .settings, 0, 0, "");
        // Pipeline streams 1 & 3 using 4096 default dynamic table BEFORE ACKing server's SETTINGS(0).
        var enc = hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var blk1: std.ArrayList(u8) = .empty;
        defer blk1.deinit(testing.allocator);
        try enc.encodeRequest(testing.allocator, &blk1, "GET", "https", "/r1", "a.test", &.{
            .{ .name = "x-custom-rtt", .value = "zero-point-five" },
        });
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, blk1.items);

        var blk3: std.ArrayList(u8) = .empty;
        defer blk3.deinit(testing.allocator);
        try enc.encodeRequest(testing.allocator, &blk3, "GET", "https", "/r3", "a.test", &.{
            .{ .name = "x-custom-rtt", .value = "zero-point-five" },
        });
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 3, blk3.items);

        var done_1 = false;
        var done_3 = false;
        while (!done_1 or !done_3) {
            var f = try readFrameAlloc(testing.allocator, &r.interface);
            if ((f.header.flags & flag_end_stream) != 0) {
                if (f.header.sid == 1) done_1 = true;
                if (f.header.sid == 3) done_3 = true;
            }
            f.deinit(testing.allocator);
        }

        // Now ACK server's SETTINGS(max_header_table_size=0), locking max_table_size = 0.
        try writeFrame(&w.interface, .settings, flag_ack, 0, "");
        // Emit TSU for size 32 (0x3f, 0x01) + static GET -> must fail with COMPRESSION_ERROR.
        const bad_tsu = [_]u8{ 0x3f, 0x01, 0x82, 0x86, 0x84, 0x81 };
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 5, &bad_tsu);
        var ga = try readFrameOfType(testing.allocator, &r.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@backingInt(ErrorCode.compression_error), std.mem.readInt(u32, ga.payload[4..8], .big));
    }
}

test "Server P2-3 & P3-2: immediate expired deadline, fallback sendHead cork clear, CL validation" {
    {
        const DeadlineState = struct {
            checked: std.atomic.Value(bool) = .init(false),
            fn handle(ctx: *types.Context) anyerror!void {
                const state: *@This() = @ptrCast(@alignCast(ctx.userdata.?));
                const past = Io.Timestamp{ .nanoseconds = Io.Timestamp.now(testing.io, .awake).nanoseconds - 1_000_000 };
                ctx.setDeadline(past);
                // Cork pre-loaded body + 18 KiB hits send() fallback -> ensureHead returns
                // DeadlineExceeded without sending :status 200 and clears cork_buf cleanly.
                ctx.res.corked = true;
                try ctx.res.write("pre");
                var big: [18 * 1024]u8 = undefined;
                @memset(&big, 'b');
                try testing.expectError(error.DeadlineExceeded, ctx.res.send(200, "text/plain", &big));
                try testing.expect(!ctx.res.head_sent);
                try testing.expectEqual(@as(usize, 0), ctx.res.cork_buf.items.len);
                try testing.expectError(error.InvalidHeader, ctx.res.header("content-length", "not-a-num"));
                state.checked.store(true, .release);
                try ctx.res.send(504, "text/plain", "");
            }
        };
        var ds: DeadlineState = .{};
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = DeadlineState.handle, .userdata = &ds };
        var joined = false;
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            if (!joined) th.join();
        }
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        // Stream 1: P2-3 pre-head DeadlineExceeded + 504 recovery.
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        var body1: std.ArrayList(u8) = .empty;
        defer body1.deinit(testing.allocator);
        var status1: []const u8 = "";
        var dec = hpack.Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var dec_arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer dec_arena.deinit();
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &r.interface);
            defer f.deinit(testing.allocator);
            if (f.header.sid == 1 and f.header.ftype == .headers) {
                const hs = try dec.decode(dec_arena.allocator(), f.payload);
                for (hs) |h| {
                    if (std.mem.eql(u8, h.name, ":status")) status1 = h.value;
                }
            } else if (f.header.sid == 1 and f.header.ftype == .data) {
                try body1.appendSlice(testing.allocator, f.payload);
            }
            if (f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0) break;
        }
        try testing.expect(ds.checked.load(.acquire));
        try testing.expectEqualStrings("504", status1);
        try testing.expectEqual(@as(usize, 0), body1.items.len);

        srv.requestStop();
        th.join();
        joined = true;

        // ContentLengthMismatch unit test against H2Sink directly when written bytes < declared CL.
        const ClMismatch = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                try ctx.res.header("content-length", "10");
                try ctx.res.write("hi");
                try ctx.res.flush();
                try testing.expectError(error.ContentLengthMismatch, ctx.res.finish());
            }
        };
        const fds2 = try newSocketPair();
        errdefer _ = c.close(fds2[1]);
        var srv2: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = ClMismatch.handle };
        const th2 = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv2, fds2[0] });
        defer {
            srv2.requestStop();
            th2.join();
        }
        defer _ = c.close(fds2[1]);
        var r2 = peerStream(fds2[1]).reader(testing.io, &rbuf);
        var w2 = peerStream(fds2[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r2.interface, &w2.interface);
        try writeFrame(&w2.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        var rst = try readFrameOfType(testing.allocator, &r2.interface, .rst_stream);
        defer rst.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 1), rst.header.sid);
    }
}

test "Server P2-5: wire eviction past 64 disjoint ranges keeps late HEADERS stream-scoped" {
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{ .io = testing.io, .gpa = testing.allocator, .handler = h2TestHandler };
        var joined = false;
        const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            if (!joined) th.join();
        }
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = peerStream(fds[1]).reader(testing.io, &rbuf);
        var w = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&r.interface, &w.interface);

        var sid: u31 = 1;
        for (0..68) |_| {
            try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, sid, &trailers_req_block);
            while (true) {
                var f = try readFrameAlloc(testing.allocator, &r.interface);
                const es = f.header.sid == sid and (f.header.flags & flag_end_stream) != 0;
                f.deinit(testing.allocator);
                if (es) break;
            }
            sid += 4;
        }
        // Stream 1 was evicted from the 64-slot ring; late HEADERS on 1 must RST_STREAM(STREAM_CLOSED).
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
        var rst = try readFrameOfType(testing.allocator, &r.interface, .rst_stream);
        defer rst.deinit(testing.allocator);
        try testing.expectEqual(@as(u31, 1), rst.header.sid);
        try testing.expectEqual(@backingInt(ErrorCode.stream_closed), std.mem.readInt(u32, rst.payload[0..4], .big));

        // Connection stays alive to serve stream `sid`.
        try writeFrame(&w.interface, .headers, flag_end_headers | flag_end_stream, sid, &trailers_req_block);
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &r.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.sid == sid and (f.header.flags & flag_end_stream) != 0) break;
        }
        srv.requestStop();
        th.join();
        joined = true;
    }
}

test "Server R1-M2: nextDrainDeadlineNsLocked caps peer-wait extension from concurrent stream progress" {
    var wire_buf: [64]u8 = undefined;
    var fixed_w = Io.Writer.fixed(&wire_buf);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = h2TestHandler,
        .config = .{ .head_timeout_ms = 100, .idle_timeout_ms = 100, .drain_timeout_ms = 0 },
    };
    var conn: Connection = .{
        .srv = &srv,
        .gpa = testing.allocator,
        .io = testing.io,
        .cw = .{ .io = testing.io, .w = &fixed_w, .gpa = testing.allocator },
        .decoder = hpack.Decoder.init(testing.allocator, 4096),
    };
    defer conn.deinit();

    const ms = std.time.ns_per_ms;
    const t0: i96 = 1_000 * ms;
    conn.drain_started_ns = t0;
    conn.peer_waiters = 1;
    conn.peer_wait_since_ns = t0;

    // 1. No stream progress since anchor -> exact 1x peerWaitBoundMs (t0 + 100ms).
    conn.last_stream_progress_ns.store(@intCast(t0 - 50 * ms), .release);
    try testing.expectEqual(@as(?i96, t0 + 100 * ms), nextDrainDeadlineNsLocked(&conn));

    // 2. Concurrent active stream progress within cap extends deadline smoothly (t0 + 150ms + 100ms).
    conn.last_stream_progress_ns.store(@intCast(t0 + 150 * ms), .release);
    try testing.expectEqual(@as(?i96, t0 + 250 * ms), nextDrainDeadlineNsLocked(&conn));

    // 3. Indefinite concurrent stream progress is strictly capped at 4x peerWaitBoundMs (t0 + 400ms).
    conn.last_stream_progress_ns.store(@intCast(t0 + 10_000 * ms), .release);
    try testing.expectEqual(@as(?i96, t0 + 400 * ms), nextDrainDeadlineNsLocked(&conn));
}

test "CDN audit: H2Stream 2-refcount watchdog teardown (stream_pool_cap = 0, no UAF), sharded global counters/wakers, and releaseScratch > 64 KiB" {
    const io = testing.io;

    // 1. Stress `H2Stream` deadline watchdog exit racing `runStream` immediate `gpa.destroy(st)`
    //    with `stream_pool_cap = 0` so every stream frees (and poisons under `testing.allocator`).
    {
        const DeadlineRaceHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                ctx.setDeadlineIn(2 * std.time.ns_per_ms);
                // Alternate between completing immediately (racing watchdog wakeup)
                // and sleeping right across the 2ms deadline boundary.
                if (std.mem.endsWith(u8, ctx.req.target, "/expire")) {
                    Io.sleep(ctx.io, .{ .nanoseconds = 4 * std.time.ns_per_ms }, .awake) catch {};
                }
                ctx.res.send(200, "text/plain", "ok") catch {};
            }
        };

        const fds = try newSocketPair();
        defer _ = c.close(fds[0]);
        defer _ = c.close(fds[1]);

        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = DeadlineRaceHandler.handle,
            .config = .{
                .stream_pool_cap = 0,
                .max_concurrent_streams = 64,
                .max_global_streams = 0, // exercises sharded global stream counters
                .max_stream_resets_per_window = 0,
                .write_timeout_ms = 0,
            },
        };

        const SrvCtx = struct {
            srv: *Server,
            fd: std.posix.fd_t,
            fn run(self: *@This()) void {
                const s: net.Stream = .{ .socket = .{
                    .handle = self.fd,
                    .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
                } };
                var rbuf: [8192]u8 = undefined;
                var wbuf: [8192]u8 = undefined;
                var sr = s.reader(self.srv.io, &rbuf);
                var sw = s.writer(self.srv.io, &wbuf);
                serveConn(self.srv, &sr.interface, &sw.interface, "127.0.0.1", "https");
            }
        };
        var sctx: SrvCtx = .{ .srv = &srv, .fd = fds[0] };
        const sth = try std.Thread.spawn(.{}, SrvCtx.run, .{&sctx});

        const client_mod = @import("client.zig");
        const cstream: net.Stream = .{ .socket = .{
            .handle = fds[1],
            .address = net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
        } };
        var crbuf: [8192]u8 = undefined;
        var cwbuf: [8192]u8 = undefined;
        var csr = cstream.reader(io, &crbuf);
        var csw = cstream.writer(io, &cwbuf);
        var client: client_mod.Client = undefined;
        try client.initWithConfig(io, testing.allocator, &csr.interface, &csw.interface, .{
            .write_timeout_ms = 0,
            .stream_pool_cap = 0,
        });

        var streams: [32]*client_mod.Stream = undefined;
        for (0..streams.len) |i| {
            const p = if (i % 3 == 0) "/wd/expire" else "/wd/fast";
            streams[i] = try client.openStream(.{ .method = "GET", .path = p, .authority = "cdn.local" }, true);
        }
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        for (streams) |st| {
            defer st.close();
            _ = arena_state.reset(.retain_capacity);
            while (true) {
                const ev = st.readEvent(arena_state.allocator()) catch break;
                switch (ev) {
                    .headers => |h| if (h.end_stream) break,
                    .data => |d| if (d.end_stream) break,
                    .rst, .goaway => break,
                }
            }
        }
        client.deinit();
        srv.requestStop();
        sth.join();

        try testing.expectEqual(@as(u32, 0), srv.activeStreams());
    }

    // 2. `releaseScratch` retains `rx_scratch` up to configured `max_frame_size = 128 KiB`,
    //    and `ReadDeadline` with `wake_read != null` + default `poll_slice_ms = 0` disables slicing.
    {
        var wire_buf: [64]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&wire_buf);
        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_frame_size = 128 * 1024, .stream_pool_cap = 4 },
        };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = io,
            .cw = .{ .io = io, .w = &fixed_w, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();

        const slice = try conn.borrowScratch(128 * 1024);
        try testing.expectEqual(@as(usize, 128 * 1024), slice.len);
        const cap_before = conn.rx_scratch.capacity;
        conn.releaseScratch();
        try testing.expectEqual(cap_before, conn.rx_scratch.capacity);

        // Verify ReadDeadline default slicing semantics.
        const Dummy = struct {
            fn set(_: *anyopaque, _: u64) void {}
            fn take(_: *anyopaque) bool {
                return false;
            }
            fn wake(_: *anyopaque) void {}
        };
        var dummy: u8 = 0;
        const rd_wake: ReadDeadline = .{
            .ctx = &dummy,
            .set_deadline_ns = Dummy.set,
            .take_timeout = Dummy.take,
            .wake_read = Dummy.wake,
        };
        try testing.expectEqual(@as(?i96, null), rd_wake.effectivePollSliceNs());
        const rd_no_wake: ReadDeadline = .{
            .ctx = &dummy,
            .set_deadline_ns = Dummy.set,
            .take_timeout = Dummy.take,
            .wake_read = null,
        };
        try testing.expectEqual(@as(?i96, 200 * std.time.ns_per_ms), rd_no_wake.effectivePollSliceNs());
    }
}

test "Issue #73: server timed reads fail fast with ConcurrencyUnavailable instead of blocking unbounded" {
    var no_conc: Io.Threaded = .init(testing.allocator, .{
        .concurrent_limit = .nothing,
        .environ = .empty,
    });
    defer no_conc.deinit();
    const io = no_conc.io();

    const fds = try newSocketPair();
    defer _ = c.close(fds[0]);
    defer _ = c.close(fds[1]);

    var rbuf: [64]u8 = undefined;
    var wbuf: [64]u8 = undefined;
    var sr = peerStream(fds[0]).reader(io, &rbuf);
    var sw = peerStream(fds[0]).writer(io, &wbuf);

    // 1. readPreface with head_timeout_ms > 0 fails fast on ConcurrencyUnavailable.
    {
        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 5_000 },
        };
        var pf: [preface.len]u8 = undefined;
        try testing.expectError(error.ConcurrencyUnavailable, readPreface(&srv, null, &sr.interface, &pf));
    }

    // 2. readIdleHeader fails fast whenever idle_timeout_ms > 0, head_timeout_ms > 0,
    //    or keepalive_time_ms > 0 (with allow_keepalive = true).
    {
        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 0, .idle_timeout_ms = 5_000, .keepalive_time_ms = 0 },
        };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = io,
            .cw = .{ .io = io, .w = &sw.interface, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        var hb: [9]u8 = undefined;
        try testing.expectError(error.ConcurrencyUnavailable, readIdleHeader(&conn, &sr.interface, &hb, 5_000, false));

        srv.config.idle_timeout_ms = 0;
        srv.config.keepalive_time_ms = 5_000;
        try testing.expectError(error.ConcurrencyUnavailable, readIdleHeader(&conn, &sr.interface, &hb, 0, true));

        srv.config.keepalive_time_ms = 0;
        srv.config.head_timeout_ms = 5_000;
        try testing.expectError(error.ConcurrencyUnavailable, readIdleHeader(&conn, &sr.interface, &hb, 0, false));
    }

    // 3. readSliceTimedNs with non-zero budget fails fast on ConcurrencyUnavailable.
    {
        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 5_000 },
        };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = io,
            .cw = .{ .io = io, .w = &sw.interface, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        var payload: [16]u8 = undefined;
        try testing.expectError(error.ConcurrencyUnavailable, readSliceTimedNs(&conn, &sr.interface, &payload, 5 * std.time.ns_per_s));
    }

    // 4. readDrainHeader with peer_waiters > 0 and non-zero timeout fails fast instead of blocking unbounded,
    //    while peer_waiters == 0 still honors drain_timeout_ms via drain_wake.
    {
        var srv: Server = .{
            .io = io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .head_timeout_ms = 5_000, .idle_timeout_ms = 0, .drain_timeout_ms = 5_000 },
        };
        var conn: Connection = .{
            .srv = &srv,
            .gpa = testing.allocator,
            .io = io,
            .cw = .{ .io = io, .w = &sw.interface, .gpa = testing.allocator },
            .decoder = hpack.Decoder.init(testing.allocator, 4096),
        };
        defer conn.deinit();
        conn.active_workers.store(1, .release);
        conn.enterDraining();
        _ = conn.notePeerWaitBegin();
        var hb: [9]u8 = undefined;
        try testing.expectError(error.ConcurrencyUnavailable, readDrainHeader(&conn, &sr.interface, &hb));

        conn.notePeerWaitEnd();
        srv.config.drain_timeout_ms = 25;
        conn.drain_started_ns = Io.Timestamp.now(io, .awake).nanoseconds;
        try testing.expectError(error.Timeout, readDrainHeader(&conn, &sr.interface, &hb));
    }
}

test "Issue #74: Server.Config.max_header_block_bytes configures inbound compressed header block cap" {
    try testing.expectEqual(@as(usize, 256 * 1024), effectiveMaxHeaderBlockBytes(.{ .max_header_block_bytes = 0 }));

    // 1. Raising `max_header_block_bytes` + `max_header_list_size` above 256 KiB accepts a ~300 KiB wire block.
    {
        const BigHdrHandler = struct {
            fn handle(ctx: *types.Context) anyerror!void {
                const v = ctx.req.get("x-big") orelse return ctx.res.send(400, "text/plain", "missing");
                var out: [32]u8 = undefined;
                const msg = std.fmt.bufPrint(&out, "{d}", .{v.len}) catch unreachable;
                try ctx.res.send(200, "text/plain", msg);
            }
        };

        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = BigHdrHandler.handle,
            .config = .{
                .max_frame_size = 64 * 1024,
                .max_header_list_size = 600 * 1024,
                .max_header_block_bytes = 512 * 1024,
            },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        // `'~'` has a 13-bit Huffman code, so HPACK chooses raw literal encoding (wire len > 300 KiB).
        const big_val = try testing.allocator.alloc(u8, 300 * 1024);
        defer testing.allocator.free(big_val);
        @memset(big_val, '~');

        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &blk, "GET", "https", "/big", "example.com", &.{
            .{ .name = "x-big", .value = big_val },
        });
        try testing.expect(blk.items.len > 256 * 1024);

        const chunk: usize = 64 * 1024;
        var off: usize = 0;
        var first = true;
        while (off < blk.items.len) {
            const take = @min(chunk, blk.items.len - off);
            const is_last = off + take == blk.items.len;
            const flags: u8 = (if (is_last) flag_end_headers else 0) | (if (first) flag_end_stream else 0);
            try writeFrame(&writer.interface, if (first) .headers else .continuation, flags, 1, blk.items[off .. off + take]);
            off += take;
            first = false;
        }

        var got_200 = false;
        var body_buf: [64]u8 = undefined;
        var body_len: usize = 0;
        while (true) {
            var f = try readFrameAlloc(testing.allocator, &reader.interface);
            defer f.deinit(testing.allocator);
            try testing.expect(f.header.ftype != .goaway);
            if (f.header.ftype == .headers and f.header.sid == 1) {
                got_200 = true;
            } else if (f.header.ftype == .data and f.header.sid == 1) {
                @memcpy(body_buf[body_len..][0..f.payload.len], f.payload);
                body_len += f.payload.len;
            }
            if (f.header.sid == 1 and (f.header.flags & flag_end_stream != 0)) break;
        }
        try testing.expect(got_200);
        try testing.expectEqualStrings("307200", body_buf[0..body_len]);
    }

    // 2. Lowering `max_header_block_bytes` to 1024 rejects a ~2 KiB header block with GOAWAY(ENHANCE_YOUR_CALM).
    {
        const fds = try newSocketPair();
        errdefer _ = c.close(fds[1]);
        var srv: Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = h2TestHandler,
            .config = .{ .max_header_block_bytes = 1024 },
        };
        const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
        defer t.join();
        defer _ = c.close(fds[1]);

        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
        var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
        try rawHandshake(&reader.interface, &writer.interface);

        const val: [2048]u8 = @splat('~');
        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(testing.allocator);
        try hpack.Encoder.encodeRequest(testing.allocator, &blk, "GET", "https", "/tight", "example.com", &.{
            .{ .name = "x-tight", .value = &val },
        });
        writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, blk.items) catch {};
        var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
        defer ga.deinit(testing.allocator);
        try testing.expectEqual(@as(u32, @backingInt(ErrorCode.enhance_your_calm)), std.mem.readInt(u32, ga.payload[4..8], .big));
    }
}

test "Server.inline_handler: pipelined batch coalescing, explicit false fallback, and WouldBlockInline window fallback" {
    const State = struct {
        inline_hits: std.atomic.Value(u32) = .init(0),
        worker_hits: std.atomic.Value(u32) = .init(0),
        resume_hits: std.atomic.Value(u32) = .init(0),

        fn inlineHandle(ctx: *types.Context) anyerror!bool {
            const st: *@This() = @ptrCast(@alignCast(ctx.userdata.?));
            if (ctx.stream_userdata != null) return error.UnexpectedStaleStreamUserdata;
            const p = ctx.req.path();
            if (std.mem.eql(u8, p, "/hit")) {
                try ctx.res.send(200, "text/plain", "inline-ok");
                _ = st.inline_hits.fetchAdd(1, .acq_rel);
                return true;
            }
            const tag = try ctx.arena.create(u32);
            if (std.mem.eql(u8, p, "/window-gated")) {
                tag.* = 0x51a7_0002;
                ctx.stream_userdata = tag;
                try ctx.res.send(200, "text/plain", "needs-window-credit");
                _ = st.inline_hits.fetchAdd(1, .acq_rel);
                return true;
            }
            tag.* = 0x51a7_0001;
            ctx.stream_userdata = tag;
            return false;
        }

        fn workerHandle(ctx: *types.Context) anyerror!void {
            const st: *@This() = @ptrCast(@alignCast(ctx.userdata.?));
            _ = st.worker_hits.fetchAdd(1, .acq_rel);
            const p = ctx.req.path();
            const tag: *const u32 = @ptrCast(@alignCast(ctx.stream_userdata orelse return error.MissingStreamUserdata));
            if (std.mem.eql(u8, p, "/window-gated")) {
                if (tag.* != 0x51a7_0002) return error.WrongStreamUserdata;
                _ = st.resume_hits.fetchAdd(1, .acq_rel);
                try ctx.res.send(200, "text/plain", "needs-window-credit");
                return;
            }
            if (tag.* != 0x51a7_0001) return error.WrongStreamUserdata;
            _ = st.resume_hits.fetchAdd(1, .acq_rel);
            try ctx.res.send(200, "text/plain", "worker-ok");
        }
    };

    var state: State = .{};
    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = State.workerHandle,
        .inline_handler = State.inlineHandle,
        .userdata = &state,
        .config = .{ .write_timeout_ms = 0, .idle_timeout_ms = 5_000 },
    };
    const t = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer t.join();
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    // 1. Pipelined burst of 4 `/hit` streams + 1 `/miss` stream in a single flush.
    var enc = hpack.EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var dec = hpack.Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var hdr_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer hdr_arena.deinit();
    var blk: std.ArrayList(u8) = .empty;
    defer blk.deinit(testing.allocator);

    const sids = [_]u31{ 1, 3, 5, 7, 9 };
    for (sids, 0..) |sid, idx| {
        blk.clearRetainingCapacity();
        const path = if (idx < 4) "/hit" else "/miss";
        try enc.encodeRequest(testing.allocator, &blk, "GET", "https", path, "example.com", &.{});
        var fh_bytes: [9]u8 = undefined;
        putHeader(&fh_bytes, blk.items.len, .headers, flag_end_headers | flag_end_stream, sid);
        try writer.interface.writeAll(&fh_bytes);
        try writer.interface.writeAll(blk.items);
    }
    try writer.interface.flush();

    var completed: usize = 0;
    while (completed < sids.len) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.ftype == .headers) {
            _ = hdr_arena.reset(.retain_capacity);
            const hs = try dec.decode(hdr_arena.allocator(), f.payload);
            try testing.expect(hs.len >= 2);
            try testing.expectEqualStrings("200", hs[0].value);
        }
        if (f.header.sid != 0 and (f.header.flags & flag_end_stream) != 0) {
            completed += 1;
        }
    }
    try testing.expectEqual(@as(u32, 4), state.inline_hits.load(.acquire));
    try testing.expectEqual(@as(u32, 1), state.worker_hits.load(.acquire));

    // 2. Lower peer `SETTINGS_INITIAL_WINDOW_SIZE` to 0: `/window-gated` hits
    //    `error.WouldBlockInline` before HPACK mutation and seamlessly hands off
    //    to `workerHandle`, which completes once `WINDOW_UPDATE` arrives.
    var set_iw0: [6]u8 = undefined;
    putSetting(&set_iw0, set_initial_window_size, 0);
    try writeFrame(&writer.interface, .settings, 0, 0, &set_iw0);
    var ack_f = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    ack_f.deinit(testing.allocator);

    blk.clearRetainingCapacity();
    try enc.encodeRequest(testing.allocator, &blk, "GET", "https", "/window-gated", "example.com", &.{});
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 11, blk.items);

    var wu_payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu_payload, 65535, .big);
    try writeFrame(&writer.interface, .window_update, 0, 11, &wu_payload);

    var body_out: [64]u8 = undefined;
    var body_len: usize = 0;
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        if (f.header.sid == 11 and f.header.ftype == .headers) {
            _ = hdr_arena.reset(.retain_capacity);
            const hs = try dec.decode(hdr_arena.allocator(), f.payload);
            try testing.expectEqualStrings("200", hs[0].value);
        } else if (f.header.sid == 11 and f.header.ftype == .data) {
            @memcpy(body_out[body_len..][0..f.payload.len], f.payload);
            body_len += f.payload.len;
        }
        if (f.header.sid == 11 and (f.header.flags & flag_end_stream) != 0) break;
    }
    try testing.expectEqualStrings("needs-window-credit", body_out[0..body_len]);
    try testing.expectEqual(@as(u32, 4), state.inline_hits.load(.acquire));
    try testing.expectEqual(@as(u32, 2), state.worker_hits.load(.acquire));
    try testing.expectEqual(@as(u32, 2), state.resume_hits.load(.acquire));
}

test "server excuses post-END_STREAM WINDOW_UPDATEs backed by transmitted DATA while capping unbacked floods" {
    const BulkHandler = struct {
        fn handle(ctx: *types.Context) anyerror!void {
            const payload: [65536]u8 = @splat('x');
            try ctx.res.send(200, "application/octet-stream", &payload);
        }
    };

    const fds = try newSocketPair();
    errdefer _ = c.close(fds[1]);
    var srv: Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = BulkHandler.handle,
        .config = .{ .max_control_frames_per_window = 4, .control_frame_window_ms = 10_000 },
    };
    var joined = false;
    const th = try std.Thread.spawn(.{}, serveRawH2OnFd, .{ &srv, fds[0] });
    defer {
        srv.requestStop();
        if (!joined) th.join();
    }
    defer _ = c.close(fds[1]);

    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var reader = peerStream(fds[1]).reader(testing.io, &rbuf);
    var writer = peerStream(fds[1]).writer(testing.io, &wbuf);
    try rawHandshake(&reader.interface, &writer.interface);

    var set_iw: [6]u8 = undefined;
    putSetting(&set_iw, set_initial_window_size, 4 * 1024 * 1024);
    try writeFrame(&writer.interface, .settings, 0, 0, &set_iw);
    var wu_conn: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu_conn, 4 * 1024 * 1024, .big);
    try writeFrame(&writer.interface, .window_update, 0, 0, &wu_conn);
    var set_ack = try readFrameOfType(testing.allocator, &reader.interface, .settings);
    set_ack.deinit(testing.allocator);

    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 1, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        const es = f.header.sid == 1 and (f.header.flags & flag_end_stream) != 0;
        f.deinit(testing.allocator);
        if (es) break;
    }

    // 8 × 8 KiB post-END_STREAM WINDOW_UPDATEs (matching 64 KiB transmitted DATA, > limit=4) must be excused.
    var wu8k: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu8k, 8192, .big);
    for (0..8) |_| try writeFrame(&writer.interface, .window_update, 0, 1, &wu8k);

    // Stream 3 succeeds with zero GOAWAY.
    try writeFrame(&writer.interface, .headers, flag_end_headers | flag_end_stream, 3, &trailers_req_block);
    while (true) {
        var f = try readFrameAlloc(testing.allocator, &reader.interface);
        defer f.deinit(testing.allocator);
        try testing.expect(f.header.ftype != .goaway);
        if (f.header.sid == 3 and (f.header.flags & flag_end_stream) != 0) break;
    }

    // Drain stream 3's 64 KiB credit + 2 resize tokens, then flood 5 unbacked WINDOW_UPDATEs (> limit=4).
    for (0..8) |_| try writeFrame(&writer.interface, .window_update, 0, 3, &wu8k);
    for (0..7) |_| writeFrame(&writer.interface, .window_update, 0, 3, &wu8k) catch break;
    var ga = try readFrameOfType(testing.allocator, &reader.interface, .goaway);
    defer ga.deinit(testing.allocator);
    try testing.expectEqual(@backingInt(ErrorCode.enhance_your_calm), std.mem.readInt(u32, ga.payload[4..8], .big));
    srv.requestStop();
    th.join();
    joined = true;
}
