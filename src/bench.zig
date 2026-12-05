//! Comprehensive benchmark suite for `zig-http2` (v0.4.0+).
//!
//! Run with:
//!   zig build bench                         # ReleaseFast by default
//!   zig build bench -- --filter=hpack       # run matching benchmarks only
//!   zig build bench -- --quick              # shorter smoke run
//!   zig build bench -Doptimize=ReleaseSafe  # run under ReleaseSafe
//!
//! Covers three layers:
//!   1. CPU microbenchmarks (HPACK stateful/stateless encode & decode, Huffman
//!      nibble DFA decoding, proto frame + field LUT validation).
//!   2. End-to-end HTTP/2 over AF_UNIX SOCK_STREAM socketpairs (eliminating
//!      TCP Nagle/delayed-ACK distortion): sequential unary latency, 32-stream
//!      multiplexed GET, 32-stream coalesced POST (`openStreamWithBody` +
//!      `res.writeVec` + `stream.readBody`), 4×16 multi-connection scaling, and
//!      64 MiB download / 32 MiB upload streaming throughput.
//!   3. Server-side per-connection heap footprint across 64 warmed idle
//!      connections (`stream_pool_cap = 4` vs `stream_pool_cap = 0`).

const std = @import("std");
const h2 = @import("zig_http2");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const c = struct {
    const socketpair = std.c.socketpair;
    const close = std.c.close;
    const shutdown = std.c.shutdown;
    const AF_UNIX = std.posix.AF.UNIX;
    const SOCK_STREAM = std.posix.SOCK.STREAM;
};

const BenchOptions = struct {
    filter: ?[]const u8 = null,
    quick: bool = false,

    fn matches(self: BenchOptions, name: []const u8) bool {
        const f = self.filter orelse return true;
        return std.mem.indexOf(u8, name, f) != null;
    }

    fn scale(self: BenchOptions, n: usize) usize {
        if (!self.quick) return n;
        return @max(@as(usize, 1), n / 4);
    }
};

fn nowNs(io: Io) i96 {
    return Io.Timestamp.now(io, .awake).nanoseconds;
}

fn elapsedSec(start_ns: i96, end_ns: i96) f64 {
    const diff = @max(@as(i96, 1), end_ns - start_ns);
    return @as(f64, @floatFromInt(diff)) / 1_000_000_000.0;
}

const LatencyStats = struct {
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,

    fn compute(samples_ns: []u64) LatencyStats {
        if (samples_ns.len == 0) return .{ .p50_us = 0, .p95_us = 0, .p99_us = 0, .max_us = 0 };
        std.mem.sort(u64, samples_ns, {}, std.sort.asc(u64));
        const n = samples_ns.len;
        const idx = struct {
            fn at(len: usize, num: usize, den: usize) usize {
                const p = (len * num) / den;
                return @min(len - 1, p);
            }
        }.at;
        return .{
            .p50_us = @as(f64, @floatFromInt(samples_ns[idx(n, 50, 100)])) / 1000.0,
            .p95_us = @as(f64, @floatFromInt(samples_ns[idx(n, 95, 100)])) / 1000.0,
            .p99_us = @as(f64, @floatFromInt(samples_ns[idx(n, 99, 100)])) / 1000.0,
            .max_us = @as(f64, @floatFromInt(samples_ns[n - 1])) / 1000.0,
        };
    }
};

/// Thread-safe tracking allocator for measuring exact live & peak heap bytes.
const CountingAllocator = struct {
    child: Allocator,
    live_bytes: std.atomic.Value(usize) = .init(0),
    peak_bytes: std.atomic.Value(usize) = .init(0),
    alloc_count: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *CountingAllocator) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn addLive(self: *CountingAllocator, delta: usize) void {
        const cur = self.live_bytes.fetchAdd(delta, .acq_rel) + delta;
        var prev = self.peak_bytes.load(.acquire);
        while (cur > prev) {
            if (self.peak_bytes.cmpxchgWeak(prev, cur, .acq_rel, .acquire)) |actual| {
                prev = actual;
            } else break;
        }
    }

    fn subLive(self: *CountingAllocator, delta: usize) void {
        _ = self.live_bytes.fetchSub(delta, .acq_rel);
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        _ = self.alloc_count.fetchAdd(1, .monotonic);
        self.addLive(len);
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            self.addLive(new_len - memory.len);
        } else {
            self.subLive(memory.len - new_len);
        }
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            self.addLive(new_len - memory.len);
        } else {
            self.subLive(memory.len - new_len);
        }
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.subLive(memory.len);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

// ============================================================================
// Section 1: CPU Microbenchmarks
// ============================================================================

const cdn_req_headers = [_]h2.Header{
    .{ .name = "user-agent", .value = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0" },
    .{ .name = "accept", .value = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "en-US,en;q=0.9,zh-CN;q=0.8" },
    .{ .name = "cache-control", .value = "max-age=0" },
    .{ .name = "x-forwarded-for", .value = "203.0.113.42, 198.51.100.7" },
    .{ .name = "x-request-id", .value = "req-9f8e7d6c-5b4a-3210-fedc-ba9876543210" },
    .{ .name = "authorization", .value = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig" },
};

fn runMicrobenchmarks(io: Io, gpa: Allocator, out: *Io.Writer, opts: BenchOptions) !void {
    try out.print("\n=== 1. Microbenchmarks (CPU hot paths) ===\n", .{});
    try out.print("{s:<32} {s:>12} {s:>10} {s:>22}\n", .{ "benchmark", "ops/sec", "ns/op", "notes" });
    try out.print("{s}\n", .{@as([80]u8, @splat('-'))});

    // 1a. HPACK stateless encode (12 headers: 4 pseudo + 8 regular)
    if (opts.matches("hpack_encode_stateless")) {
        const iters = opts.scale(100_000);
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.ensureTotalCapacity(gpa, 1024);

        // Warmup
        for (0..1000) |_| {
            buf.clearRetainingCapacity();
            try h2.hpack.Encoder.encodeRequest(gpa, &buf, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);
        }

        const t0 = nowNs(io);
        var wire_bytes: usize = 0;
        for (0..iters) |_| {
            buf.clearRetainingCapacity();
            try h2.hpack.Encoder.encodeRequest(gpa, &buf, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);
            wire_bytes = buf.items.len;
            std.mem.doNotOptimizeAway(buf.items.ptr);
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const ops = @as(f64, @floatFromInt(iters)) / sec;
        const ns_op = (sec * 1e9) / @as(f64, @floatFromInt(iters));
        try out.print("{s:<32} {d:>12.0} {d:>10.1} {d:>12} wire B/req\n", .{ "hpack_encode_stateless", ops, ns_op, wire_bytes });
    }

    // 1b. HPACK stateful dynamic-table encode (warm CDN hit pattern)
    if (opts.matches("hpack_encode_stateful")) {
        const iters = opts.scale(200_000);
        var enc = h2.hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(gpa);
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.ensureTotalCapacity(gpa, 1024);

        for (0..1000) |_| {
            buf.clearRetainingCapacity();
            try enc.encodeRequest(gpa, &buf, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);
        }

        const t0 = nowNs(io);
        var wire_bytes: usize = 0;
        for (0..iters) |_| {
            buf.clearRetainingCapacity();
            try enc.encodeRequest(gpa, &buf, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);
            wire_bytes = buf.items.len;
            std.mem.doNotOptimizeAway(buf.items.ptr);
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const ops = @as(f64, @floatFromInt(iters)) / sec;
        const ns_op = (sec * 1e9) / @as(f64, @floatFromInt(iters));
        try out.print("{s:<32} {d:>12.0} {d:>10.1} {d:>12} wire B/req\n", .{ "hpack_encode_stateful", ops, ns_op, wire_bytes });
    }

    // 1c. HPACK stateful decode (warm dynamic table + zero-copy static table)
    if (opts.matches("hpack_decode_stateful")) {
        const iters = opts.scale(200_000);
        var enc = h2.hpack.EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(gpa);
        var dec = h2.hpack.Decoder.init(gpa, 4096);
        defer dec.deinit();

        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(gpa);
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();

        // Prime both encoder and decoder tables identically.
        for (0..4) |_| {
            blk.clearRetainingCapacity();
            try enc.encodeRequest(gpa, &blk, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);
            _ = arena_state.reset(.retain_capacity);
            _ = try dec.decode(arena_state.allocator(), blk.items);
        }
        // Capture a steady-state warm block (dynamic table indices + never-indexed auth).
        blk.clearRetainingCapacity();
        try enc.encodeRequest(gpa, &blk, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);

        const t0 = nowNs(io);
        var hdr_count: usize = 0;
        for (0..iters) |_| {
            _ = arena_state.reset(.retain_capacity);
            const hs = try dec.decode(arena_state.allocator(), blk.items);
            hdr_count = hs.len;
            std.mem.doNotOptimizeAway(hs.ptr);
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const ops = @as(f64, @floatFromInt(iters)) / sec;
        const ns_op = (sec * 1e9) / @as(f64, @floatFromInt(iters));
        try out.print("{s:<32} {d:>12.0} {d:>10.1} {d:>10} hdrs ({d}B)\n", .{ "hpack_decode_stateful", ops, ns_op, hdr_count, blk.items.len });
    }

    // 1d. HPACK Huffman-heavy stateless decode (4-bit nibble DFA throughput)
    if (opts.matches("hpack_decode_huffman_dfa")) {
        const iters = opts.scale(100_000);
        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(gpa);
        try h2.hpack.Encoder.encodeRequest(gpa, &blk, "GET", "https", "/assets/app.v42.js", "cdn.example.com", &cdn_req_headers);

        var dec = h2.hpack.Decoder.init(gpa, 4096);
        defer dec.deinit();
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();

        for (0..500) |_| {
            _ = arena_state.reset(.retain_capacity);
            _ = try dec.decode(arena_state.allocator(), blk.items);
        }

        const t0 = nowNs(io);
        for (0..iters) |_| {
            _ = arena_state.reset(.retain_capacity);
            const hs = try dec.decode(arena_state.allocator(), blk.items);
            std.mem.doNotOptimizeAway(hs.ptr);
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const ops = @as(f64, @floatFromInt(iters)) / sec;
        const ns_op = (sec * 1e9) / @as(f64, @floatFromInt(iters));
        const mib_s = (@as(f64, @floatFromInt(iters * blk.items.len)) / (1024.0 * 1024.0)) / sec;
        try out.print("{s:<32} {d:>12.0} {d:>10.1} {d:>13.1} MiB/s\n", .{ "hpack_decode_huffman_dfa", ops, ns_op, mib_s });
    }

    // 1e. Proto frame header parsing + LUT field/authority validation
    if (opts.matches("proto_frame_and_lut_validate")) {
        const iters = opts.scale(500_000);
        var hdr_bytes: [9]u8 = undefined;
        h2.proto.putHeader(&hdr_bytes, 16384, .data, 0, 1);

        const t0 = nowNs(io);
        var acc: usize = 0;
        for (0..iters) |_| {
            const fh = h2.proto.parseHeader(&hdr_bytes);
            if (h2.proto.validateInboundFrameHeader(fh) == null) acc += 1;
            if (h2.proto.isValidAuthority("cdn-edge-01.example.com:443")) acc += 1;
            for (cdn_req_headers) |h| {
                if (h2.proto.isValidFieldName(h.name) and h2.proto.isValidFieldValue(h.value)) acc += 1;
            }
        }
        std.mem.doNotOptimizeAway(acc);
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const ops = @as(f64, @floatFromInt(iters)) / sec;
        const ns_op = (sec * 1e9) / @as(f64, @floatFromInt(iters));
        try out.print("{s:<32} {d:>12.0} {d:>10.1} {d:>13} checks/op\n", .{ "proto_frame_and_lut_validate", ops, ns_op, 2 + cdn_req_headers.len });
    }
    try out.flush();
}

// ============================================================================
// Section 2: End-to-End HTTP/2 Benchmarks (AF_UNIX socketpair)
// ============================================================================

const small_resp_body = "{\"status\":\"ok\",\"cache\":\"HIT\",\"pop\":\"iad-01\"}";
const stream_dl_bytes: usize = 64 * 1024 * 1024;
const stream_ul_bytes: usize = 32 * 1024 * 1024;

var g_dl_chunk: [64 * 1024]u8 = @splat('D');

fn benchInlineHandler(ctx: *h2.Context) anyerror!bool {
    if (std.mem.eql(u8, ctx.req.path(), "/small")) {
        try ctx.res.send(200, "application/json", small_resp_body);
        return true;
    }
    return false;
}

fn benchHandler(ctx: *h2.Context) anyerror!void {
    const p = ctx.req.path();
    if (std.mem.eql(u8, p, "/small")) {
        try ctx.res.send(200, "application/json", small_resp_body);
        return;
    }
    if (std.mem.eql(u8, p, "/echo-vec")) {
        var body_buf: [2048]u8 = undefined;
        var got: usize = 0;
        if (ctx.body_reader) |br| {
            while (got < body_buf.len) {
                const n = try br.read(body_buf[got..]);
                if (n == 0) break;
                got += n;
            }
        }
        try ctx.res.setCork(true);
        ctx.res.status(200);
        try ctx.res.header("content-type", "application/octet-stream");
        const mid = got / 2;
        const parts = [_][]const u8{ body_buf[0..mid], body_buf[mid..got] };
        try ctx.res.writeVec(&parts);
        try ctx.res.finish();
        return;
    }
    if (std.mem.eql(u8, p, "/download")) {
        const total = if (ctx.req.get("x-bytes")) |v| (std.fmt.parseInt(usize, v, 10) catch stream_dl_bytes) else stream_dl_bytes;
        ctx.res.status(200);
        try ctx.res.header("content-type", "application/octet-stream");
        ctx.res.setContentLength(total);
        var rem = total;
        while (rem > 0) {
            const take = @min(rem, g_dl_chunk.len);
            try ctx.res.write(g_dl_chunk[0..take]);
            rem -= take;
        }
        try ctx.res.finish();
        return;
    }
    if (std.mem.eql(u8, p, "/upload")) {
        var scratch: [64 * 1024]u8 = undefined;
        var total: usize = 0;
        if (ctx.body_reader) |br| {
            while (true) {
                const n = try br.read(&scratch);
                if (n == 0) break;
                total += n;
            }
        }
        var out_buf: [32]u8 = undefined;
        const msg = std.fmt.bufPrint(&out_buf, "{d}", .{total}) catch unreachable;
        try ctx.res.send(200, "text/plain", msg);
        return;
    }
    try ctx.res.send(404, "text/plain", "not found");
}

fn makeNetStream(fd: std.posix.fd_t) Io.net.Stream {
    return .{ .socket = .{
        .handle = fd,
        .address = Io.net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
}

fn serveConnFd(srv: *h2.Server, fd: std.posix.fd_t) void {
    defer _ = c.close(fd);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = makeNetStream(fd).reader(srv.io, &rbuf);
    var sw = makeNetStream(fd).writer(srv.io, &wbuf);
    h2.serveConnWithOptions(srv, &sr.interface, &sw.interface, .{
        .client_ip = "127.0.0.1",
        .scheme = "https",
        .write_timeout_ms = 0,
    });
}

const BenchConn = struct {
    client_fd: std.posix.fd_t,
    srv_thread: std.Thread,
    rbuf: [32 * 1024]u8 = undefined,
    wbuf: [32 * 1024]u8 = undefined,
    sr: Io.net.Stream.Reader = undefined,
    sw: Io.net.Stream.Writer = undefined,
    client: h2.Client = undefined,

    fn open(io: Io, gpa: Allocator, srv: *h2.Server, client_cfg: h2.ClientConfig) !*BenchConn {
        var fds: [2]c_int = undefined;
        if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return error.SocketPairFailed;
        errdefer _ = c.close(fds[1]);

        const th = std.Thread.spawn(.{}, serveConnFd, .{ srv, fds[0] }) catch |err| {
            _ = c.close(fds[0]);
            return err;
        };
        errdefer {
            _ = c.shutdown(fds[1], std.posix.SHUT.RDWR);
            th.join();
        }

        const bc = try gpa.create(BenchConn);
        errdefer gpa.destroy(bc);
        bc.client_fd = fds[1];
        bc.srv_thread = th;
        bc.sr = makeNetStream(fds[1]).reader(io, &bc.rbuf);
        bc.sw = makeNetStream(fds[1]).writer(io, &bc.wbuf);
        try bc.client.initWithConfig(io, gpa, &bc.sr.interface, &bc.sw.interface, client_cfg);
        return bc;
    }

    fn close(self: *BenchConn, gpa: Allocator) void {
        _ = c.shutdown(self.client_fd, std.posix.SHUT.RDWR);
        self.client.deinit();
        _ = c.close(self.client_fd);
        self.srv_thread.join();
        gpa.destroy(self);
    }
};

fn benchServerConfig() h2.Config {
    return .{
        .head_timeout_ms = 0,
        .write_timeout_ms = 0,
        .idle_timeout_ms = 60_000,
        .max_concurrent_streams = 256,
        .max_frame_size = 64 * 1024,
        .initial_window_size = 2 * 1024 * 1024,
        .connection_window_size = 8 * 1024 * 1024,
        .stream_pool_cap = 16,
    };
}

fn benchClientConfig() h2.ClientConfig {
    return .{
        .connection_window_size = 8 * 1024 * 1024,
        .initial_window_size = 2 * 1024 * 1024,
        .max_frame_size = 64 * 1024,
        .write_timeout_ms = 0,
        .frame_read_timeout_ms = 0,
        .stream_pool_cap = 16,
    };
}

fn doGetSmall(client: *h2.Client, arena_state: *std.heap.ArenaAllocator) !void {
    const s = try client.openStream(.{
        .method = "GET",
        .path = "/small",
        .authority = "cdn.example.com",
    }, true);
    defer s.close();

    _ = arena_state.reset(.retain_capacity);
    const ev = try s.readEvent(arena_state.allocator());
    if (ev != .headers) return error.UnexpectedEvent;
    if (!ev.headers.end_stream) {
        var buf: [256]u8 = undefined;
        while (true) {
            const n = try s.readBody(&buf);
            if (n == 0) break;
        }
    }
}

fn doPostEcho1K(client: *h2.Client, payload: []const u8, arena_state: *std.heap.ArenaAllocator) !void {
    const s = try client.openStreamWithBody(.{
        .method = "POST",
        .path = "/echo-vec",
        .authority = "cdn.example.com",
    }, payload, true);
    defer s.close();

    _ = arena_state.reset(.retain_capacity);
    const ev = try s.readEvent(arena_state.allocator());
    if (ev != .headers) return error.UnexpectedEvent;
    if (!ev.headers.end_stream) {
        var buf: [2048]u8 = undefined;
        var total: usize = 0;
        while (true) {
            const n = try s.readBody(&buf);
            if (n == 0) break;
            total += n;
        }
        if (total != payload.len) return error.LengthMismatch;
    }
}

const WorkerMode = enum { get_small, post_1k };

const MuxWorkerCtx = struct {
    io: Io,
    gpa: Allocator,
    client: *h2.Client,
    iters: usize,
    mode: WorkerMode,
    payload: []const u8,
    latencies: []u64,
    err: ?anyerror = null,

    fn run(self: *MuxWorkerCtx) void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        for (0..self.iters) |i| {
            const t0 = nowNs(self.io);
            const res = switch (self.mode) {
                .get_small => doGetSmall(self.client, &arena_state),
                .post_1k => doPostEcho1K(self.client, self.payload, &arena_state),
            };
            if (res) |_| {
                const dt = nowNs(self.io) - t0;
                self.latencies[i] = @intCast(@max(@as(i96, 0), dt));
            } else |e| {
                self.err = e;
                return;
            }
        }
    }
};

fn runEndToEndBenchmarks(io: Io, gpa: Allocator, out: *Io.Writer, opts: BenchOptions) !void {
    try out.print("\n=== 2. End-to-End HTTP/2 Benchmarks (AF_UNIX, write_timeout_ms=0, 64KiB frames) ===\n", .{});
    try out.print("{s:<26} {s:>12} {s:>9} {s:>9} {s:>9} {s:>14}\n", .{ "benchmark", "throughput", "p50(us)", "p95(us)", "p99(us)", "shape" });
    try out.print("{s}\n", .{@as([85]u8, @splat('-'))});

    var srv: h2.Server = .{
        .io = io,
        .gpa = gpa,
        .handler = benchHandler,
        .inline_handler = benchInlineHandler,
        .config = benchServerConfig(),
    };

    // 2a. Sequential unary GET (1 conn × 1 stream)
    if (opts.matches("e2e_unary_seq")) {
        const iters = opts.scale(4_000);
        const bc = try BenchConn.open(io, gpa, &srv, benchClientConfig());
        defer bc.close(gpa);

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        for (0..100) |_| try doGetSmall(&bc.client, &arena_state);

        const lats = try gpa.alloc(u64, iters);
        defer gpa.free(lats);

        const t0 = nowNs(io);
        for (0..iters) |i| {
            const r0 = nowNs(io);
            try doGetSmall(&bc.client, &arena_state);
            lats[i] = @intCast(@max(@as(i96, 0), nowNs(io) - r0));
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const rps = @as(f64, @floatFromInt(iters)) / sec;
        const st = LatencyStats.compute(lats);
        try out.print("{s:<26} {d:>8.0} r/s {d:>9.1} {d:>9.1} {d:>9.1} {s:>14}\n", .{ "e2e_unary_seq", rps, st.p50_us, st.p95_us, st.p99_us, "1c x 1s GET" });
        try out.flush();
    }

    // 2b. Single-connection multiplexed GET (1 conn × 32 concurrent streams)
    if (opts.matches("e2e_unary_mux_c32")) {
        const workers: usize = 32;
        const per_worker = opts.scale(500);
        const total_reqs = workers * per_worker;
        const bc = try BenchConn.open(io, gpa, &srv, benchClientConfig());
        defer bc.close(gpa);

        var warmup_arena = std.heap.ArenaAllocator.init(gpa);
        defer warmup_arena.deinit();
        for (0..64) |_| try doGetSmall(&bc.client, &warmup_arena);

        const all_lats = try gpa.alloc(u64, total_reqs);
        defer gpa.free(all_lats);
        var ctxs: [workers]MuxWorkerCtx = undefined;
        var threads: [workers]std.Thread = undefined;

        const t0 = nowNs(io);
        for (0..workers) |w| {
            ctxs[w] = .{
                .io = io,
                .gpa = gpa,
                .client = &bc.client,
                .iters = per_worker,
                .mode = .get_small,
                .payload = "",
                .latencies = all_lats[w * per_worker ..][0..per_worker],
            };
            threads[w] = try std.Thread.spawn(.{}, MuxWorkerCtx.run, .{&ctxs[w]});
        }
        for (&threads) |t| t.join();
        const t1 = nowNs(io);
        for (ctxs) |ctx| if (ctx.err) |e| return e;

        const sec = elapsedSec(t0, t1);
        const rps = @as(f64, @floatFromInt(total_reqs)) / sec;
        const st = LatencyStats.compute(all_lats);
        try out.print("{s:<26} {d:>8.0} r/s {d:>9.1} {d:>9.1} {d:>9.1} {s:>14}\n", .{ "e2e_unary_mux_c32", rps, st.p50_us, st.p95_us, st.p99_us, "1c x 32s GET" });
        try out.flush();
    }

    // 2c. Single-connection multiplexed POST 1 KiB (`openStreamWithBody` + `res.writeVec` + `readBody`)
    if (opts.matches("e2e_post_1k_mux_c32")) {
        const workers: usize = 32;
        const per_worker = opts.scale(400);
        const total_reqs = workers * per_worker;
        const payload: [1024]u8 = @splat('P');

        const bc = try BenchConn.open(io, gpa, &srv, benchClientConfig());
        defer bc.close(gpa);

        var warmup_arena = std.heap.ArenaAllocator.init(gpa);
        defer warmup_arena.deinit();
        for (0..32) |_| try doPostEcho1K(&bc.client, &payload, &warmup_arena);

        const all_lats = try gpa.alloc(u64, total_reqs);
        defer gpa.free(all_lats);
        var ctxs: [workers]MuxWorkerCtx = undefined;
        var threads: [workers]std.Thread = undefined;

        const t0 = nowNs(io);
        for (0..workers) |w| {
            ctxs[w] = .{
                .io = io,
                .gpa = gpa,
                .client = &bc.client,
                .iters = per_worker,
                .mode = .post_1k,
                .payload = &payload,
                .latencies = all_lats[w * per_worker ..][0..per_worker],
            };
            threads[w] = try std.Thread.spawn(.{}, MuxWorkerCtx.run, .{&ctxs[w]});
        }
        for (&threads) |t| t.join();
        const t1 = nowNs(io);
        for (ctxs) |ctx| if (ctx.err) |e| return e;

        const sec = elapsedSec(t0, t1);
        const rps = @as(f64, @floatFromInt(total_reqs)) / sec;
        const st = LatencyStats.compute(all_lats);
        try out.print("{s:<26} {d:>8.0} r/s {d:>9.1} {d:>9.1} {d:>9.1} {s:>14}\n", .{ "e2e_post_1k_mux_c32", rps, st.p50_us, st.p95_us, st.p99_us, "1c x 32s 1KiB" });
        try out.flush();
    }

    // 2d. Multi-connection scaling (4 connections × 16 concurrent streams = 64 workers)
    if (opts.matches("e2e_multiconn_4x16")) {
        const conns_n: usize = 4;
        const workers_per_conn: usize = 16;
        const total_workers = conns_n * workers_per_conn;
        const per_worker = opts.scale(500);
        const total_reqs = total_workers * per_worker;

        var bcs: [conns_n]*BenchConn = undefined;
        var opened: usize = 0;
        defer for (bcs[0..opened]) |bc| bc.close(gpa);
        for (0..conns_n) |i| {
            bcs[i] = try BenchConn.open(io, gpa, &srv, benchClientConfig());
            opened += 1;
        }

        var warmup_arena = std.heap.ArenaAllocator.init(gpa);
        defer warmup_arena.deinit();
        for (bcs) |bc| {
            for (0..16) |_| try doGetSmall(&bc.client, &warmup_arena);
        }

        const all_lats = try gpa.alloc(u64, total_reqs);
        defer gpa.free(all_lats);
        var ctxs: [total_workers]MuxWorkerCtx = undefined;
        var threads: [total_workers]std.Thread = undefined;

        const t0 = nowNs(io);
        for (0..total_workers) |w| {
            ctxs[w] = .{
                .io = io,
                .gpa = gpa,
                .client = &bcs[w % conns_n].client,
                .iters = per_worker,
                .mode = .get_small,
                .payload = "",
                .latencies = all_lats[w * per_worker ..][0..per_worker],
            };
            threads[w] = try std.Thread.spawn(.{}, MuxWorkerCtx.run, .{&ctxs[w]});
        }
        for (&threads) |t| t.join();
        const t1 = nowNs(io);
        for (ctxs) |ctx| if (ctx.err) |e| return e;

        const sec = elapsedSec(t0, t1);
        const rps = @as(f64, @floatFromInt(total_reqs)) / sec;
        const st = LatencyStats.compute(all_lats);
        try out.print("{s:<26} {d:>8.0} r/s {d:>9.1} {d:>9.1} {d:>9.1} {s:>14}\n", .{ "e2e_multiconn_4x16", rps, st.p50_us, st.p95_us, st.p99_us, "4c x 16s GET" });
        try out.flush();
    }

    // 2e. Streaming download throughput (64 MiB server -> client)
    if (opts.matches("e2e_stream_download")) {
        const total_bytes = opts.scale(stream_dl_bytes);
        const bc = try BenchConn.open(io, gpa, &srv, benchClientConfig());
        defer bc.close(gpa);

        var len_buf: [32]u8 = undefined;
        const len_str = std.fmt.bufPrint(&len_buf, "{d}", .{total_bytes}) catch unreachable;
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();

        const t0 = nowNs(io);
        const s = try bc.client.openStream(.{
            .method = "GET",
            .path = "/download",
            .authority = "cdn.example.com",
            .headers = &.{.{ .name = "x-bytes", .value = len_str }},
        }, true);
        defer s.close();

        const ev = try s.readEvent(arena_state.allocator());
        if (ev != .headers) return error.UnexpectedEvent;
        var sink: [64 * 1024]u8 = undefined;
        var got: usize = 0;
        while (true) {
            const n = try s.readBody(&sink);
            if (n == 0) break;
            got += n;
        }
        const t1 = nowNs(io);
        if (got != total_bytes) return error.LengthMismatch;
        const sec = elapsedSec(t0, t1);
        const mib = @as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0);
        try out.print("{s:<26} {d:>6.1} MiB/s {s:>9} {s:>9} {s:>9} {d:>8.0} MiB DL\n", .{ "e2e_stream_download", mib / sec, "-", "-", "-", mib });
        try out.flush();
    }

    // 2f. Streaming upload throughput (32 MiB client -> server)
    if (opts.matches("e2e_stream_upload")) {
        const total_bytes = opts.scale(stream_ul_bytes);
        const bc = try BenchConn.open(io, gpa, &srv, benchClientConfig());
        defer bc.close(gpa);

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const chunk: [64 * 1024]u8 = @splat('U');

        const t0 = nowNs(io);
        const s = try bc.client.openStream(.{
            .method = "POST",
            .path = "/upload",
            .authority = "cdn.example.com",
        }, false);
        defer s.close();

        var rem = total_bytes;
        while (rem > 0) {
            const take = @min(rem, chunk.len);
            rem -= take;
            try s.send(chunk[0..take], rem == 0);
        }
        const ev = try s.readEvent(arena_state.allocator());
        if (ev != .headers) return error.UnexpectedEvent;
        var resp: [64]u8 = undefined;
        while (true) {
            const n = try s.readBody(&resp);
            if (n == 0) break;
        }
        const t1 = nowNs(io);
        const sec = elapsedSec(t0, t1);
        const mib = @as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0);
        try out.print("{s:<26} {d:>6.1} MiB/s {s:>9} {s:>9} {s:>9} {d:>8.0} MiB UL\n", .{ "e2e_stream_upload", mib / sec, "-", "-", "-", mib });
        try out.flush();
    }
}

// ============================================================================
// Section 3: Server-Side Idle Per-Connection Heap Footprint
// ============================================================================

fn measureServerFootprint(io: Io, base_gpa: Allocator, pool_cap: u16, conn_count: usize) !struct { live_kib: f64, peak_kib: f64 } {
    var srv_counter: CountingAllocator = .{ .child = base_gpa };
    var srv: h2.Server = .{
        .io = io,
        .gpa = srv_counter.allocator(),
        .handler = benchHandler,
        .inline_handler = benchInlineHandler,
        .config = .{
            .head_timeout_ms = 0,
            .write_timeout_ms = 0,
            .idle_timeout_ms = 60_000,
            .max_frame_size = 16 * 1024,
            .stream_pool_cap = pool_cap,
        },
    };

    const conns = try base_gpa.alloc(*BenchConn, conn_count);
    defer base_gpa.free(conns);
    var opened: usize = 0;
    defer {
        srv.requestStop();
        for (conns[0..opened]) |bc| bc.close(base_gpa);
    }

    const ccfg: h2.ClientConfig = .{
        .write_timeout_ms = 0,
        .frame_read_timeout_ms = 0,
        .max_frame_size = 16 * 1024,
        .stream_pool_cap = 0,
    };
    var arena_state = std.heap.ArenaAllocator.init(base_gpa);
    defer arena_state.deinit();

    for (0..conn_count) |i| {
        conns[i] = try BenchConn.open(io, base_gpa, &srv, ccfg);
        opened += 1;
        // Exercise 4 sequential requests per connection to warm HPACK tables & stream pool.
        for (0..4) |_| try doGetSmall(&conns[i].client, &arena_state);
    }
    // Wait briefly so all server worker tasks settle to idle (`activeStreams() == 0`).
    var spins: usize = 0;
    while (srv.activeStreams() > 0 and spins < 200) : (spins += 1) {
        Io.sleep(io, .{ .nanoseconds = 1 * std.time.ns_per_ms }, .awake) catch {};
    }

    const live_per_conn = @as(f64, @floatFromInt(srv_counter.live_bytes.load(.acquire))) / @as(f64, @floatFromInt(conn_count)) / 1024.0;
    const peak_per_conn = @as(f64, @floatFromInt(srv_counter.peak_bytes.load(.acquire))) / @as(f64, @floatFromInt(conn_count)) / 1024.0;
    return .{ .live_kib = live_per_conn, .peak_kib = peak_per_conn };
}

fn runMemoryBenchmarks(io: Io, gpa: Allocator, out: *Io.Writer, opts: BenchOptions) !void {
    if (!opts.matches("mem_per_conn_footprint")) return;
    const conn_count = opts.scale(64);
    try out.print("\n=== 3. Server Heap Footprint ({d} warmed idle connections) ===\n", .{conn_count});
    try out.print("{s:<32} {s:>14} {s:>14}\n", .{ "profile", "idle KiB/conn", "peak KiB/conn" });
    try out.print("{s}\n", .{@as([64]u8, @splat('-'))});

    const p4 = try measureServerFootprint(io, gpa, 4, conn_count);
    try out.print("{s:<32} {d:>14.2} {d:>14.2}\n", .{ "stream_pool_cap=4 (default)", p4.live_kib, p4.peak_kib });

    const p0 = try measureServerFootprint(io, gpa, 0, conn_count);
    try out.print("{s:<32} {d:>14.2} {d:>14.2}\n", .{ "stream_pool_cap=0 (min RAM)", p0.live_kib, p0.peak_kib });
    try out.flush();
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var opts: BenchOptions = .{};
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--quick")) {
            opts.quick = true;
        } else if (std.mem.startsWith(u8, arg, "--filter=")) {
            opts.filter = arg["--filter=".len..];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print("Usage: zig build bench -- [--filter=<substr>] [--quick]\n", .{});
            return;
        }
    }

    var out_buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buf);
    try out.interface.print("zig-http2 benchmark suite (optimize={s}, quick={})\n", .{ @tagName(@import("builtin").mode), opts.quick });
    try out.interface.flush();

    try runMicrobenchmarks(io, gpa, &out.interface, opts);
    try runEndToEndBenchmarks(io, gpa, &out.interface, opts);
    try runMemoryBenchmarks(io, gpa, &out.interface, opts);
    try out.interface.print("\nDone.\n", .{});
    try out.interface.flush();
}
