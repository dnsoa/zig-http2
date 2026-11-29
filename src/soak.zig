//! Concurrent chaos soak test exercising `Server` + `Client` over real duplex
//! sockets under `std.testing.allocator` (strict leak detection).
//!
//! Run default fast CI soak:
//!   zig build soak
//! Run deeper soak in ReleaseSafe:
//!   zig build soak -Doptimize=ReleaseSafe -Dsoak-rounds=100

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const build_options = @import("build_options");
const h2 = @import("zig_http2");

const c = struct {
    const socketpair = std.c.socketpair;
    const close = std.c.close;
    const AF_UNIX = std.posix.AF.UNIX;
    const SOCK_STREAM = std.posix.SOCK.STREAM;
};

fn newSocketPair() ![2]std.posix.fd_t {
    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    return .{ fds[0], fds[1] };
}

fn streamFromFd(fd: std.posix.fd_t) Io.net.Stream {
    return .{ .socket = .{
        .handle = fd,
        .address = Io.net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
    } };
}

fn serveFd(srv: *h2.Server, fd: std.posix.fd_t) void {
    defer _ = c.close(fd);
    const s = streamFromFd(fd);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var sr = s.reader(srv.io, &rbuf);
    var sw = s.writer(srv.io, &wbuf);
    h2.serveConn(srv, &sr.interface, &sw.interface, "127.0.0.1", "https");
}

fn soakHandler(ctx: *h2.Context) anyerror!void {
    const p = ctx.req.path();

    if (std.mem.eql(u8, ctx.req.method, "HEAD")) {
        ctx.res.status(200);
        try ctx.res.header("content-type", "application/octet-stream");
        ctx.res.setContentLength(4096);
        try ctx.res.finish();
        return;
    }
    if (std.mem.eql(u8, p, "/204")) {
        try ctx.res.send(204, "text/plain", "");
        return;
    }
    if (std.mem.eql(u8, p, "/304")) {
        ctx.res.status(304);
        try ctx.res.header("etag", "\"v1\"");
        try ctx.res.finish();
        return;
    }
    if (std.mem.eql(u8, p, "/early-401")) {
        try ctx.res.send(401, "text/plain", "denied");
        return;
    }
    if (std.mem.eql(u8, p, "/deadline-grpc")) {
        ctx.setDeadlineIn(10 * std.time.ns_per_ms);
        Io.sleep(ctx.io, .{ .nanoseconds = 25 * std.time.ns_per_ms }, .awake) catch {};
        // Pre-head send() with body fails DeadlineExceeded -> rollback & Trailers-Only recovery.
        ctx.res.send(200, "application/grpc", "late-body") catch |err| {
            if (err == error.DeadlineExceeded) {
                try ctx.res.header("grpc-status", "4");
                try ctx.res.finish();
                return;
            }
            return err;
        };
        return;
    }
    if (std.mem.eql(u8, p, "/echo-trailers")) {
        try ctx.res.setCork(true);
        ctx.res.status(200);
        try ctx.res.header("content-type", "application/octet-stream");
        var total: usize = 0;
        if (ctx.body_reader) |br| {
            var tmp: [2048]u8 = undefined;
            while (true) {
                const n = try br.read(&tmp);
                if (n == 0) break;
                total += n;
                try ctx.res.write(tmp[0..n]);
            }
        }
        const tag = ctx.req.getTrailer("x-req-tag") orelse "none";
        try ctx.res.trailer("x-resp-tag", tag);
        var lbuf: [32]u8 = undefined;
        const lstr = std.fmt.bufPrint(&lbuf, "{d}", .{total}) catch unreachable;
        try ctx.res.trailer("x-bytes", lstr);
        try ctx.res.finish();
        return;
    }

    // Default `/echo`: stream body back with corking + occasional 103 Early Hints.
    if (ctx.req.get("x-early-hints") != null) {
        try ctx.res.sendEarlyHints(&.{.{ .name = "link", .value = "</app.css>; rel=preload" }});
    }
    try ctx.res.setCork(true);
    ctx.res.status(200);
    try ctx.res.header("content-type", "application/octet-stream");
    if (ctx.body_reader) |br| {
        var tmp: [4096]u8 = undefined;
        while (true) {
            const n = try br.read(&tmp);
            if (n == 0) break;
            try ctx.res.write(tmp[0..n]);
        }
    }
    try ctx.res.finish();
}

fn fillPattern(buf: []u8, seed: u64) void {
    var x = seed ^ 0x9e37_79b9_7f4a_7c15;
    for (buf) |*b| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b.* = @truncate(x);
    }
}

fn verifyEcho(client: *h2.Client, gpa: std.mem.Allocator, payload: []const u8, prio: h2.StreamPriority, early_hints: bool) !void {
    var hdrs_buf: [1]h2.Header = .{.{ .name = "x-early-hints", .value = "1" }};
    const hdrs: []const h2.Header = if (early_hints) &hdrs_buf else &.{};
    const st = try client.openStreamWithBody(.{
        .method = "POST",
        .path = "/echo",
        .authority = "soak.local",
        .priority = prio,
        .headers = hdrs,
    }, payload, true);
    defer st.close();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var saw_final_headers = false;
    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(gpa);
    try received.ensureTotalCapacity(gpa, payload.len);

    while (!saw_final_headers) {
        const ev = try st.readEvent(arena_state.allocator());
        switch (ev) {
            .headers => |h| {
                var status: []const u8 = "";
                for (h.headers) |fld| {
                    if (std.mem.eql(u8, fld.name, ":status")) status = fld.value;
                }
                if (std.mem.eql(u8, status, "103")) continue;
                try testing.expectEqualStrings("200", status);
                saw_final_headers = true;
                if (h.end_stream) {
                    try testing.expectEqual(@as(usize, 0), payload.len);
                    return;
                }
            },
            else => return error.UnexpectedEvent,
        }
    }

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try st.readBody(&buf);
        if (n == 0) break;
        try received.appendSlice(gpa, buf[0..n]);
    }
    try testing.expectEqualSlices(u8, payload, received.items);
}

test "soak: multiplexed priority, flow-control, cancel, trailers, HEAD/204/304, and deadline chaos" {
    const fds = try newSocketPair();
    defer _ = c.close(fds[1]);

    var srv: h2.Server = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .handler = soakHandler,
        .config = .{
            .max_concurrent_streams = 16,
            .max_global_streams = 16,
            .initial_window_size = 65535,
            .connection_window_size = 65535,
            .keepalive_time_ms = 40,
            .keepalive_timeout_ms = 500,
            .idle_timeout_ms = 5_000,
            .reset_early_response_streams = true,
            .enable_extensible_priorities = true,
        },
    };
    const srv_th = try std.Thread.spawn(.{}, serveFd, .{ &srv, fds[0] });
    defer {
        srv.requestStop();
        srv_th.join();
    }

    const peer = streamFromFd(fds[1]);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [8192]u8 = undefined;
    var sr = peer.reader(testing.io, &rbuf);
    var sw = peer.writer(testing.io, &wbuf);

    var client: h2.Client = undefined;
    try client.initWithConfig(testing.io, testing.allocator, &sr.interface, &sw.interface, .{
        .initial_window_size = 128 * 1024,
        .connection_window_size = 2 << 20,
        .keepalive_time_ms = 40,
        .keepalive_timeout_ms = 500,
    });
    defer client.deinit();

    try client.waitPeerSettings(2_000);
    try testing.expect(client.peerDisablesRfc7540Priorities());

    const WorkerCtx = struct {
        client: *h2.Client,
        worker_id: u32,
        rounds: usize,
        err: ?anyerror = null,
        fail_round: usize = 0,
        fail_kind: u8 = 0,

        fn run(self: *@This()) void {
            self.runInner() catch |e| {
                const ga = self.client.goAway();
                std.debug.print("[soak worker={d} round={d} kind={d}] error: {t} goaway={any}\n", .{ self.worker_id, self.fail_round, self.fail_kind, e, ga });
                self.err = e;
            };
        }

        fn runInner(self: *@This()) !void {
            var prng = std.Random.DefaultPrng.init(0x50a4_cafe_0000_0000 ^ @as(u64, self.worker_id));
            const rng = prng.random();
            var payload_buf: [96 * 1024]u8 = undefined;
            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();

            for (0..self.rounds) |r| {
                _ = arena_state.reset(.{ .retain_with_limit = 8 * 1024 });
                const kind = rng.intRangeAtMost(u8, 0, 7);
                self.fail_round = r;
                self.fail_kind = kind;
                const prio: h2.StreamPriority = .{
                    .urgency = rng.int(u3),
                    .incremental = rng.boolean(),
                };

                switch (kind) {
                    0, 1 => {
                        // Small/medium/large unary echo crossing multiple flow-control windows.
                        const sizes = [_]usize{ 0, 17, 4096, 16384, 48 * 1024, 96 * 1024 };
                        const sz = sizes[rng.uintLessThan(usize, sizes.len)];
                        const slice = payload_buf[0..sz];
                        fillPattern(slice, (@as(u64, self.worker_id) << 32) ^ @as(u64, r));
                        try verifyEcho(self.client, testing.allocator, slice, prio, kind == 1);
                    },
                    2 => {
                        // Streaming sendVec + dynamic setPriority + request/response trailers.
                        const sz = rng.intRangeAtMost(usize, 1, 24 * 1024);
                        const slice = payload_buf[0..sz];
                        fillPattern(slice, 0x1234 ^ @as(u64, r));
                        const st = try self.client.openStream(.{
                            .method = "POST",
                            .path = "/echo-trailers",
                            .authority = "soak.local",
                            .priority = prio,
                        }, false);
                        defer st.close();

                        const split = sz / 2;
                        const vecs = [_][]const u8{ slice[0..split], slice[split..] };
                        try st.sendVec(&vecs, false);
                        try st.setPriority(.{ .urgency = rng.int(u3), .incremental = rng.boolean() });
                        try st.sendTrailers(&.{.{ .name = "x-req-tag", .value = "soak-tag" }});

                        const ev_h = try st.readEvent(arena_state.allocator());
                        try testing.expect(ev_h == .headers);

                        var got: std.ArrayList(u8) = .empty;
                        defer got.deinit(testing.allocator);
                        var rtmp: [2048]u8 = undefined;
                        while (true) {
                            const n = try st.readBody(&rtmp);
                            if (n == 0) break;
                            try got.appendSlice(testing.allocator, rtmp[0..n]);
                        }
                        try testing.expectEqualSlices(u8, slice, got.items);

                        const ev_t = try st.readEvent(arena_state.allocator());
                        try testing.expect(ev_t == .headers and ev_t.headers.end_stream);
                        var saw_tag = false;
                        for (ev_t.headers.headers) |th| {
                            if (std.mem.eql(u8, th.name, "x-resp-tag") and std.mem.eql(u8, th.value, "soak-tag")) {
                                saw_tag = true;
                            }
                        }
                        try testing.expect(saw_tag);
                    },
                    3 => {
                        // Mid-stream cancellation + immediate close.
                        const st = try self.client.openStream(.{
                            .method = "POST",
                            .path = "/echo",
                            .authority = "soak.local",
                            .priority = prio,
                        }, false);
                        defer st.close();
                        st.send("partial-chunk", false) catch {};
                        if (rng.boolean()) {
                            self.client.cancelStream(st.id) catch {};
                        } else {
                            st.cancel() catch {};
                        }
                    },
                    4 => {
                        // Early 401 response while uploading a body (exercises reset_early_response_streams).
                        const st = try self.client.openStream(.{
                            .method = "POST",
                            .path = "/early-401",
                            .authority = "soak.local",
                        }, false);
                        defer st.close();
                        st.send(payload_buf[0..4096], false) catch {};
                        while (true) {
                            const ev = st.readEvent(arena_state.allocator()) catch break;
                            if (ev == .rst or (ev == .data and ev.data.end_stream) or (ev == .headers and ev.headers.end_stream)) break;
                        }
                    },
                    5 => {
                        // HEAD / 204 / 304 bodyless responses.
                        const sub = rng.intRangeAtMost(u8, 0, 2);
                        const head: h2.RequestHead = switch (sub) {
                            0 => .{ .method = "HEAD", .path = "/head", .authority = "soak.local" },
                            1 => .{ .method = "GET", .path = "/204", .authority = "soak.local" },
                            else => .{ .method = "GET", .path = "/304", .authority = "soak.local" },
                        };
                        const st = try self.client.openStream(head, true);
                        defer st.close();
                        const ev = try st.readEvent(arena_state.allocator());
                        try testing.expect(ev == .headers and ev.headers.end_stream);
                    },
                    6 => {
                        // Pre-head DeadlineExceeded -> gRPC Trailers-Only recovery (R4 + R5).
                        const st = try self.client.openStream(.{
                            .method = "POST",
                            .path = "/deadline-grpc",
                            .authority = "soak.local",
                        }, true);
                        defer st.close();
                        const ev = try st.readEvent(arena_state.allocator());
                        try testing.expect(ev == .headers and ev.headers.end_stream);
                        var saw_grpc = false;
                        for (ev.headers.headers) |fh| {
                            if (std.mem.eql(u8, fh.name, "grpc-status") and std.mem.eql(u8, fh.value, "4")) {
                                saw_grpc = true;
                            }
                            try testing.expect(!std.mem.eql(u8, fh.name, "content-length"));
                        }
                        try testing.expect(saw_grpc);
                    },
                    else => {
                        // Non-blocking `tryOpenStreamWithBody` (handles ConcurrencyLimitReached gracefully).
                        const slice = payload_buf[0..512];
                        fillPattern(slice, 0xabcd ^ @as(u64, r));
                        if (self.client.tryOpenStreamWithBody(.{
                            .method = "POST",
                            .path = "/echo",
                            .authority = "soak.local",
                            .priority = prio,
                        }, slice, true)) |st| {
                            defer st.close();
                            const ev = try st.readEvent(arena_state.allocator());
                            try testing.expect(ev == .headers);
                            var got: [512]u8 = undefined;
                            var pos: usize = 0;
                            while (pos < got.len) {
                                const n = try st.readBody(got[pos..]);
                                if (n == 0) break;
                                pos += n;
                            }
                            try testing.expectEqualSlices(u8, slice, got[0..pos]);
                        } else |err| {
                            if (err != error.ConcurrencyLimitReached) return err;
                        }
                    },
                }
            }
        }
    };

    const num_workers = 8;
    const rounds: usize = build_options.soak_rounds;
    var ctxs: [num_workers]WorkerCtx = undefined;
    var threads: [num_workers]std.Thread = undefined;
    for (0..num_workers) |i| {
        ctxs[i] = .{ .client = &client, .worker_id = @intCast(i), .rounds = rounds };
        threads[i] = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctxs[i]});
    }
    for (0..num_workers) |i| {
        threads[i].join();
    }
    for (ctxs) |ctx| {
        if (ctx.err) |e| return e;
    }

    // Connection and HPACK tables must remain 100% healthy after all chaos.
    try testing.expectEqual(@as(u32, 0), client.activeStreams());
    try testing.expect(client.canOpenStream());
    try verifyEcho(&client, testing.allocator, "post-chaos-healthcheck", .{}, false);

    try client.startDrain();
    try testing.expect(!client.canOpenStream());
    srv.requestStop();
}

test "soak: rapid connection churn racing startDrain, requestStop, cancel, and deinit" {
    const iters: usize = @max(@as(usize, 6), build_options.soak_rounds / 2);
    for (0..iters) |iter| {
        const fds = try newSocketPair();
        var srv: h2.Server = .{
            .io = testing.io,
            .gpa = testing.allocator,
            .handler = soakHandler,
            .config = .{
                .drain_timeout_ms = 200,
                .idle_timeout_ms = 2_000,
                .keepalive_time_ms = 30,
                .keepalive_timeout_ms = 200,
            },
        };
        const srv_th = try std.Thread.spawn(.{}, serveFd, .{ &srv, fds[0] });
        defer {
            srv.requestStop();
            srv_th.join();
            testing.expectEqual(@as(u32, 0), srv.activeStreams()) catch unreachable;
        }
        defer _ = c.close(fds[1]);

        const peer = streamFromFd(fds[1]);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = peer.reader(testing.io, &rbuf);
        var sw = peer.writer(testing.io, &wbuf);

        var client: h2.Client = undefined;
        try client.initWithConfig(testing.io, testing.allocator, &sr.interface, &sw.interface, .{
            .keepalive_time_ms = 30,
            .keepalive_timeout_ms = 200,
        });
        defer client.deinit();

        const ChurnWorker = struct {
            cptr: *h2.Client,
            mode: usize,
            fn run(self: @This()) void {
                var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena_state.deinit();
                const st = self.cptr.openStream(.{
                    .method = "POST",
                    .path = "/echo",
                    .authority = "churn.local",
                }, false) catch return;
                defer st.close();
                st.send("churn-body", self.mode % 2 == 0) catch {};
                if (self.mode % 3 == 0) {
                    st.cancel() catch {};
                    return;
                }
                while (true) {
                    const ev = st.readEvent(arena_state.allocator()) catch break;
                    if (ev == .rst or ev == .goaway or (ev == .data and ev.data.end_stream) or (ev == .headers and ev.headers.end_stream)) break;
                }
            }
        };

        var wths: [4]std.Thread = undefined;
        for (0..wths.len) |w| {
            wths[w] = try std.Thread.spawn(.{}, ChurnWorker.run, .{ChurnWorker{ .cptr = &client, .mode = iter + w }});
        }
        if (iter % 2 == 0) {
            client.startDrain() catch {};
            srv.requestStop();
        } else {
            srv.requestStop();
            client.startDrain() catch {};
        }
        for (&wths) |*wt| wt.join();
    }
}
