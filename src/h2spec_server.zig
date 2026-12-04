//! Standalone cleartext HTTP/2 (prior-knowledge h2c) TCP server for RFC 9113 /
//! RFC 7541 conformance testing with `h2spec`.
//!
//! Build:
//!   zig build h2spec-server
//! Run (binds 127.0.0.1:$PORT; default 8080, PORT=0 picks an ephemeral port):
//!   PORT=0 ./zig-out/bin/zig-http2-h2spec-server
//! Or run end-to-end with `scripts/run_h2spec.sh`.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const h2 = @import("zig_http2");

fn h2specHandler(ctx: *h2.Context) anyerror!void {
    if (ctx.body_reader) |br| {
        var scratch: [4096]u8 = undefined;
        while (true) {
            const n = try br.read(&scratch);
            if (n == 0) break;
        }
    }
    try ctx.res.send(200, "text/plain", "hello\n");
}

const FallbackTracker = struct {
    mu: Io.Mutex = .init,
    cond: Io.Condition = .init,
    active: usize = 0,

    fn acquire(self: *FallbackTracker, io: Io) void {
        self.mu.lockUncancelable(io);
        self.active += 1;
        self.mu.unlock(io);
    }

    fn release(self: *FallbackTracker, io: Io) void {
        self.mu.lockUncancelable(io);
        self.active -= 1;
        if (self.active == 0) self.cond.broadcast(io);
        self.mu.unlock(io);
    }

    fn waitAll(self: *FallbackTracker, io: Io) void {
        self.mu.lockUncancelable(io);
        while (self.active > 0) self.cond.waitUncancelable(io, &self.mu);
        self.mu.unlock(io);
    }
};

fn serveStream(srv: *h2.Server, stream: net.Stream) void {
    defer stream.close(srv.io);
    var rbuf: [16 * 1024]u8 = undefined;
    var wbuf: [16 * 1024]u8 = undefined;
    var sr = stream.reader(srv.io, &rbuf);
    var sw = stream.writer(srv.io, &wbuf);
    h2.serveConn(srv, &sr.interface, &sw.interface, "127.0.0.1", "http");
}

fn serveFallbackStream(srv: *h2.Server, stream: net.Stream, tracker: *FallbackTracker) void {
    defer tracker.release(srv.io);
    serveStream(srv, stream);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var port: u16 = 8080;
    if (init.environ_map.get("PORT")) |pstr| {
        port = try std.fmt.parseInt(u16, pstr, 10);
    }

    const bind_addr = try net.IpAddress.parse("127.0.0.1", port);
    var listener = try bind_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer listener.deinit(io);

    const actual_port = listener.socket.address.ip4.port;
    {
        var out_buf: [64]u8 = undefined;
        var out = Io.File.stdout().writer(io, &out_buf);
        try out.interface.print("LISTENING {d}\n", .{actual_port});
        try out.interface.flush();
    }

    var tracker: FallbackTracker = .{};
    var srv: h2.Server = .{
        .io = io,
        .gpa = gpa,
        .handler = h2specHandler,
        .config = .{
            .head_timeout_ms = 5_000,
            .write_timeout_ms = 5_000,
            .idle_timeout_ms = 5_000,
            .max_concurrent_streams = 100,
        },
    };

    var group: Io.Group = .init;
    defer {
        srv.requestStop();
        group.await(io) catch {};
        tracker.waitAll(io);
    }

    while (true) {
        const stream = listener.accept(io) catch |err| switch (err) {
            error.Canceled => break,
            else => continue,
        };
        group.concurrent(io, serveStream, .{ &srv, stream }) catch {
            if (h2.proto.isThreadedIo(io)) {
                tracker.acquire(io);
                if (std.Thread.spawn(.{}, serveFallbackStream, .{ &srv, stream, &tracker })) |th| {
                    th.detach();
                } else |_| {
                    tracker.release(io);
                    stream.close(io);
                }
            } else {
                stream.close(io);
            }
        };
    }
}
