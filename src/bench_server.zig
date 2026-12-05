//! Standalone cleartext HTTP/2 (prior-knowledge h2c) TCP server for external
//! load testing (`h2load`) and head-to-head comparison against `nghttpd` / Go.
//!
//! Build:
//!   zig build bench-server              # ReleaseFast by default
//! Run:
//!   PORT=0 ./zig-out/bin/zig-http2-bench-server
//!   PORT=0 USE_POLL=1 ./zig-out/bin/zig-http2-bench-server  # ReadDeadline non-blocking poll() mode
//! Or run the full head-to-head comparison:
//!   ./scripts/bench_compare.sh

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const h2 = @import("zig_http2");

const small_body = "{\"status\":\"ok\",\"cache\":\"HIT\",\"pop\":\"iad-01\"}";
const body_1k: [1024]u8 = @splat('A');
const body_64k: [64 * 1024]u8 = @splat('B');
const body_1m: [1024 * 1024]u8 = @splat('C');

fn benchInlineHandler(ctx: *h2.Context) anyerror!bool {
    const p = ctx.req.path();
    if (std.mem.eql(u8, p, "/small")) {
        try ctx.res.send(200, "application/json", small_body);
        return true;
    }
    if (std.mem.eql(u8, p, "/1k")) {
        try ctx.res.send(200, "application/octet-stream", &body_1k);
        return true;
    }
    return false;
}

fn benchHandler(ctx: *h2.Context) anyerror!void {
    const p = ctx.req.path();
    if (std.mem.eql(u8, p, "/small")) {
        try ctx.res.send(200, "application/json", small_body);
        return;
    }
    if (std.mem.eql(u8, p, "/1k")) {
        try ctx.res.send(200, "application/octet-stream", &body_1k);
        return;
    }
    if (std.mem.eql(u8, p, "/64k")) {
        try ctx.res.send(200, "application/octet-stream", &body_64k);
        return;
    }
    if (std.mem.eql(u8, p, "/1m")) {
        try ctx.res.send(200, "application/octet-stream", &body_1m);
        return;
    }
    try ctx.res.send(404, "text/plain", "not found\n");
}

fn enableTcpNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    _ = std.c.setsockopt(
        fd,
        std.posix.IPPROTO.TCP,
        std.posix.TCP.NODELAY,
        std.mem.asBytes(&one),
        @sizeOf(c_int),
    );
}

fn setNonBlocking(fd: std.posix.fd_t) void {
    const flags = std.c.fcntl(fd, std.posix.F.GETFL, @as(c_int, 0));
    if (flags >= 0) {
        _ = std.c.fcntl(fd, std.posix.F.SETFL, flags | @as(c_int, @bitCast(std.posix.O{ .NONBLOCK = true })));
    }
}

/// Production-style non-blocking `read(2)` + `poll(2)` transport reader wired
/// into `h2.ReadDeadline` (eliminates per-read `std.Io.Select` task spawning,
/// matching the recommended C TLS / CDN edge deployment model).
const PollReader = struct {
    fd: std.posix.fd_t,
    wake_r: std.posix.fd_t,
    wake_w: std.posix.fd_t,
    timeout_ms: c_int = -1,
    timed_out: bool = false,
    interface: Io.Reader,

    fn init(fd: std.posix.fd_t, buf: []u8) !PollReader {
        var pipe_fds: [2]c_int = .{ -1, -1 };
        if (std.c.pipe(&pipe_fds) != 0) return error.PipeFailed;
        setNonBlocking(fd);
        setNonBlocking(pipe_fds[0]);
        setNonBlocking(pipe_fds[1]);
        return .{
            .fd = fd,
            .wake_r = pipe_fds[0],
            .wake_w = pipe_fds[1],
            .interface = .{
                .vtable = &.{ .stream = streamImpl, .readVec = readVecImpl },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn deinit(self: *PollReader) void {
        if (self.wake_r >= 0) _ = std.c.close(self.wake_r);
        if (self.wake_w >= 0) _ = std.c.close(self.wake_w);
    }

    fn hooks(self: *PollReader) h2.ReadDeadline {
        return .{
            .ctx = self,
            .set_deadline_ns = setDeadlineNs,
            .take_timeout = takeTimeout,
            .wake_read = wakeRead,
        };
    }

    fn setDeadlineNs(ctx: *anyopaque, duration_ns: u64) void {
        const self: *PollReader = @ptrCast(@alignCast(ctx));
        if (duration_ns == 0) {
            self.timeout_ms = -1;
        } else {
            const ms = @max(@as(u64, 1), (duration_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms);
            self.timeout_ms = @intCast(@min(ms, @as(u64, std.math.maxInt(c_int))));
        }
    }

    fn takeTimeout(ctx: *anyopaque) bool {
        const self: *PollReader = @ptrCast(@alignCast(ctx));
        const was = self.timed_out;
        self.timed_out = false;
        return was;
    }

    fn wakeRead(ctx: *anyopaque) void {
        const self: *PollReader = @ptrCast(@alignCast(ctx));
        const b: [1]u8 = .{1};
        _ = std.c.write(self.wake_w, &b, 1);
    }

    fn readInto(self: *PollReader, dst: []u8) Io.Reader.Error!usize {
        while (true) {
            const rc = std.c.read(self.fd, dst.ptr, dst.len);
            if (rc > 0) return @intCast(rc);
            if (rc == 0) return error.EndOfStream;
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            if (err != .AGAIN) return error.ReadFailed;

            var pfds = [_]std.posix.pollfd{
                .{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 },
                .{ .fd = self.wake_r, .events = std.posix.POLL.IN, .revents = 0 },
            };
            const prc = std.c.poll(&pfds, 2, self.timeout_ms);
            if (prc == 0) {
                self.timed_out = true;
                return error.ReadFailed;
            }
            if (prc < 0) {
                if (std.posix.errno(prc) == .INTR) continue;
                return error.ReadFailed;
            }
            if ((pfds[1].revents & std.posix.POLL.IN) != 0) {
                var drain: [64]u8 = undefined;
                while (std.c.read(self.wake_r, &drain, drain.len) > 0) {}
                self.timed_out = true;
                return error.ReadFailed;
            }
        }
    }

    fn streamImpl(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *PollReader = @alignCast(@fieldParentPtr("interface", r));
        const dst = limit.slice(try w.writableSliceGreedy(1));
        const n = self.readInto(dst) catch |err| switch (err) {
            error.EndOfStream => return error.EndOfStream,
            error.ReadFailed => return error.ReadFailed,
        };
        w.advance(n);
        return n;
    }

    fn readVecImpl(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const self: *PollReader = @alignCast(@fieldParentPtr("interface", r));
        if (r.buffer.len > 0) {
            if (r.seek == r.end) {
                r.seek = 0;
                r.end = 0;
            }
            const free = r.buffer[r.end..];
            if (free.len > 0) {
                const n = try self.readInto(free);
                r.end += n;
                return 0;
            }
        }
        if (data.len > 0 and data[0].len > 0) {
            return self.readInto(data[0]);
        }
        return 0;
    }
};

const PollWriter = struct {
    fd: std.posix.fd_t,
    interface: Io.Writer,

    fn init(fd: std.posix.fd_t, buf: []u8) PollWriter {
        return .{
            .fd = fd,
            .interface = .{
                .vtable = &.{ .drain = drainImpl },
                .buffer = buf,
            },
        };
    }

    fn writeVecAllFd(self: *PollWriter, vecs: []std.posix.iovec_const) Io.Writer.Error!void {
        var idx: usize = 0;
        while (idx < vecs.len) {
            if (vecs[idx].len == 0) {
                idx += 1;
                continue;
            }
            const rc = std.c.writev(self.fd, vecs.ptr + idx, @intCast(vecs.len - idx));
            if (rc > 0) {
                var n: usize = @intCast(rc);
                while (n > 0 and idx < vecs.len) {
                    if (n >= vecs[idx].len) {
                        n -= vecs[idx].len;
                        idx += 1;
                    } else {
                        vecs[idx].base += n;
                        vecs[idx].len -= n;
                        n = 0;
                    }
                }
                continue;
            }
            if (rc == 0) return error.WriteFailed;
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                var pfd = [_]std.posix.pollfd{.{ .fd = self.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                _ = std.c.poll(&pfd, 1, 5_000);
                continue;
            }
            return error.WriteFailed;
        }
    }

    fn drainImpl(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *PollWriter = @alignCast(@fieldParentPtr("interface", w));
        var iovs: [32]std.posix.iovec_const = undefined;
        var count: usize = 0;
        if (w.end > 0) {
            iovs[count] = .{ .base = w.buffer.ptr, .len = w.end };
            count += 1;
        }
        var written: usize = 0;
        if (data.len > 0) {
            for (data[0 .. data.len - 1]) |s| {
                if (s.len > 0) {
                    if (count == iovs.len) {
                        try self.writeVecAllFd(iovs[0..count]);
                        w.end = 0;
                        count = 0;
                    }
                    iovs[count] = .{ .base = s.ptr, .len = s.len };
                    count += 1;
                }
                written += s.len;
            }
            const last = data[data.len - 1];
            if (last.len > 0) {
                for (0..splat) |_| {
                    if (count == iovs.len) {
                        try self.writeVecAllFd(iovs[0..count]);
                        w.end = 0;
                        count = 0;
                    }
                    iovs[count] = .{ .base = last.ptr, .len = last.len };
                    count += 1;
                    written += last.len;
                }
            }
        }
        if (count > 0) {
            try self.writeVecAllFd(iovs[0..count]);
            w.end = 0;
        }
        return written;
    }
};

fn serveStream(srv: *h2.Server, stream: net.Stream, use_poll: bool) void {
    defer stream.close(srv.io);
    enableTcpNoDelay(stream.socket.handle);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    if (use_poll) {
        var pr = PollReader.init(stream.socket.handle, &rbuf) catch return;
        defer pr.deinit();
        var pw = PollWriter.init(stream.socket.handle, &wbuf);
        h2.serveConnWithOptions(srv, &pr.interface, &pw.interface, .{
            .client_ip = "127.0.0.1",
            .scheme = "http",
            .read_deadline = pr.hooks(),
            .write_timeout_ms = 0,
        });
    } else {
        var sr = stream.reader(srv.io, &rbuf);
        var sw = stream.writer(srv.io, &wbuf);
        h2.serveConnWithOptions(srv, &sr.interface, &sw.interface, .{
            .client_ip = "127.0.0.1",
            .scheme = "http",
            .write_timeout_ms = 0,
        });
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var port: u16 = 8080;
    if (init.environ_map.get("PORT")) |pstr| {
        port = try std.fmt.parseInt(u16, pstr, 10);
    }
    var max_frame: u32 = 16384;
    if (init.environ_map.get("MAX_FRAME_SIZE")) |mstr| {
        max_frame = try std.fmt.parseInt(u32, mstr, 10);
    }
    const use_poll = if (init.environ_map.get("USE_POLL")) |v| std.mem.eql(u8, v, "1") else false;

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

    var srv: h2.Server = .{
        .io = io,
        .gpa = gpa,
        .handler = benchHandler,
        .inline_handler = benchInlineHandler,
        .config = .{
            .head_timeout_ms = 0,
            .write_timeout_ms = 0,
            .idle_timeout_ms = 30_000,
            .max_concurrent_streams = 100,
            .max_frame_size = max_frame,
            .initial_window_size = 1 << 20,
            .connection_window_size = 8 << 20,
            .stream_pool_cap = 8,
        },
    };

    while (true) {
        const stream = listener.accept(io) catch |err| switch (err) {
            error.Canceled => break,
            else => continue,
        };
        if (std.Thread.spawn(.{ .stack_size = 256 * 1024 }, serveStream, .{ &srv, stream, use_poll })) |th| {
            th.detach();
        } else |_| {
            stream.close(io);
        }
    }
}
