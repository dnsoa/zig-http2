//! Coverage-guided fuzzing targets (`std.testing.fuzz` / `std.testing.Smith`)
//! covering HPACK differential decoding, stateful HPACK round-trips, `proto`
//! parsers + `RxRing`, and hostile wire framing against both `Server` and `Client`.
//!
//! Run corpus replay (fast, deterministic):
//!   zig build fuzz
//! Run continuous coverage-guided fuzzing:
//!   zig build fuzz --fuzz

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const h2 = @import("zig_http2");
const proto = h2.proto;
const hpack = h2.hpack;

test "fuzz: HPACK Decoder.decode vs decodeDiscard differential and multi-block dynamic table" {
    const Ctx = struct {
        fn run(_: @This(), smith: *testing.Smith) !void {
            const max_table: usize = smith.valueRangeAtMost(u16, 0, 4096);
            const max_list: usize = smith.valueRangeAtMost(u16, 0, 8192);

            var dec_full = hpack.Decoder.init(testing.allocator, max_table);
            defer dec_full.deinit();
            dec_full.max_list_size = max_list;

            var dec_disc = hpack.Decoder.init(testing.allocator, max_table);
            defer dec_disc.deinit();
            dec_disc.max_list_size = max_list;

            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();

            var buf: [512]u8 = undefined;
            var blocks: usize = 0;
            while (blocks < 8 and !smith.eos()) : (blocks += 1) {
                const n = smith.slice(&buf);
                const blk = buf[0..n];
                _ = arena_state.reset(.retain_capacity);

                const full_res = dec_full.decode(arena_state.allocator(), blk);
                const disc_res = dec_disc.decodeDiscard(blk);

                if (full_res) |_| {
                    try disc_res;
                    try testing.expectEqual(dec_full.dyn.len(), dec_disc.dyn.len());
                    try testing.expectEqual(dec_full.dyn.current_size, dec_disc.dyn.current_size);
                    try testing.expectEqual(dec_full.dyn.max_size, dec_disc.dyn.max_size);
                    try testing.expect(dec_full.dyn.current_size <= dec_full.dyn.max_size);
                } else |full_err| {
                    if (disc_res) |_| {
                        return error.DifferentialMismatch;
                    } else |disc_err| {
                        // `decode` and `decodeDiscard` must agree on the exact HPACK error variant.
                        try testing.expectEqual(full_err, disc_err);
                    }
                    // HPACK decode errors are connection-fatal per RFC 9113 §4.3.
                    break;
                }
            }
        }
    };
    try testing.fuzz(Ctx{}, Ctx.run, .{
        .corpus = &.{
            // Valid indexed + literal incremental indexing + TSU(0)
            "\x00\x10\x00\x10\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
            // TSU shrink to 0 then restore
            "\x00\x04\x00\x04\x20\x3f\xe1\x1f\x82",
            // Oversized / malformed / truncated inputs
            "\x00\x01\x00\x01\x40\x05x-big\x7f\xff\xff\xff\xff",
            "\x00\x04\x00\x01\x00\x01a\x85\xff\xff\xff\xff\xff",
        },
    });
}

test "fuzz: HPACK EncoderContext stateful round-trip, TSU ordering, and InvalidHeader non-mutation" {
    const Op = enum(u2) { peer_settings, response, request, trailers };
    const sample_names = [_][]const u8{
        "content-type",
        "Content-Type",
        "x-custom",
        "authorization",
        "cookie",
        "set-cookie",
        "connection",
        "keep-alive",
        "te",
        "content-length",
        "etag",
        ":bad-pseudo",
        "bad name",
        "",
    };
    const sample_vals = [_][]const u8{
        "text/plain",
        "application/grpc",
        "trailers",
        "gzip",
        "secret-token-12345",
        "a=1; b=2",
        "123",
        "",
        " leading-space",
        "bad\r\nval",
        "has\x00nul",
    };
    const sample_methods = [_][]const u8{ "GET", "POST", "HEAD", "OPTIONS", "CONNECT", "BAD METHOD", "" };
    const sample_schemes = [_][]const u8{ "https", "http", "ws", "1bad", "" };
    const sample_paths = [_][]const u8{ "/", "/index.html", "/api/v1?x=1", "*", "noslash", "/bad\r\n", "" };
    const sample_auths = [_][]const u8{ "example.com", "example.com:443", "[::1]:8080", "", "bad@host", "bad/host" };

    const Ctx = struct {
        fn pickHeaders(smith: *testing.Smith, storage: *[6]hpack.Header) []const hpack.Header {
            const count: usize = smith.valueRangeAtMost(u8, 0, storage.len);
            for (0..count) |i| {
                storage[i] = .{
                    .name = sample_names[smith.index(sample_names.len)],
                    .value = sample_vals[smith.index(sample_vals.len)],
                };
            }
            return storage[0..count];
        }

        fn run(_: @This(), smith: *testing.Smith) !void {
            const local_max: usize = smith.valueRangeAtMost(u16, 0, 2048);
            var enc = hpack.EncoderContext.initWithMaxSize(local_max);
            defer enc.deinit(testing.allocator);

            var dec = hpack.Decoder.init(testing.allocator, 4096);
            defer dec.deinit();

            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(testing.allocator);
            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();

            var steps: usize = 0;
            while (steps < 16 and !smith.eos()) : (steps += 1) {
                const op = smith.value(Op);
                out.clearRetainingCapacity();
                _ = arena_state.reset(.retain_capacity);

                switch (op) {
                    .peer_settings => {
                        const a: u32 = smith.valueRangeAtMost(u16, 0, 4096);
                        const b: u32 = smith.valueRangeAtMost(u16, 0, 4096);
                        const min_s = @min(a, b);
                        const reduced = b < a;
                        enc.notePeerHeaderTableSizeEx(min_s, b, reduced);
                        dec.max_table_size = b;
                    },
                    .response => {
                        var hbuf: [6]hpack.Header = undefined;
                        const hs = pickHeaders(smith, &hbuf);
                        const status: u16 = smith.valueRangeAtMost(u16, 0, 650);
                        const forbid_cl = smith.value(bool);
                        const auto_cl: ?u64 = if (smith.value(bool)) smith.valueRangeAtMost(u16, 0, 4096) else null;

                        const prev_len = enc.dyn.len();
                        const prev_size = enc.dyn.current_size;
                        const prev_pmin = enc.pending_min_size;
                        const prev_ptgt = enc.pending_target_size;

                        if (enc.encodeResponseEx(testing.allocator, &out, status, hs, auto_cl, forbid_cl)) |_| {
                            const decoded = try dec.decode(arena_state.allocator(), out.items);
                            try testing.expect(decoded.len >= 1);
                            try testing.expectEqualStrings(":status", decoded[0].name);
                            try testing.expectEqual(enc.dyn.len(), dec.dyn.len());
                            try testing.expectEqual(enc.dyn.current_size, dec.dyn.current_size);
                            for (decoded[1..]) |h| {
                                try testing.expect(proto.isValidFieldName(h.name));
                                try testing.expect(proto.isValidFieldValue(h.value));
                                try testing.expect(!proto.isConnectionSpecificHeader(h.name));
                                try testing.expect(!std.mem.eql(u8, h.name, "te"));
                                if (forbid_cl or status < 200 or status == 204) {
                                    try testing.expect(!std.mem.eql(u8, h.name, "content-length"));
                                }
                            }
                        } else |err| {
                            try testing.expectEqual(hpack.Error.InvalidHeader, err);
                            try testing.expectEqual(prev_len, enc.dyn.len());
                            try testing.expectEqual(prev_size, enc.dyn.current_size);
                            try testing.expectEqual(prev_pmin, enc.pending_min_size);
                            try testing.expectEqual(prev_ptgt, enc.pending_target_size);
                        }
                    },
                    .request => {
                        var hbuf: [6]hpack.Header = undefined;
                        const hs = pickHeaders(smith, &hbuf);
                        const method = sample_methods[smith.index(sample_methods.len)];
                        const scheme = sample_schemes[smith.index(sample_schemes.len)];
                        const path = sample_paths[smith.index(sample_paths.len)];
                        const auth = sample_auths[smith.index(sample_auths.len)];

                        const prev_len = enc.dyn.len();
                        const prev_size = enc.dyn.current_size;
                        const prev_pmin = enc.pending_min_size;
                        const prev_ptgt = enc.pending_target_size;

                        if (enc.encodeRequestEx(testing.allocator, &out, method, scheme, path, auth, null, hs)) |_| {
                            const decoded = try dec.decode(arena_state.allocator(), out.items);
                            try testing.expect(decoded.len >= 1);
                            try testing.expectEqual(enc.dyn.len(), dec.dyn.len());
                            try testing.expectEqual(enc.dyn.current_size, dec.dyn.current_size);
                            for (decoded) |h| {
                                try testing.expect(proto.isValidFieldValue(h.value));
                                if (h.name[0] != ':') {
                                    try testing.expect(proto.isValidFieldName(h.name));
                                    try testing.expect(!proto.isConnectionSpecificHeader(h.name));
                                }
                            }
                        } else |err| {
                            try testing.expectEqual(hpack.Error.InvalidHeader, err);
                            try testing.expectEqual(prev_len, enc.dyn.len());
                            try testing.expectEqual(prev_size, enc.dyn.current_size);
                            try testing.expectEqual(prev_pmin, enc.pending_min_size);
                            try testing.expectEqual(prev_ptgt, enc.pending_target_size);
                        }
                    },
                    .trailers => {
                        var hbuf: [6]hpack.Header = undefined;
                        const hs = pickHeaders(smith, &hbuf);

                        const prev_len = enc.dyn.len();
                        const prev_size = enc.dyn.current_size;
                        const prev_pmin = enc.pending_min_size;
                        const prev_ptgt = enc.pending_target_size;

                        if (enc.encodeTrailers(testing.allocator, &out, hs)) |_| {
                            const decoded = try dec.decode(arena_state.allocator(), out.items);
                            try testing.expectEqual(enc.dyn.len(), dec.dyn.len());
                            try testing.expectEqual(enc.dyn.current_size, dec.dyn.current_size);
                            for (decoded) |h| {
                                try testing.expect(proto.isValidFieldName(h.name));
                                try testing.expect(proto.isValidFieldValue(h.value));
                                try testing.expect(!proto.isConnectionSpecificHeader(h.name));
                                try testing.expect(!std.mem.eql(u8, h.name, "te"));
                            }
                        } else |err| {
                            try testing.expectEqual(hpack.Error.InvalidHeader, err);
                            try testing.expectEqual(prev_len, enc.dyn.len());
                            try testing.expectEqual(prev_size, enc.dyn.current_size);
                            try testing.expectEqual(prev_pmin, enc.pending_min_size);
                            try testing.expectEqual(prev_ptgt, enc.pending_target_size);
                        }
                    },
                }
            }
        }
    };
    try testing.fuzz(Ctx{}, Ctx.run, .{
        .corpus = &.{
            "\x00\x04\x01\x02\x03\x00\x01\x02\x03\x00\x04\x05\x06\x07",
            "\x00\x00\x00\x00\x01\x00\xc8\x00\x00\x02\x00\x00\x01\x01",
        },
    });
}

test "fuzz: proto parsers, authority/field validators, and RxRing differential" {
    const Ctx = struct {
        fn run(_: @This(), smith: *testing.Smith) !void {
            var buf: [256]u8 = undefined;
            const n = smith.slice(&buf);
            const s = buf[0..n];

            // Priority SF parser round-trip invariant.
            const prio = proto.parsePriorityField(s);
            var fbuf: [16]u8 = undefined;
            const formatted = proto.formatPriorityField(prio, &fbuf);
            const reparsed = proto.tryParsePriorityField(formatted) orelse return error.PriorityRoundTripFailed;
            try testing.expectEqual(prio, reparsed);

            // Authority invariants: valid CONNECT authority must always be a valid authority.
            const valid_auth = proto.isValidAuthority(s);
            const valid_conn_auth = proto.isValidConnectAuthority(s);
            if (valid_conn_auth) try testing.expect(valid_auth);

            // Field / token / scheme / CL validators never panic on arbitrary bytes.
            _ = proto.isValidFieldName(s);
            _ = proto.isValidOutboundHeaderName(s);
            _ = proto.isValidFieldValue(s);
            _ = proto.isValidToken(s);
            _ = proto.isValidScheme(s);
            _ = proto.parseContentLength(s);

            if (s.len >= 9) {
                const fh = proto.parseHeader(s[0..9]);
                _ = proto.validateInboundFrame(fh, s[9..]);
            }

            // RxRing differential check against reference ArrayList.
            var ring: proto.RxRing = .{};
            defer ring.deinit(testing.allocator);
            var ref: std.ArrayList(u8) = .empty;
            defer ref.deinit(testing.allocator);
            var ref_head: usize = 0;

            const retain_cap: usize = smith.valueRangeAtMost(u16, 64, 8192);
            var tmp: [512]u8 = undefined;
            var ops: usize = 0;
            while (ops < 24 and !smith.eos()) : (ops += 1) {
                if (smith.value(bool)) {
                    const m = smith.slice(&tmp);
                    try ring.appendSlice(testing.allocator, tmp[0..m]);
                    try ref.appendSlice(testing.allocator, tmp[0..m]);
                } else {
                    const want = smith.valueRangeAtMost(u16, 0, tmp.len);
                    const got = ring.readWithShrink(tmp[0..want], testing.allocator, retain_cap);
                    const exp = @min(ref.items.len - ref_head, want);
                    try testing.expectEqual(exp, got);
                    try testing.expectEqualSlices(u8, ref.items[ref_head .. ref_head + exp], tmp[0..got]);
                    ref_head += exp;
                }
                try testing.expectEqual(ref.items.len - ref_head, ring.len);
            }
        }
    };
    try testing.fuzz(Ctx{}, Ctx.run, .{
        .corpus = &.{
            "u=0, i",
            "u=-0;foo=\"a;b\", i=?1, ext=(1 2 :YWJj:)",
            "[::ffff:192.0.2.128]:443",
            "[v1.fe80::a+en1]:8080",
            "example.com:65535",
            "\x00\x00\x04\x10\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        },
    });
}

fn fuzzServerHandler(ctx: *h2.Context) anyerror!void {
    _ = ctx.req.get("host");
    if (ctx.body_reader) |br| {
        var total: usize = 0;
        var tmp: [256]u8 = undefined;
        while (total < 4096) {
            const n = br.read(&tmp) catch break;
            if (n == 0) break;
            total += n;
        }
    }
    _ = ctx.trailers();
    if (std.mem.eql(u8, ctx.req.method, "HEAD")) {
        ctx.res.status(200);
        ctx.res.setContentLength(2);
        try ctx.res.finish();
        return;
    }
    try ctx.res.send(200, "text/plain", "ok");
}

test "fuzz: Server.serveConn hostile wire input (no panics, leaks, or stranded streams)" {
    // Use an `Io.Threaded` backed by `page_allocator` outside `testing.fuzz`
    // so `test_runner`'s per-iteration `SafeAllocator` canary swap never collides
    // with `testing.io_instance`'s worker-pool allocations; all `zig-http2`
    // allocations still run through `testing.allocator` with full leak/UAF checking.
    var threaded: Io.Threaded = .init(std.heap.page_allocator, .{});
    defer threaded.deinit();

    const Ctx = struct {
        io: Io,
        fn run(self: @This(), smith: *testing.Smith) !void {
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(testing.allocator);

            // Weight heavily toward valid preface + initial SETTINGS so mutations
            // explore deep stream/HPACK/flow-control/control-frame state machines.
            if (smith.boolWeighted(1, 7)) {
                try wire.appendSlice(testing.allocator, proto.preface);
                if (smith.boolWeighted(1, 5)) {
                    var shdr: [9]u8 = undefined;
                    proto.putHeader(&shdr, 0, .settings, 0, 0);
                    try wire.appendSlice(testing.allocator, &shdr);
                }
            }

            if (smith.value(bool)) {
                // Structured random HTTP/2 frames (capped payload so runs stay fast).
                var pbuf: [256]u8 = undefined;
                var frames: usize = 0;
                while (frames < 16 and !smith.eos()) : (frames += 1) {
                    const ftype: proto.FrameType = @fromBackingInt(smith.valueRangeAtMost(u8, 0, 0x12));
                    const flags = smith.value(u8);
                    const sid: u31 = smith.valueRangeAtMost(u8, 0, 15);
                    const plen = smith.slice(&pbuf);
                    var fh: [9]u8 = undefined;
                    proto.putHeader(&fh, plen, ftype, flags, sid);
                    try wire.appendSlice(testing.allocator, &fh);
                    try wire.appendSlice(testing.allocator, pbuf[0..plen]);
                }
            } else {
                // Pure arbitrary bytes after preface.
                var raw: [512]u8 = undefined;
                const n = smith.slice(&raw);
                try wire.appendSlice(testing.allocator, raw[0..n]);
            }

            var reader = Io.Reader.fixed(wire.items);
            var wbuf: [1024]u8 = undefined;
            var disc = Io.Writer.Discarding.init(&wbuf);

            var srv: h2.Server = .{
                .io = self.io,
                .gpa = testing.allocator,
                .handler = fuzzServerHandler,
                .config = .{
                    .head_timeout_ms = 50,
                    .write_timeout_ms = 50,
                    .idle_timeout_ms = 50,
                    .drain_timeout_ms = 50,
                    .max_concurrent_streams = 8,
                    .max_control_frames_per_window = 32,
                    .max_stream_resets_per_window = 16,
                    .enable_connect_protocol = true,
                    .enable_extensible_priorities = true,
                },
            };
            h2.serveConn(&srv, &reader, &disc.writer, "127.0.0.1", "https");
            try testing.expectEqual(@as(u32, 0), srv.activeStreams());
        }
    };
    try testing.fuzz(Ctx{ .io = threaded.io() }, Ctx.run, .{
        .corpus = &.{
            // Valid GET + DATA + trailers + RST + PRIORITY_UPDATE mix
            "\x01\x01\x01\x01\x05\x01\x05\x82\x86\x84\x41\x01a",
            // Bad preface raw bytes
            "\x00\x00PRI * HTTP/1.1\r\n\r\n",
            // Control frames & malformed frames
            "\x01\x01\x01\x04\x01\x00\x06\x00\x04\x80\x00\x00\x00",
        },
    });
}

test "fuzz: Client hostile origin wire input (no panics, leaks, or teardown hangs)" {
    var threaded: Io.Threaded = .init(std.heap.page_allocator, .{});
    defer threaded.deinit();

    const Ctx = struct {
        io: Io,
        fn run(self: @This(), smith: *testing.Smith) !void {
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(testing.allocator);

            // Seed server initial SETTINGS most of the time so the fuzzer penetrates
            // response HEADERS, DATA, WINDOW_UPDATE, GOAWAY, RST_STREAM, and trailers.
            if (smith.boolWeighted(1, 5)) {
                var shdr: [9]u8 = undefined;
                proto.putHeader(&shdr, 0, .settings, 0, 0);
                try wire.appendSlice(testing.allocator, &shdr);
            }

            if (smith.value(bool)) {
                var pbuf: [256]u8 = undefined;
                var frames: usize = 0;
                while (frames < 16 and !smith.eos()) : (frames += 1) {
                    const ftype: proto.FrameType = @fromBackingInt(smith.valueRangeAtMost(u8, 0, 0x12));
                    const flags = smith.value(u8);
                    const sid: u31 = smith.valueRangeAtMost(u8, 0, 7);
                    const plen = smith.slice(&pbuf);
                    var fh: [9]u8 = undefined;
                    proto.putHeader(&fh, plen, ftype, flags, sid);
                    try wire.appendSlice(testing.allocator, &fh);
                    try wire.appendSlice(testing.allocator, pbuf[0..plen]);
                }
            } else {
                var raw: [512]u8 = undefined;
                const n = smith.slice(&raw);
                try wire.appendSlice(testing.allocator, raw[0..n]);
            }

            var reader = Io.Reader.fixed(wire.items);
            var wbuf: [1024]u8 = undefined;
            var disc = Io.Writer.Discarding.init(&wbuf);

            var client: h2.Client = undefined;
            try client.initWithConfig(self.io, testing.allocator, &reader, &disc.writer, .{
                .write_timeout_ms = 50,
                .max_control_frames_per_window = 32,
                .max_empty_data_frames = 8,
            });
            defer client.deinit();

            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();

            // Optionally open 1 stream and drain events until EOF/error.
            if (client.openStream(.{ .method = "GET", .path = "/", .authority = "example.com" }, true)) |st| {
                defer st.close();
                var evs: usize = 0;
                while (evs < 8) : (evs += 1) {
                    _ = st.readEvent(arena_state.allocator()) catch break;
                }
            } else |_| {}
        }
    };
    try testing.fuzz(Ctx{ .io = threaded.io() }, Ctx.run, .{
        .corpus = &.{
            // Server initial SETTINGS + 200 HEADERS + DATA(END_STREAM)
            "\x01\x01\x01\x05\x01\x01\x88\x00\x01\x01\x02hi",
            // Malformed non-SETTINGS first frame
            "\x00\x01\x06\x00\x00\x0812345678",
        },
    });
}
