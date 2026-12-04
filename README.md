# zig-http2

A dependency-free, transport-agnostic HTTP/2 (RFC 9113) and HPACK (RFC 7541) server and client library for Zig `0.17.0`'s `std.Io` model.

## Features

- **Transport-agnostic**: Runs over any `*std.Io.Reader` / `*std.Io.Writer` pair (TLS-wrapped sockets, TCP, Unix sockets, in-memory pipes).
- **Server & Client**: Full multiplexed HTTP/2 framing over a unified `FrameWriter` & generic 8-bucket RFC 9218 `PriorityScheduler`, stream & connection flow control with `O(1)` per-stream wakeup conditions, response write corking (`res.setCork`) + zero-copy scatter-gather `DATA` framing (`res.writeVec`, `stream.sendVec`), per-connection warm `H2Stream` + `Arena` object pooling, single-slab client `QueuedHeaders`, lock-free client op tracking & origin-pool lifecycle (`tryOpenStream*`, `availableStreams`, `canOpenStream`, `startDrain`), server-wide concurrency caps (`max_global_streams`, `srv.activeStreams()`), active server & client keepalive `PING`s, bidirectional trailers (`ctx.trailers()`, `stream.sendTrailers`), `103 Early Hints` (`res.sendEarlyHints`), and RFC 8441 Extended `CONNECT` (`:protocol` WebSocket over HTTP/2).
- **HPACK (RFC 7541)**: Separate decoder/encoder direction split with connection-stateful outbound dynamic-table compression (`max_encoder_table_size = 4096` cap, CDN-aware selective indexing), configurable inbound decoder dynamic-table cap (`max_decoder_table_size` / `SETTINGS_HEADER_TABLE_SIZE`), zero-allocation contiguous circular dynamic byte pool, zero-copy `.rodata` static-table borrowing, Huffman shorter-of-two encoding, Never-Indexed marking for sensitive headers (`authorization`, `cookie`, `set-cookie`, `proxy-authorization`), outbound header injection guards (`error.InvalidHeader`), and configurable decompression-bomb limits (`max_header_list_size` / `SETTINGS_MAX_HEADER_LIST_SIZE`).
- **Hardened & RFC 9113 compliant**:
  - Strict header/pseudo-header/content-length validation, `Request.getAll` multi-value iteration, `Request.scheme`/`Request.authority` exposure, and `cookie` joining.
  - Shared 11-slot sliding-window anti-flood protection on **both Server and Client** against Rapid Reset (CVE-2023-44487) & `REFUSED_STREAM` overload floods (`max_stream_resets_per_window`), CONTINUATION floods (CVE-2024-27316), control-frame / empty-DATA floods (CVE-2019-9512 / 9515 / 9518), and 1-byte `WINDOW_UPDATE` silly-window amplification.
  - Non-blocking high-priority control-frame piggybacking (`PING`/`SETTINGS` ACKs, `WINDOW_UPDATE`, `RST_STREAM`) and configurable outbound `write_timeout_ms` (anti-slow-read / TCP zero-window DoS).
  - Elastic circular request & response body buffers (`RxRing` retains up to `max(64 KiB, 2 × max_frame_size)` across multi-frame bursts and shrinks larger megabyte-scale bursts back to `gpa` once drained).
  - Per-RPC deadlines (`ctx.setDeadline` / `ctx.setDeadlineIn`), join-tracked fallback worker threads, O(1) leader-elected graceful shutdown (`Server.requestStop()` + `drain_timeout_ms`), and active server/client keepalive `PING`s.

### Defaults & Behavioral Notes

- **Client Connection Window & Timeouts**: `Client.Config.connection_window_size` defaults to **`8 MiB`** paired with `initial_window_size = 512 KiB` (`16:1` ratio so slow-reading streams cannot starve shared origin pools), and `frame_read_timeout_ms` defaults to **`30_000`** ms to bound mid-frame / `CONTINUATION` stalls and slow-trickle `DATA` frames even when `keepalive_time_ms == 0`.
- **Client Outbound RFC 9218 Scheduling**: `Stream.send`, `Stream.sendVec`, and body-carrying `openStreamWithBody` share the 8-bucket `PriorityScheduler`. Streams at the same `urgency` with `incremental = false` (RFC 9218 default) are served FIFO when contended; set `.priority = .{ .urgency = ..., .incremental = true }` for round-robin interleaving.
- **Outbound Header Validation**: `Response.header`, `Response.trailer`, `Client.openStream*`, and stateful `hpack.EncoderContext` pre-validate header names, values, `:path`, and `:authority`, returning `error.InvalidHeader` locally without mutating connection HPACK tables.
- **Warm Stream Pool**: Both `Server.Config.stream_pool_cap` and `Client.Config.stream_pool_cap` default to **`4`** recycled streams per connection (configurable `0..=16`; `0` disables per-connection retention) to bound idle memory across 100k+ CDN connections. Each cached server stream retains up to `32 KiB` of warm `Arena` capacity plus `max(64 KiB, 2 × max_frame_size)` of `RxRing` capacity once exercised.
- **CDN Edge Deployment Tips**: When wrapping non-blocking C TLS shims (BoringSSL/OpenSSL), supply `ReadDeadline` with `wake_read != null` and default `poll_slice_ms = 0` (zero periodic `poll()` wakeups on idle connections; shut down via `srv.requestStop()`), delegate outbound write timeouts to the transport with `write_timeout_ms = 0` (eliminating per-frame `std.Io.Select` task spawning), and lower `max_header_list_size` to `32–64 KiB` on public edge listeners.

## Requirements

- **Zig `0.17.0`** (uses `std.Io`, `@backingInt`, and `std.process.Init`).

## Installation

Fetch the package with `zig fetch`:

```sh
zig fetch --save https://github.com/dnsoa/zig-http2/archive/refs/tags/v0.4.0.tar.gz
```

Then wire the `zig_http2` module in your `build.zig`:

```zig
const h2_dep = b.dependency("zig_http2", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("zig_http2", h2_dep.module("zig_http2"));
```

## Quick Start

### Server

```zig
const h2 = @import("zig_http2");

fn handler(ctx: *h2.Context) anyerror!void {
    try ctx.res.send(200, "text/plain", "hello");
}

var srv: h2.Server = .{
    .io = io,
    .gpa = gpa,
    .handler = handler,
    .config = .{
        .max_frame_size = 64 * 1024,
        .max_header_list_size = 64 * 1024,
        .enable_connect_protocol = true, // RFC 8441 WebSocket over H2
        .enable_extensible_priorities = true, // RFC 9218 u=0..7, i scheduler
    },
};

// Call per accepted connection (e.g. after TLS ALPN negotiates "h2"):
h2.serveConn(&srv, &reader, &writer, client_ip, "https");

// Or supply per-connection context (`ctx.conn_userdata`), transport-managed
// read deadlines (`h2.ReadDeadline` for C TLS shims such as BoringSSL/OpenSSL
// using non-blocking `poll()` outside `std.Io` cancellation), and an optional
// per-connection `write_timeout_ms` override:
h2.serveConnWithOptions(&srv, &reader, &writer, .{
    .client_ip = client_ip,
    .scheme = "https",
    .conn_userdata = per_conn_ctx,
    .read_deadline = read_deadline_hooks,
    .write_timeout_ms = 0, // delegate write timeout to TLS writer
});

// For graceful shutdown (wakes idle connections immediately — including
// `ReadDeadline` connections that supply a non-blocking `wake_read`; when
// `wake_read` is null or only signal-safe `srv.stop` is set, wakeup latency is
// bounded by `poll_slice_ms`):
srv.requestStop();
```

> **Transport-managed `ReadDeadline` note**: Because an in-flight C `poll()` cannot be interrupted directly by `std.Io` task cancellation, `serveConnWithOptions` with `read_deadline != null` winds down via `srv.requestStop()`, read deadlines, and `wake_read` (with `io.checkCancel()` checked between transport read slices). With `wake_read != null` and default `poll_slice_ms = 0`, idle reads sleep directly until the next protocol deadline or `wake_read` with zero periodic wakeups (set `poll_slice_ms = 200` only if shutting down via bare signal-safe `srv.stop.store(true)` without `requestStop()`). Positive durations passed to `set_deadline_ns` are clamped to at least `1 ms`.

### Client

```zig
const std = @import("std");
const h2 = @import("zig_http2");

var client: h2.Client = undefined;
try client.initWithConfig(io, gpa, &reader, &writer, .{
    .connection_window_size = 8 << 20,
    .initial_window_size = 512 << 10,
    .max_frame_size = 64 * 1024,
    .write_timeout_ms = 30_000,
    .frame_read_timeout_ms = 30_000,
    .read_deadline = null, // optional h2.ReadDeadline hooks for C TLS poll() shims
    .keepalive_time_ms = 30_000,
    .keepalive_timeout_ms = 10_000,
});
defer client.deinit();

// Use `tryOpenStreamWithBody` in multi-connection origin pools for non-blocking
// spillover (`error.ConcurrencyLimitReached` when `canOpenStream()` is false):
const stream = try client.tryOpenStreamWithBody(.{
    .method = "POST",
    .path = "/echo",
    .authority = "example.com",
    .priority = .{ .urgency = 1, .incremental = true },
}, "hello over h2", true);
defer stream.close();

// Read initial response headers (on a short-lived header arena), then stream
// the response body into a fixed buffer with zero per-frame heap allocations:
const ev = try stream.readEvent(arena);
if (ev == .headers and !ev.headers.end_stream) {
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = try stream.readBody(&buf);
        if (n == 0) break;
        // process buf[0..n]
    }
}
```

> **Note**: Always call `stream.close()` when finished with a `*h2.Stream` so completed streams are reclaimed on long-lived connections. Do not call any `Stream` method (including `stream.close()`) once `client.deinit()` has started — if separate threads hold `*h2.Stream` handles with `defer stream.close()`, cancel them by ID via `client.cancelStream(sid)` (never `stream.cancel()` across threads) and `join()` those threads before calling `client.deinit()`.

## Building & Testing

```sh
# One-shot full verification (unit/integration tests + fuzz corpus + chaos soak + example smoke run)
zig build verify
zig build verify -Doptimize=ReleaseSafe

# Individual verification suites
zig build test
zig build fuzz                       # deterministic fuzz corpus replay
zig build fuzz --fuzz                # continuous coverage-guided fuzzing
zig build soak -Dsoak-rounds=100     # deeper concurrent chaos soak test

# RFC 9113 / 7541 protocol conformance via h2spec (uses h2spec, go run, or docker)
./scripts/run_h2spec.sh

# Build and run the end-to-end example (server + client over AF_UNIX socketpair)
zig build example
./zig-out/bin/zig-http2-example
```

## License

[MIT](LICENSE)
