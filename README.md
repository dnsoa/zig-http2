# zig-http2

A dependency-free, transport-agnostic HTTP/2 (RFC 9113) and HPACK (RFC 7541) server and client library for Zig `0.17.1`'s `std.Io` model.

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
- **Header Wire & List Caps**: Inbound decoded header lists are bounded by `max_header_list_size` (default `512 KiB`, advertised via `SETTINGS_MAX_HEADER_LIST_SIZE`, `0` disables). Compressed wire header blocks (`HEADERS` + `CONTINUATION`) are independently bounded by `max_header_block_bytes` (default `256 KiB`, CVE-2024-27316 anti-DoS cap; `0` falls back to `256 KiB`) on both `Server.Config` and `Client.Config` (including outbound `Client.openStream*`). Raise both fields together when serving or fetching intentionally large header sets.
- **Strict Timeout Enforcement (`ConcurrencyUnavailable`)**: When a non-zero timeout or keepalive is configured without `ReadDeadline` (or when `write_timeout_ms > 0`), timed read/write paths (`proto.runTimed*`, server `readPreface`/`readIdleHeader`/`readSliceTimedNs`/`readDrainHeader`, and client `waitReadChunkEx`) fail fast with `error.ConcurrencyUnavailable` if `std.Io.Select.concurrent` exhausts concurrency slots instead of silently dropping deadlines and blocking unbounded.
- **Warm Stream Pool**: Both `Server.Config.stream_pool_cap` and `Client.Config.stream_pool_cap` default to **`4`** recycled streams per connection (configurable `0..=16`; `0` disables per-connection retention) to bound idle memory across 100k+ CDN connections. Each cached server stream retains up to `32 KiB` of warm `Arena` capacity plus `max(64 KiB, 2 × max_frame_size)` of `RxRing` capacity once exercised.
- **CDN Edge Deployment Tips**: See [Production Deployment & Configuration](#production-deployment--configuration) below for the mandatory `ReadDeadline` C TLS contract, `Io.Threaded` capacity / `SO_SNDTIMEO` guidance, and recommended production profiles.

## Requirements

- **Zig `0.17.1`** (uses `std.Io`, `@backingInt`, and `std.process.Init`).

## Installation

Fetch the package with `zig fetch`:

```sh
zig fetch --save https://github.com/dnsoa/zig-http2/archive/refs/tags/v0.5.2.tar.gz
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

## Production Deployment & Configuration

### Mandatory `ReadDeadline` Contract (C TLS / External `poll()` Transports)

Readers whose blocking waits live outside `std.Io` task cancellation — such as BoringSSL/OpenSSL C shims backed by non-blocking sockets and `poll()`/`epoll`/`kqueue` — **must** wire `h2.ReadDeadline` on **both** server (`h2.serveConnWithOptions(..., .{ .read_deadline = ... })`) and client (`Client.Config.read_deadline`):

- `set_deadline_ns(ctx, duration_ns)`: arms a relative monotonic read deadline (`duration_ns > 0`, clamped to `>= 1 ms` by `ReadDeadline.setDeadlineNs`) or clears it (`duration_ns == 0`). Invoked solely from the connection reader thread.
- `take_timeout(ctx)`: returns `true` (and clears the latched flag) when the latest `error.ReadFailed` was caused by deadline expiry or a `wake_read` interruption rather than a fatal transport error.
- `wake_read(ctx)` (strongly recommended): thread-safe, non-blocking callback (e.g. `eventfd` / self-pipe write) invoked outside connection locks to unblock an in-flight read immediately. With `wake_read != null` and default `poll_slice_ms = 0`, idle reads sleep directly until the next protocol deadline or `wake_read` with zero periodic wakeups (set `poll_slice_ms = 200` only if shutting down via bare signal-safe `srv.stop.store(true)` without `srv.requestStop()`).

Without `ReadDeadline`, a blocked C `poll()` read **cannot be interrupted** by `Server.requestStop()`, `Client.deinit()`, `head_timeout_ms`, `idle_timeout_ms`, `drain_timeout_ms`, `frame_read_timeout_ms`, or keepalive probes.

### `Io.Threaded` Concurrency Capacity & Write Timeout Backstops

When `read_deadline == null` and any read/keepalive timeout is non-zero — or whenever `write_timeout_ms > 0` — timed I/O uses `std.Io.Select.concurrent` and fails fast with `error.ConcurrencyUnavailable` if concurrency slots are exhausted rather than silently executing an unbounded blocking call.

For production `Io.Threaded` deployments:
- Ensure `Io.Threaded` has sufficient `concurrent_limit` headroom for active connections when running without `ReadDeadline` or with `write_timeout_ms > 0`.
- For high-connection-count services (especially over C TLS shims), prefer wiring `ReadDeadline` (zero `Select` tasks on reads) and delegating outbound write timeouts to socket-level `SO_SNDTIMEO` / TLS writer deadlines with `write_timeout_ms = 0` (zero `Select` tasks on writes).

### Recommended Production Config Profile

Several protective knobs default to disabled (`0` / `false`) to avoid surprising single-connection or embedded callers. Internet-facing servers, reverse proxies, and origin pools should set them explicitly:

```zig
// Recommended Server.Config for internet-facing / CDN edge listeners
const prod_server_cfg: h2.Config = .{
    .head_timeout_ms = 15_000,
    .idle_timeout_ms = 60_000,
    .write_timeout_ms = 30_000,          // or 0 with SO_SNDTIMEO / TLS write deadline
    .drain_timeout_ms = 30_000,          // default 0: bound graceful drain on shutdown
    .max_concurrent_streams = 100,
    .max_global_streams = 100_000,       // default 0: process-wide active stream ceiling
    .max_frame_size = 64 * 1024,
    .max_header_list_size = 64 * 1024,   // default 512 KiB: tighten on public edges
    .max_header_block_bytes = 64 * 1024, // default 256 KiB: raise/lower alongside list cap
    .keepalive_time_ms = 30_000,         // default 0: detect silent/half-open peers
    .keepalive_timeout_ms = 10_000,      // default 0
    .reset_early_response_streams = true, // default false: emit RST_STREAM(NO_ERROR) on unread bodies
    .stream_pool_cap = 4,
};

// Recommended Client.Config for shared origin connection pools
const prod_client_cfg: h2.ClientConfig = .{
    .connection_window_size = 8 << 20,
    .initial_window_size = 512 << 10,
    .max_frame_size = 64 * 1024,
    .write_timeout_ms = 30_000,          // or 0 with SO_SNDTIMEO / TLS write deadline
    .frame_read_timeout_ms = 30_000,
    .read_deadline = tls_read_deadline,  // mandatory for C TLS / poll() shims
    .keepalive_time_ms = 30_000,         // default 0: detect half-open origin links
    .keepalive_timeout_ms = 10_000,      // default 0
    .max_header_list_size = 512 * 1024,
    .max_header_block_bytes = 256 * 1024, // raise alongside max_header_list_size if needed
    .stream_pool_cap = 4,
};
```

For multi-connection client origin pools, rotate connections proactively using lock-free lifecycle probes:

```zig
// Pick a healthy pooled connection or open a fresh one:
if (!client.canOpenStream() or client.isDraining() or client.isDead()) {
    if (client.goAway()) |ga| {
        // Peer initiated drain; streams with id > ga.last_stream_id were unprocessed
        // and surfaced as `Event.goaway` (safe to retry on a new connection).
        _ = ga;
    }
    // Dial a replacement connection; retire the old one once `client.activeStreams() == 0`.
}

// Initiate proactive client-side rotation (e.g. before TLS cert expiry or max conn age):
client.startDrain() catch {}; // sends GOAWAY(NO_ERROR), lets in-flight streams finish
```

## Building & Testing

```sh
# Full CI / Release verification gate (Debug verify + ReleaseSafe verify + deep ReleaseSafe soak + h2spec)
./scripts/release_verify.sh

# One-shot automated verification (unit/integration tests + fuzz corpus + chaos soak + example smoke run)
zig build verify
zig build verify -Doptimize=ReleaseSafe

# Individual verification suites
zig build test
zig build fuzz                                      # deterministic fuzz corpus replay
zig build fuzz --fuzz                               # continuous coverage-guided fuzzing
zig build soak -Doptimize=ReleaseSafe -Dsoak-rounds=100  # deeper concurrent chaos soak test

# RFC 9113 / 7541 protocol conformance via h2spec (uses h2spec, go run, or docker)
./scripts/run_h2spec.sh

# Build and run the benchmark suite (ReleaseFast by default; supports --filter=<name> and --quick)
zig build bench
zig build bench -- --filter=hpack
./scripts/bench_compare.sh          # head-to-head vs nghttp2 (nghttpd/libnghttp2) & Go net/http via h2load

# Build and run the end-to-end example (server + client over AF_UNIX socketpair)
zig build example
./zig-out/bin/zig-http2-example
```

### Release Verification / CI Gate

Every release or protocol change should pass the full gate (`./scripts/release_verify.sh`):
1. `zig fmt --check src/ build.zig`.
2. `zig build verify` (Debug unit/integration tests, fuzz corpus replay, chaos soak, and example smoke test).
3. `zig build verify -Doptimize=ReleaseSafe` (same suite with ReleaseSafe runtime safety checks).
4. `zig build soak -Doptimize=ReleaseSafe -Dsoak-rounds=100` (deeper multi-threaded chaos soak).
5. `./scripts/run_h2spec.sh` (RFC 9113 / 7541 `h2spec` conformance suite: 143/146 expected passing; the remaining 3 RFC 7540 cases — `http2/5.3.1` #1/#2 for deprecated RFC 7540 priorities under `SETTINGS_NO_RFC7540_PRIORITIES=1`, and `http2/5.1` #12 for closed-stream `RST_STREAM(STREAM_CLOSED)` — are intentional RFC 9113 / repo-contract differences validated automatically by `release_verify.sh`).

## License

[MIT](LICENSE)
