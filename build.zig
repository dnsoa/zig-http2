const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const soak_rounds = b.option(usize, "soak-rounds", "Number of chaos rounds per worker in `zig build soak` (default: 25)") orelse 25;
    const fuzz_filter = b.option([]const u8, "fuzz-filter", "Optional test filter for `zig build fuzz` (e.g. -Dfuzz-filter=Server)");

    // The public library module. Consumers do
    //   b.dependency("zig_http2", .{}).module("zig_http2")
    // and then `@import("zig_http2")`.
    const mod = b.addModule("zig_http2", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    // ---- `zig build test` ----
    // lib.zig's top-level `test` block pulls in every internal module so all of
    // their `test` blocks run from one runner.
    const test_step = b.step("test", "Run unit and integration tests");
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        // 0.17: 测试区的 socketpair/close 走 std.c,须显式声明 libc。
        .link_libc = true,
    });
    const run_tests = b.addRunArtifact(b.addTest(.{ .root_module = test_mod }));
    test_step.dependOn(&run_tests.step);

    // ---- `zig build fuzz` ----
    // Coverage-guided fuzz targets (`std.testing.fuzz`): runs deterministic
    // corpus replay by default, or continuous fuzzing with `zig build fuzz --fuzz`.
    const fuzz_step = b.step("fuzz", "Run fuzz test corpus (pass --fuzz for coverage-guided fuzzing)");
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    fuzz_mod.addImport("zig_http2", mod);
    const fuzz_test = b.addTest(.{
        .root_module = fuzz_mod,
        .filters = if (fuzz_filter) |f| &.{f} else &.{},
        // LLVM backend emits SanCov PC tables required by `zig build fuzz --fuzz` even in Debug mode.
        .use_llvm = true,
    });
    const run_fuzz = b.addRunArtifact(fuzz_test);
    fuzz_step.dependOn(&run_fuzz.step);

    // ---- `zig build soak` ----
    // Concurrent chaos soak suite over real socketpairs with leak detection.
    const soak_step = b.step("soak", "Run concurrent chaos soak tests");
    const soak_opts = b.addOptions();
    soak_opts.addOption(usize, "soak_rounds", soak_rounds);
    const soak_mod = b.createModule(.{
        .root_source_file = b.path("src/soak.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    soak_mod.addImport("zig_http2", mod);
    soak_mod.addOptions("build_options", soak_opts);
    const run_soak = b.addRunArtifact(b.addTest(.{ .root_module = soak_mod }));
    soak_step.dependOn(&run_soak.step);

    // ---- `zig build example` ----
    // A tiny h2 server + client talking over a plain socketpair (no TLS), to
    // sanity-check the public API end to end.
    const example_mod = b.createModule(.{
        .root_source_file = b.path("src/example.zig"),
        .target = target,
        .optimize = optimize,
        // 0.17: socketpair/close 走 std.c,须显式声明 libc。
        .link_libc = true,
    });
    example_mod.addImport("zig_http2", mod);
    const example_exe = b.addExecutable(.{ .name = "zig-http2-example", .root_module = example_mod });
    const install_example = b.addInstallArtifact(example_exe, .{});
    const example_step = b.step("example", "Build and install the example (server + client over a socketpair)");
    example_step.dependOn(&install_example.step);

    // ---- `zig build bench` ----
    // Micro + end-to-end throughput/latency/memory benchmark suite (defaults to
    // ReleaseFast unless `-Doptimize=...` is explicitly overridden).
    const bench_optimize: std.builtin.OptimizeMode = if (optimize != .debug) optimize else .fast;
    const bench_lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = bench_optimize,
    });
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = bench_optimize,
        .link_libc = true,
    });
    bench_mod.addImport("zig_http2", bench_lib_mod);
    const bench_exe = b.addExecutable(.{ .name = "zig-http2-bench", .root_module = bench_mod });
    const install_bench = b.addInstallArtifact(bench_exe, .{});
    const run_bench = b.addRunArtifact(bench_exe);
    run_bench.step.dependOn(&install_bench.step);
    run_bench.addPassthruArgs();
    const bench_step = b.step("bench", "Build and run the benchmark suite (ReleaseFast by default)");
    bench_step.dependOn(&run_bench.step);

    // ---- `zig build bench-server` ----
    // Standalone h2c TCP server (ReleaseFast by default) for `h2load` comparison
    // against `nghttpd` / Go `net/http` via `scripts/bench_compare.sh`.
    const bench_srv_mod = b.createModule(.{
        .root_source_file = b.path("src/bench_server.zig"),
        .target = target,
        .optimize = bench_optimize,
        .link_libc = true,
    });
    bench_srv_mod.addImport("zig_http2", bench_lib_mod);
    const bench_srv_exe = b.addExecutable(.{ .name = "zig-http2-bench-server", .root_module = bench_srv_mod });
    const install_bench_srv = b.addInstallArtifact(bench_srv_exe, .{});
    const bench_srv_step = b.step("bench-server", "Build and install the ReleaseFast TCP h2c benchmark server");
    bench_srv_step.dependOn(&install_bench_srv.step);

    // ---- `zig build h2spec-server` ----
    // Cleartext TCP prior-knowledge HTTP/2 server for RFC 9113/7541 conformance
    // testing via `scripts/run_h2spec.sh`.
    const h2spec_mod = b.createModule(.{
        .root_source_file = b.path("src/h2spec_server.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    h2spec_mod.addImport("zig_http2", mod);
    const h2spec_exe = b.addExecutable(.{ .name = "zig-http2-h2spec-server", .root_module = h2spec_mod });
    const install_h2spec = b.addInstallArtifact(h2spec_exe, .{});
    const h2spec_step = b.step("h2spec-server", "Build and install the TCP h2spec conformance server");
    h2spec_step.dependOn(&install_h2spec.step);

    // ---- `zig build verify` ----
    // One-shot automated verification gate: unit tests + fuzz corpus + chaos soak + example smoke run.
    const verify_step = b.step("verify", "Run full automated verification (test + fuzz corpus + soak + example)");
    const run_example = b.addRunArtifact(example_exe);
    verify_step.dependOn(&run_tests.step);
    verify_step.dependOn(&run_fuzz.step);
    verify_step.dependOn(&run_soak.step);
    verify_step.dependOn(&run_example.step);
}
