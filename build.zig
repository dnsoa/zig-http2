const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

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
    const test_step = b.step("test", "Run unit tests");
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        // 0.17: 测试区的 socketpair/close 走 std.c,须显式声明 libc。
        .link_libc = true,
    });
    const run_tests = b.addRunArtifact(b.addTest(.{ .root_module = test_mod }));
    test_step.dependOn(&run_tests.step);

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
    b.getInstallStep().dependOn(&install_example.step);
    const example_step = b.step("example", "Build and install the example (server + client over a socketpair)");
    example_step.dependOn(&install_example.step);
}
