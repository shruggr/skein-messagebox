// skein-messagebox: the hosted BRC-33 / BRC-231 messagebox, a skein app (skein next, event-first). Zig
// 0.16.0, wasm32-wasi, over the SDK (skein-sdk: `cbor`, `sk`, `app`, `check`, `dagjson`) — a path
// dependency on the local skein-sdk `next` worktree while `next` is local.
//
//   zig build        → zig-out/bin/messagebox.wasm
//   zig build bin    the same, written to bin/messagebox.wasm (the app tree's module; committed)
//   zig build test   natively: the names, the reading of a request, the facts, the acknowledgment
//                    state, the answers, the manifest
//   zig build dist   zig-out/dist/messagebox/: the app as a host installs it (etc/app.json and the
//                    committed bin/messagebox.wasm, nothing else): the clean folder image/etc/apps.json
//                    names (the Go host hashes every file of an install entry and refuses a symbolic
//                    link in it, so a working tree is not one)
//
// The build is reproducible: bin/messagebox.wasm is what `zig build bin` writes.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
    const exe = b.addExecutable(.{ .name = "messagebox", .root_module = module(b, wasi, .ReleaseSafe, true) });
    b.installArtifact(exe);

    const bin = b.addUpdateSourceFiles();
    bin.addCopyFileToSource(exe.getEmittedBin(), "bin/messagebox.wasm");
    b.step("bin", "write the module into the app tree: bin/messagebox.wasm").dependOn(&bin.step);

    const dist = b.step("dist", "zig-out/dist/messagebox/: etc/app.json and the committed bin/messagebox.wasm, the clean install folder");
    dist.dependOn(&b.addInstallFile(b.path("etc/app.json"), "dist/messagebox/etc/app.json").step);
    dist.dependOn(&b.addInstallFile(b.path("bin/messagebox.wasm"), "dist/messagebox/bin/messagebox.wasm").step);

    // The manifest the tests check, copied at build time.
    const wf = b.addWriteFiles();
    _ = wf.addCopyFile(b.path("etc/app.json"), "app.json");
    const app_json = wf.add("app_json.zig",
        \\//! etc/app.json (copied at build time).
        \\pub const text = @embedFile("app.json");
        \\
    );
    const test_mod = module(b, b.standardTargetOptions(.{}), .Debug, false);
    test_mod.addImport("app_json", b.createModule(.{ .root_source_file = app_json }));
    const tests = b.addTest(.{ .root_module = test_mod });
    const test_step = b.step("test", "natively: the names, the request, the facts, the acknowledgment state, the answers, the manifest");
    test_step.dependOn(&b.addRunArtifact(tests).step);
}

fn module(b: *std.Build, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode, strip: bool) *std.Build.Module {
    // No wallet and no chain: the codecs and the program helpers only (bsvz is never fetched).
    const sdk = b.dependency("skein_sdk", .{ .target = t, .optimize = o, .wallet = false, .chain = false });
    return b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = t,
        .optimize = o,
        .strip = strip,
        .imports = &.{
            .{ .name = "cbor", .module = sdk.module("cbor") },
            .{ .name = "sk", .module = sdk.module("sk") },
            .{ .name = "app", .module = sdk.module("app") },
            .{ .name = "check", .module = sdk.module("check") },
            .{ .name = "dagjson", .module = sdk.module("dagjson") },
        },
    });
}
