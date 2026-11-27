const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = (optimize != .Debug),
    });

    const exe = b.addExecutable(.{
        .name = "tg-ws-proxy",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }
    const run_step = b.step("run", "Run tg-ws-proxy");
    run_step.dependOn(&run_cmd.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    const unit_tests = b.addTest(.{
        .root_module = test_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // OpenWrt WR3000H v1 (aarch64_cortex-a53) convenience target: builds both
    // hardware-crypto (+aes+sha2) and generic cortex_a53 static musl binaries.
    const openwrt_step = b.step("openwrt", "Build static musl binaries for Cudy WR3000H v1 (aarch64_cortex-a53)");

    const a53_crypto_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .musl,
        .cpu_model = .{ .explicit = &std.Target.aarch64.cpu.cortex_a53 },
        .cpu_features_add = std.Target.aarch64.featureSet(&.{ .aes, .sha2 }),
    });
    const exe_a53_crypto = b.addExecutable(.{
        .name = "tg-ws-proxy-aarch64-aes",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = a53_crypto_target,
            .optimize = .ReleaseFast,
            .strip = true,
        }),
    });
    const install_a53_crypto = b.addInstallArtifact(exe_a53_crypto, .{
        .dest_dir = .{ .override = .{ .custom = "openwrt" } },
    });
    openwrt_step.dependOn(&install_a53_crypto.step);

    const a53_generic_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .musl,
        .cpu_model = .{ .explicit = &std.Target.aarch64.cpu.cortex_a53 },
        .cpu_features_sub = std.Target.aarch64.featureSet(&.{ .aes, .sha2 }),
    });
    const exe_a53_generic = b.addExecutable(.{
        .name = "tg-ws-proxy-aarch64-generic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = a53_generic_target,
            .optimize = .ReleaseFast,
            .strip = true,
        }),
    });
    const install_a53_generic = b.addInstallArtifact(exe_a53_generic, .{
        .dest_dir = .{ .override = .{ .custom = "openwrt" } },
    });
    openwrt_step.dependOn(&install_a53_generic.step);
}
