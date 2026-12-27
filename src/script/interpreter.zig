//! Interpreter facade: verifies unlocking/locking script pairs through the thread API.
const std = @import("std");
const thread = @import("thread.zig");
const Script = @import("script.zig").Script;
const Input = @import("../transaction/input.zig").Input;
const OutPoint = @import("../transaction/outpoint.zig").OutPoint;
const Output = @import("../transaction/output.zig").Output;
const Transaction = @import("../transaction/transaction.zig").Transaction;

/// Error set from the script engine.
pub const Error = thread.Error;
/// Which script is executing during verification.
pub const ScriptPhase = thread.ScriptPhase;
/// Final outcome category of a verification.
pub const VerificationTerminal = thread.VerificationTerminal;
/// Compact verification result (success, false result or script error).
pub const VerificationOutcome = thread.VerificationOutcome;
/// Detailed verification result with terminal, phase and final state.
pub const VerificationResult = thread.VerificationResult;
/// Verification result together with its execution trace.
pub const TracedVerificationResult = thread.TracedVerificationResult;
pub const ExecutionContext = thread.ExecutionContext;
pub const ExecutionFlags = thread.ExecutionFlags;
pub const ActivationHeights = thread.ActivationHeights;

/// Inputs for verifying a spend against a locking script.
pub const P2pkhSpendContext = struct {
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    previous_satoshis: i64,
    unlocking_script: Script,
    locking_script: Script,
    /// The node's flag word for this input; use `ExecutionFlags.fromNodeWord`
    /// or `ActivationHeights.blockValidationFlags` to set it. The default is
    /// the mainnet word for a post-Chronicle coin (0x3d462f).
    flags: ExecutionFlags = .{},

    fn executionContext(ctx: P2pkhSpendContext) ExecutionContext {
        var result = ExecutionContext.forSpend(ctx.allocator, ctx.tx, ctx.input_index, ctx.previous_satoshis);
        result.flags = ctx.flags;
        return result;
    }
};

/// Inputs for verifying a spend against a previous output.
pub const PrevoutSpendContext = struct {
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    previous_output: Output,
    unlocking_script: Script,
    /// The node's flag word for this input; use `ExecutionFlags.fromNodeWord`
    /// or `ActivationHeights.blockValidationFlags` to set it. The default is
    /// the mainnet word for a post-Chronicle coin (0x3d462f).
    flags: ExecutionFlags = .{},

    fn executionContext(ctx: PrevoutSpendContext) ExecutionContext {
        var result = ExecutionContext.forPrevoutSpend(ctx.allocator, ctx.tx, ctx.input_index, ctx.previous_output);
        result.flags = ctx.flags;
        return result;
    }
};

/// Returns true when the scripts verify; script errors propagate.
pub fn verify(ctx: P2pkhSpendContext) Error!bool {
    var result = verifyDetailed(ctx);
    defer result.deinit(ctx.allocator);
    return result.toLegacy();
}

/// Verifies and collapses the result to a compact outcome.
pub fn verifyOutcome(ctx: P2pkhSpendContext) VerificationOutcome {
    return thread.verifyScriptsOutcome(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.locking_script,
    );
}

/// Verifies and returns the full result with final state; caller deinits.
pub fn verifyDetailed(ctx: P2pkhSpendContext) VerificationResult {
    return thread.verifyScriptsDetailed(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.locking_script,
    );
}

/// Like `verifyDetailed` but also records an execution trace.
pub fn verifyTraced(ctx: P2pkhSpendContext) TracedVerificationResult {
    return thread.verifyScriptsTraced(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.locking_script,
    );
}

/// Returns true when the spend verifies against the previous output.
pub fn verifyPrevout(ctx: PrevoutSpendContext) Error!bool {
    return thread.verifyScripts(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.previous_output.locking_script,
    );
}

/// Verifies against the previous output and returns a compact outcome.
pub fn verifyPrevoutOutcome(ctx: PrevoutSpendContext) VerificationOutcome {
    return thread.verifyScriptsOutcome(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.previous_output.locking_script,
    );
}

/// Verifies against the previous output and returns the full result.
pub fn verifyPrevoutDetailed(ctx: PrevoutSpendContext) VerificationResult {
    return thread.verifyScriptsDetailed(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.previous_output.locking_script,
    );
}

/// Like `verifyPrevoutDetailed` but also records an execution trace.
pub fn verifyPrevoutTraced(ctx: PrevoutSpendContext) TracedVerificationResult {
    return thread.verifyScriptsTraced(
        ctx.executionContext(),
        ctx.unlocking_script,
        ctx.previous_output.locking_script,
    );
}

test "interpreter verifyDetailed exposes structured false results" {
    const allocator = std.testing.allocator;
    var tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = OutPoint{
                    .txid = .{ .bytes = @as([32]u8, @splat(0)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(&[_]u8{}),
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1,
                .locking_script = Script.init(&[_]u8{
                    @intFromEnum(@import("opcode.zig").Opcode.OP_0),
                }),
            },
        },
        .lock_time = 0,
    };

    var result = verifyDetailed(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_satoshis = 1,
        .unlocking_script = Script.init(&[_]u8{}),
        .locking_script = tx.outputs[0].locking_script,
    });
    defer result.deinit(allocator);

    try std.testing.expect(!result.success);
    try std.testing.expectEqual(VerificationTerminal.false_result, result.terminal);
    try std.testing.expectEqual(ScriptPhase.final, result.phase);
}

test "interpreter verifyOutcome exposes compact false results" {
    const allocator = std.testing.allocator;
    var tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = OutPoint{
                    .txid = .{ .bytes = @as([32]u8, @splat(0)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(&[_]u8{}),
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1,
                .locking_script = Script.init(&[_]u8{
                    @intFromEnum(@import("opcode.zig").Opcode.OP_0),
                }),
            },
        },
        .lock_time = 0,
    };

    try std.testing.expectEqualDeep(VerificationOutcome.false_result, verifyOutcome(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_satoshis = 1,
        .unlocking_script = Script.init(&[_]u8{}),
        .locking_script = tx.outputs[0].locking_script,
    }));
}

test "interpreter verifyPrevoutDetailed exposes structured false results" {
    const allocator = std.testing.allocator;
    var tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = OutPoint{
                    .txid = .{ .bytes = @as([32]u8, @splat(0)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(&[_]u8{}),
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1,
                .locking_script = Script.init(&[_]u8{
                    @intFromEnum(@import("opcode.zig").Opcode.OP_0),
                }),
            },
        },
        .lock_time = 0,
    };

    var result = verifyPrevoutDetailed(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = tx.outputs[0],
        .unlocking_script = tx.inputs[0].unlocking_script,
    });
    defer result.deinit(allocator);

    try std.testing.expect(!result.success);
    try std.testing.expectEqual(VerificationTerminal.false_result, result.terminal);
    try std.testing.expectEqual(ScriptPhase.final, result.phase);
}

test "interpreter verifyPrevoutOutcome exposes compact false results" {
    const allocator = std.testing.allocator;
    var tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = OutPoint{
                    .txid = .{ .bytes = @as([32]u8, @splat(0)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(&[_]u8{}),
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1,
                .locking_script = Script.init(&[_]u8{
                    @intFromEnum(@import("opcode.zig").Opcode.OP_0),
                }),
            },
        },
        .lock_time = 0,
    };

    try std.testing.expectEqualDeep(VerificationOutcome.false_result, verifyPrevoutOutcome(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = tx.outputs[0],
        .unlocking_script = Script.init(&[_]u8{}),
    }));
}

test "interpreter verifyPrevout can explicitly execute legacy P2SH redeem scripts" {
    const allocator = std.testing.allocator;
    const hash = @import("../crypto/hash.zig");
    const Opcode = @import("opcode.zig").Opcode;

    const redeem_script_bytes = [_]u8{@intFromEnum(Opcode.OP_0)};
    const redeem_hash = hash.hash160(&redeem_script_bytes);
    const p2sh_locking_script = [_]u8{
        @intFromEnum(Opcode.OP_HASH160),
        0x14,
    } ++ redeem_hash.bytes ++ [_]u8{@intFromEnum(Opcode.OP_EQUAL)};
    const unlocking_script_bytes = [_]u8{ 0x01, 0x00 };

    var tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = OutPoint{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(&unlocking_script_bytes),
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1,
                .locking_script = Script.init(&[_]u8{@intFromEnum(Opcode.OP_1)}),
            },
        },
        .lock_time = 0,
    };

    const prevout = Output{
        .satoshis = 1,
        .locking_script = Script.init(&p2sh_locking_script),
    };

    try std.testing.expect(try verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = prevout,
        .unlocking_script = Script.init(&unlocking_script_bytes),
    }));

    try std.testing.expect(!(try verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = prevout,
        .unlocking_script = Script.init(&unlocking_script_bytes),
        .flags = try ExecutionFlags.fromNodeWord(ExecutionFlags.Bit.p2sh),
    })));
}
