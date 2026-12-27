//! Compile-only checks for the code snippets in README.md and docs/.
//!
//! These functions mirror the documented examples; `refAllDecls` forces the
//! compiler to analyse every body without executing it.

const std = @import("std");
const bsvz = @import("bsvz");

test "documentation snippets compile" {
    std.testing.refAllDecls(@This());
}

fn minimalPair(
    allocator: std.mem.Allocator,
    unlocking_bytes: []const u8,
    locking_bytes: []const u8,
) !void {
    var thread = bsvz.script.thread.ScriptThread.init(.{ .allocator = allocator });
    defer thread.deinit();

    const ok = try thread.verifyPair(
        bsvz.script.Script.init(unlocking_bytes),
        bsvz.script.Script.init(locking_bytes),
    );
    _ = ok;
}

fn prevoutDetailed(
    allocator: std.mem.Allocator,
    previous_tx: *const bsvz.transaction.Transaction,
    previous_output_index: usize,
    spend_tx: *bsvz.transaction.Transaction,
    spend_input_index: usize,
) !void {
    const previous_output = previous_tx.outputs[previous_output_index];

    var result = bsvz.script.interpreter.verifyPrevoutDetailed(.{
        .allocator = allocator,
        .tx = spend_tx,
        .input_index = spend_input_index,
        .previous_output = previous_output,
        .unlocking_script = spend_tx.inputs[spend_input_index].unlocking_script,
    });
    defer result.deinit(allocator);

    if (result.terminal == .script_error) return result.script_error.?;
    const ok = result.success;
    _ = ok;
}

fn stepTrace(allocator: std.mem.Allocator) !void {
    var traced = bsvz.script.thread.verifyScriptsTraced(.{
        .allocator = allocator,
    }, bsvz.script.Script.init(&[_]u8{}), bsvz.script.Script.init(&[_]u8{
        @intFromEnum(bsvz.script.opcode.Opcode.OP_1),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_FROMALTSTACK),
    }));
    defer traced.deinit(allocator);

    // Zig 0.16+: stdout writing requires an Io instance and a buffer.
    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(threaded.io(), &stdout_buffer);
    const stdout = &stdout_writer.interface;

    try traced.writeDebug(stdout);
    try stdout.flush();
}

fn outputSerialization(allocator: std.mem.Allocator) !void {
    const output = bsvz.transaction.Output{
        .satoshis = 42,
        .locking_script = bsvz.script.Script.init(&[_]u8{0x6a}),
    };

    const raw = try allocator.alloc(u8, output.serializedLen());
    defer allocator.free(raw);
    _ = output.writeInto(raw);

    var parsed = try bsvz.transaction.Output.parse(allocator, raw);
    defer parsed.output.deinit(allocator);
    const hash_all = try bsvz.transaction.Output.hashAll(allocator, &[_]bsvz.transaction.Output{output});
    _ = hash_all;
}

fn keysWifAddress(
    allocator: std.mem.Allocator,
    wif_text: []const u8,
) !void {
    const priv = try bsvz.primitives.ec.PrivateKey.fromWif(allocator, wif_text);
    const pubkey = try priv.publicKey();

    const address = try bsvz.compat.address.encodeP2pkhFromPublicKey(
        allocator,
        .mainnet,
        pubkey,
    );
    defer allocator.free(address);
}

fn bip39ToBip32(
    allocator: std.mem.Allocator,
    mnemonic: []const u8,
) !void {
    const master = try bsvz.primitives.bip32.masterFromMnemonic(
        allocator,
        mnemonic,
        "",
        bsvz.primitives.bip32.Versions.mainnet,
    );

    const child = try master.derivePath("44'/0'/0'/0/0");
    const xpub = try (try child.neuter()).toStringAlloc(allocator);
    defer allocator.free(xpub);
}

fn type42(
    alice_priv: bsvz.primitives.ec.PrivateKey,
    bob_pub: bsvz.primitives.ec.PublicKey,
) !void {
    const alice_child = try alice_priv.deriveChild(bob_pub, "2-example");
    const bob_child_pub = try bob_pub.deriveChild(alice_priv, "2-example");
    const shared = try alice_priv.deriveSharedSecret(bob_pub);
    _ = .{ alice_child, bob_child_pub, shared };
}

fn brc77Signed(
    allocator: std.mem.Allocator,
    message: []const u8,
    sender_priv: bsvz.primitives.ec.PrivateKey,
    recipient_pub: bsvz.primitives.ec.PublicKey,
    recipient_priv: bsvz.primitives.ec.PrivateKey,
) !void {
    const sig = try bsvz.message.signed.signAlloc(allocator, message, sender_priv, recipient_pub);
    defer allocator.free(sig);

    const ok = try bsvz.message.signed.verify(message, sig, recipient_priv);
    _ = ok;
}

fn brc78Encrypted(
    allocator: std.mem.Allocator,
    message: []const u8,
    sender_priv: bsvz.primitives.ec.PrivateKey,
    recipient_pub: bsvz.primitives.ec.PublicKey,
    recipient_priv: bsvz.primitives.ec.PrivateKey,
) !void {
    const enc = try bsvz.message.encrypted.encryptAlloc(allocator, message, sender_priv, recipient_pub);
    defer allocator.free(enc);

    const dec = try bsvz.message.encrypted.decryptAlloc(allocator, enc, recipient_priv);
    defer allocator.free(dec);
}

fn prevoutSpend(
    allocator: std.mem.Allocator,
    spend_tx: *bsvz.transaction.Transaction,
    source_output: bsvz.transaction.Output,
) !void {
    const ok = try bsvz.script.interpreter.verifyPrevout(.{
        .allocator = allocator,
        .tx = spend_tx,
        .input_index = 0,
        .previous_output = source_output,
        .unlocking_script = spend_tx.inputs[0].unlocking_script,
    });
    _ = ok;
}

fn spvVerify(
    allocator: std.mem.Allocator,
    tx: *const bsvz.transaction.Transaction,
) !void {
    const ok = try bsvz.spv.verify(
        allocator,
        tx,
        bsvz.spv.GullibleChainTracker{},
        null,
    );
    _ = ok;
}

fn beefVerify(
    allocator: std.mem.Allocator,
    beef_hex: []const u8,
    root_txid: bsvz.primitives.chainhash.Hash,
) !void {
    var beef = try bsvz.transaction.newBeefFromHex(allocator, beef_hex);
    defer beef.deinit();

    const ok = try bsvz.spv.verifyBeef(
        allocator,
        &beef,
        root_txid,
        bsvz.spv.GullibleChainTracker{},
        null,
    );
    _ = ok;
}

fn arcBroadcast(
    allocator: std.mem.Allocator,
    io: std.Io,
    tx: *const bsvz.transaction.Transaction,
) !void {
    const broadcaster = bsvz.broadcast.arc.Arc{
        .api_url = "https://arc.gorillapool.io",
    };

    var result = try broadcaster.broadcast(allocator, io, tx);
    defer result.deinit(allocator);
}

fn transactionParse(allocator: std.mem.Allocator) !void {
    const tx_hex = "010000000100000000000000000000000000000000000000000000000000000000000000000000000000ffffffff010100000000000000015100000000";

    var tx = try bsvz.transaction.Transaction.parseHex(allocator, tx_hex);
    defer tx.deinit(allocator);

    const encoded = try tx.hex(allocator);
    defer allocator.free(encoded);

    const extended = try tx.extendedHex(allocator);
    defer allocator.free(extended);
}

fn transactionBuilder(
    allocator: std.mem.Allocator,
    source_tx: *const bsvz.transaction.Transaction,
    private_key: bsvz.primitives.ec.PrivateKey,
) !void {
    var builder = bsvz.transaction.Builder.init(allocator);
    defer builder.deinit();

    try builder.addInputFromTx(source_tx, 0);
    try builder.payToAddress("1AdZmoAQUw4XCsCihukoHMvNWXcsd8jDN6", 1_000);
    try builder.addChangeOutputToAddress("1AdZmoAQUw4XCsCihukoHMvNWXcsd8jDN6");

    const fee_model = bsvz.transaction.fee_model.SatoshisPerKilobyte{ .satoshis = 10 };
    try builder.applyFee(fee_model, .equal);
    try builder.sign(private_key);

    var tx = try builder.build();
    defer tx.deinit(allocator);
}

fn beefFindTransaction(
    allocator: std.mem.Allocator,
    beef_hex: []const u8,
    root_txid: bsvz.primitives.chainhash.Hash,
) !void {
    var beef = try bsvz.transaction.newBeefFromHex(allocator, beef_hex);
    defer beef.deinit();

    const tx = beef.findTransaction(root_txid) orelse return error.MissingTransaction;
    _ = tx;
}

fn transactionFromBeef(
    allocator: std.mem.Allocator,
    beef_hex: []const u8,
) !void {
    var tx = try bsvz.transaction.newTransactionFromBeefHex(allocator, beef_hex);
    defer tx.deinit(allocator);
}
