//! C ABI exports for bsvz — allows linking libbsvz_c.a into C/C++ projects.
//! All functions return 0 on success, negative on failure.
//! Allocations use page_allocator since callers cannot provide a Zig allocator.
//!
//! Every function validates pointers and buffer capacities: a NULL pointer or
//! a short output buffer returns an error instead of crashing or overflowing.

const std = @import("std");
const bsvz = @import("bsvz");
const bip39 = bsvz.primitives.bip39;
const bip32 = bsvz.primitives.bip32;
const brc43 = bsvz.primitives.brc43;
const ec = bsvz.primitives.ec;
const crypto = bsvz.crypto;
const compat_wif = bsvz.compat.wif;
const compat_address = bsvz.compat.address;
const compat_bsm = bsvz.compat.bsm;
const msg_signed = bsvz.message.signed;
const txmod = bsvz.transaction;
const script_mod = bsvz.script;

const alloc = std.heap.page_allocator;

// Error codes
const OK: c_int = 0;
const ERR_INVALID_INPUT: c_int = -1;
const ERR_CRYPTO: c_int = -2;
const ERR_BUFFER_TOO_SMALL: c_int = -3;
const ERR_ALLOC: c_int = -4;
const ERR_INTERNAL: c_int = -5;

/// Borrow a caller buffer for reading; NULL is only allowed for empty slices.
fn inSlice(ptr: [*c]const u8, len: usize) ?[]const u8 {
    if (len == 0) return &.{};
    if (ptr == null) return null;
    return ptr[0..len];
}

/// Borrow a fixed-size caller buffer for reading.
fn inFixed(ptr: [*c]const u8, comptime len: usize) ?*const [len]u8 {
    if (ptr == null) return null;
    return ptr[0..len];
}

/// Write `src` into a caller buffer, reporting the needed length.
fn copyToOut(src: []const u8, out_buf: [*c]u8, out_capacity: usize, out_len: [*c]usize) c_int {
    if (out_buf == null or out_len == null) return ERR_INVALID_INPUT;
    if (out_capacity < src.len) return ERR_BUFFER_TOO_SMALL;
    @memcpy(out_buf[0..src.len], src);
    out_len[0] = src.len;
    return OK;
}

/// Write a fixed-size value into a caller buffer.
fn copyFixedOut(src: []const u8, out_buf: [*c]u8, out_capacity: usize) c_int {
    if (out_buf == null) return ERR_INVALID_INPUT;
    if (out_capacity < src.len) return ERR_BUFFER_TOO_SMALL;
    @memcpy(out_buf[0..src.len], src);
    return OK;
}

// ── Hashes ──────────────────────────────────────────────────────────────

/// SHA-256 of `data`. out_hash must have capacity >= 32.
export fn bsvz_sha256(data_ptr: [*c]const u8, data_len: usize, out_hash: [*c]u8, out_capacity: usize) c_int {
    const data = inSlice(data_ptr, data_len) orelse return ERR_INVALID_INPUT;
    if (out_hash == null or out_capacity < 32) return if (out_hash == null) ERR_INVALID_INPUT else ERR_BUFFER_TOO_SMALL;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    @memcpy(out_hash[0..32], &digest);
    return OK;
}

/// Double SHA-256 (Bitcoin hash256) of `data`. out_hash capacity >= 32.
export fn bsvz_hash256(data_ptr: [*c]const u8, data_len: usize, out_hash: [*c]u8, out_capacity: usize) c_int {
    const data = inSlice(data_ptr, data_len) orelse return ERR_INVALID_INPUT;
    if (out_hash == null or out_capacity < 32) return if (out_hash == null) ERR_INVALID_INPUT else ERR_BUFFER_TOO_SMALL;
    const digest = crypto.hash.hash256(data);
    @memcpy(out_hash[0..32], &digest.bytes);
    return OK;
}

/// RIPEMD160(SHA-256(data)) (Bitcoin hash160). out_hash capacity >= 20.
export fn bsvz_hash160(data_ptr: [*c]const u8, data_len: usize, out_hash: [*c]u8, out_capacity: usize) c_int {
    const data = inSlice(data_ptr, data_len) orelse return ERR_INVALID_INPUT;
    if (out_hash == null or out_capacity < 20) return if (out_hash == null) ERR_INVALID_INPUT else ERR_BUFFER_TOO_SMALL;
    const digest = crypto.hash.hash160(data);
    @memcpy(out_hash[0..20], &digest.bytes);
    return OK;
}

// ── BIP39 ───────────────────────────────────────────────────────────────

/// Generate a BIP39 mnemonic. entropy_bits must be 128, 160, 192, 224, or 256.
/// out_buf must be at least 256 bytes. out_len receives actual length.
export fn bsvz_mnemonic_generate(entropy_bits: c_int, out_buf: [*c]u8, out_capacity: usize, out_len: [*c]usize) c_int {
    if (entropy_bits < 0) return ERR_INVALID_INPUT;
    const bits: usize = @intCast(entropy_bits);
    const entropy = bip39.newEntropy(alloc, bits) catch |err| return switch (err) {
        error.RandomFailed => ERR_INTERNAL,
        else => ERR_INVALID_INPUT,
    };
    defer alloc.free(entropy);
    const mnemonic = bip39.newMnemonic(alloc, entropy) catch return ERR_CRYPTO;
    defer alloc.free(mnemonic);
    return copyToOut(mnemonic, out_buf, out_capacity, out_len);
}

/// Derive a 64-byte seed from a mnemonic + passphrase (BIP39 PBKDF2).
/// out_seed must have capacity >= 64.
export fn bsvz_mnemonic_to_seed(
    mnemonic_ptr: [*c]const u8,
    mnemonic_len: usize,
    passphrase_ptr: [*c]const u8,
    pass_len: usize,
    out_seed: [*c]u8,
    out_capacity: usize,
) c_int {
    const mnemonic = inSlice(mnemonic_ptr, mnemonic_len) orelse return ERR_INVALID_INPUT;
    const passphrase = inSlice(passphrase_ptr, pass_len) orelse return ERR_INVALID_INPUT;
    const seed = bip39.newSeed(alloc, mnemonic, passphrase) catch return ERR_CRYPTO;
    return copyFixedOut(&seed, out_seed, out_capacity);
}

// ── BIP32 ───────────────────────────────────────────────────────────────

/// Create a master HD key from a seed. out_key receives the base58-serialized xprv.
/// out_key must be at least 120 bytes. out_key_len receives actual length.
export fn bsvz_hd_from_seed(
    seed_ptr: [*c]const u8,
    seed_len: usize,
    out_key: [*c]u8,
    out_capacity: usize,
    out_key_len: [*c]usize,
) c_int {
    if (seed_len < bip32.min_seed_len or seed_len > bip32.max_seed_len) return ERR_INVALID_INPUT;
    const seed = inSlice(seed_ptr, seed_len) orelse return ERR_INVALID_INPUT;
    const master = bip32.newMaster(seed, bip32.Versions.mainnet) catch return ERR_CRYPTO;
    const serialized = master.toStringAlloc(alloc) catch return ERR_ALLOC;
    defer alloc.free(serialized);
    return copyToOut(serialized, out_key, out_capacity, out_key_len);
}

/// Derive a child key from a base58 xprv/xpub using a BIP32 path like "m/44'/236'/0'/0/0".
/// The "m/" prefix is optional and stripped. out_key receives base58-serialized result.
/// out_key must be at least 120 bytes.
export fn bsvz_hd_derive_path(
    key_ptr: [*c]const u8,
    key_len: usize,
    path_ptr: [*c]const u8,
    path_len: usize,
    out_key: [*c]u8,
    out_capacity: usize,
    out_key_len: [*c]usize,
) c_int {
    const key_str = inSlice(key_ptr, key_len) orelse return ERR_INVALID_INPUT;
    const parent = bip32.parseAlloc(alloc, key_str) catch return ERR_INVALID_INPUT;
    var path = inSlice(path_ptr, path_len) orelse return ERR_INVALID_INPUT;
    // Strip "m/" prefix if present
    if (path.len >= 2 and path[0] == 'm' and path[1] == '/') {
        path = path[2..];
    } else if (path.len == 1 and path[0] == 'm') {
        const serialized = parent.toStringAlloc(alloc) catch return ERR_ALLOC;
        defer alloc.free(serialized);
        return copyToOut(serialized, out_key, out_capacity, out_key_len);
    }
    const derived = parent.derivePath(path) catch return ERR_CRYPTO;
    const serialized = derived.toStringAlloc(alloc) catch return ERR_ALLOC;
    defer alloc.free(serialized);
    return copyToOut(serialized, out_key, out_capacity, out_key_len);
}

/// Extract the raw 32-byte private key from an xprv (base58-serialized).
/// out_privkey must be at least 32 bytes.
export fn bsvz_hd_privkey_bytes(
    key_ptr: [*c]const u8,
    key_len: usize,
    out_privkey: [*c]u8,
    out_capacity: usize,
) c_int {
    const key_str = inSlice(key_ptr, key_len) orelse return ERR_INVALID_INPUT;
    const ext = bip32.parseAlloc(alloc, key_str) catch return ERR_INVALID_INPUT;
    switch (ext.payload) {
        .private => |k| return copyFixedOut(&k, out_privkey, out_capacity),
        .public => return ERR_INVALID_INPUT,
    }
}

// ── Type-42 / BRC-42 / BRC-43 ──────────────────────────────────────────

/// BRC-43: Format an invoice number from (security_level, protocol_id, key_id).
/// Returns the invoice string like "2-message signing-abc123".
/// out_buf must be at least 1300 bytes. out_len receives actual length.
export fn bsvz_brc43_invoice(
    security_level: u8,
    protocol_ptr: [*c]const u8,
    protocol_len: usize,
    key_id_ptr: [*c]const u8,
    key_id_len: usize,
    out_buf: [*c]u8,
    out_capacity: usize,
    out_len: [*c]usize,
) c_int {
    const protocol = inSlice(protocol_ptr, protocol_len) orelse return ERR_INVALID_INPUT;
    const key_id = inSlice(key_id_ptr, key_id_len) orelse return ERR_INVALID_INPUT;
    const invoice = brc43.formatInvoice(alloc, security_level, protocol, key_id) catch return ERR_INVALID_INPUT;
    defer alloc.free(invoice);
    return copyToOut(invoice, out_buf, out_capacity, out_len);
}

/// BRC-42 Type-42 key derivation: derive a child private key.
/// privkey: 32-byte private key, counterparty_pubkey: 33-byte compressed pubkey,
/// invoice: BRC-43 invoice string. out_privkey: capacity >= 32.
export fn bsvz_derive_child_privkey(
    privkey: [*c]const u8,
    counterparty_pubkey: [*c]const u8,
    invoice_ptr: [*c]const u8,
    invoice_len: usize,
    out_privkey: [*c]u8,
    out_capacity: usize,
) c_int {
    const pk_bytes = inFixed(privkey, 32) orelse return ERR_INVALID_INPUT;
    const cpub_bytes = inFixed(counterparty_pubkey, 33) orelse return ERR_INVALID_INPUT;
    const invoice = inSlice(invoice_ptr, invoice_len) orelse return ERR_INVALID_INPUT;
    const pk = ec.PrivateKey.fromBytes(pk_bytes.*) catch return ERR_CRYPTO;
    const cpub = ec.PublicKey.fromSec1(cpub_bytes) catch return ERR_CRYPTO;
    const derived = pk.deriveChild(cpub, invoice) catch return ERR_CRYPTO;
    const derived_bytes = derived.toBytes();
    return copyFixedOut(&derived_bytes, out_privkey, out_capacity);
}

/// BRC-42 Type-42 public key derivation: derive a child public key.
/// pubkey: 33-byte compressed pubkey, counterparty_privkey: 32-byte private key,
/// invoice: BRC-43 invoice string. out_pubkey: capacity >= 33.
export fn bsvz_derive_child_pubkey(
    pubkey: [*c]const u8,
    counterparty_privkey: [*c]const u8,
    invoice_ptr: [*c]const u8,
    invoice_len: usize,
    out_pubkey: [*c]u8,
    out_capacity: usize,
) c_int {
    const pub_bytes = inFixed(pubkey, 33) orelse return ERR_INVALID_INPUT;
    const cpriv_bytes = inFixed(counterparty_privkey, 32) orelse return ERR_INVALID_INPUT;
    const invoice = inSlice(invoice_ptr, invoice_len) orelse return ERR_INVALID_INPUT;
    const pub_key = ec.PublicKey.fromSec1(pub_bytes) catch return ERR_CRYPTO;
    const cpriv = ec.PrivateKey.fromBytes(cpriv_bytes.*) catch return ERR_CRYPTO;
    const derived = pub_key.deriveChild(cpriv, invoice) catch return ERR_CRYPTO;
    const derived_bytes = derived.toCompressedSec1();
    return copyFixedOut(&derived_bytes, out_pubkey, out_capacity);
}

// ── Key operations ──────────────────────────────────────────────────────

/// Get the compressed (33-byte) public key from a 32-byte private key.
/// out_pubkey must be at least 33 bytes.
export fn bsvz_privkey_to_pubkey(
    privkey: [*c]const u8,
    out_pubkey: [*c]u8,
    out_capacity: usize,
) c_int {
    const pk_bytes = inFixed(privkey, 32) orelse return ERR_INVALID_INPUT;
    const pk = crypto.PrivateKey.fromBytes(pk_bytes.*) catch return ERR_CRYPTO;
    const pubk = pk.publicKey() catch return ERR_CRYPTO;
    return copyFixedOut(&pubk.toCompressedSec1(), out_pubkey, out_capacity);
}

/// Encode a compressed public key (33 bytes) as a P2PKH address (mainnet).
/// out_addr must be at least 40 bytes. out_addr_len receives actual length.
export fn bsvz_pubkey_to_address(
    pubkey: [*c]const u8,
    pubkey_len: usize,
    out_addr: [*c]u8,
    out_capacity: usize,
    out_addr_len: [*c]usize,
) c_int {
    if (pubkey_len != 33) return ERR_INVALID_INPUT;
    const pubkey_bytes = inFixed(pubkey, 33) orelse return ERR_INVALID_INPUT;
    const pk = crypto.PublicKey.fromSec1(pubkey_bytes) catch return ERR_CRYPTO;
    const addr = compat_address.encodeP2pkhFromPublicKey(alloc, .mainnet, pk) catch return ERR_CRYPTO;
    defer alloc.free(addr);
    return copyToOut(addr, out_addr, out_capacity, out_addr_len);
}

/// Encode a 32-byte private key as WIF (compressed, mainnet).
/// out_wif must be at least 60 bytes. out_wif_len receives actual length.
export fn bsvz_privkey_to_wif(
    privkey: [*c]const u8,
    out_wif: [*c]u8,
    out_capacity: usize,
    out_wif_len: [*c]usize,
) c_int {
    const pk_bytes = inFixed(privkey, 32) orelse return ERR_INVALID_INPUT;
    const pk = crypto.PrivateKey.fromBytes(pk_bytes.*) catch return ERR_CRYPTO;
    const wif = compat_wif.encode(alloc, .mainnet, pk, true) catch return ERR_ALLOC;
    defer alloc.free(wif);
    return copyToOut(wif, out_wif, out_capacity, out_wif_len);
}

/// Decode a WIF string to a 32-byte private key.
/// out_privkey must be at least 32 bytes.
export fn bsvz_wif_to_privkey(
    wif_ptr: [*c]const u8,
    wif_len: usize,
    out_privkey: [*c]u8,
    out_capacity: usize,
) c_int {
    const wif_str = inSlice(wif_ptr, wif_len) orelse return ERR_INVALID_INPUT;
    const decoded = compat_wif.decode(alloc, wif_str) catch return ERR_INVALID_INPUT;
    const key_bytes = decoded.private_key.toBytes();
    return copyFixedOut(&key_bytes, out_privkey, out_capacity);
}

// ── BSM (legacy, kept for compat) ───────────────────────────────────────

/// Sign a message using Bitcoin Signed Message (BSM) format.
/// Returns a 65-byte compact signature. out_sig must be at least 65 bytes.
export fn bsvz_bsm_sign(
    privkey: [*c]const u8,
    msg_ptr: [*c]const u8,
    msg_len: usize,
    out_sig: [*c]u8,
    out_capacity: usize,
    out_sig_len: [*c]usize,
) c_int {
    const pk_bytes = inFixed(privkey, 32) orelse return ERR_INVALID_INPUT;
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    if (out_sig_len == null) return ERR_INVALID_INPUT;
    const pk = crypto.PrivateKey.fromBytes(pk_bytes.*) catch return ERR_CRYPTO;
    const sig = compat_bsm.signMessage(pk, message, alloc) catch return ERR_CRYPTO;
    const rc = copyFixedOut(&sig, out_sig, out_capacity);
    if (rc != OK) return rc;
    out_sig_len[0] = sig.len;
    return OK;
}

/// Verify a BSM signature against a P2PKH address string.
/// Returns 0 if valid, negative if invalid.
export fn bsvz_bsm_verify(
    addr_ptr: [*c]const u8,
    addr_len: usize,
    msg_ptr: [*c]const u8,
    msg_len: usize,
    sig_ptr: [*c]const u8,
    sig_len: usize,
) c_int {
    if (sig_len != 65) return ERR_INVALID_INPUT;
    const addr_str = inSlice(addr_ptr, addr_len) orelse return ERR_INVALID_INPUT;
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    const sig_bytes = inFixed(sig_ptr, 65) orelse return ERR_INVALID_INPUT;
    var sig65: [65]u8 = undefined;
    @memcpy(&sig65, sig_bytes);
    compat_bsm.verifyMessage(alloc, .mainnet, addr_str, sig65, message) catch return ERR_CRYPTO;
    return OK;
}

// ── BRC-77 signed messages ──────────────────────────────────────────────

/// BRC-77: Sign a message for "anyone" (no specific recipient).
/// out_sig must be at least 256 bytes. out_sig_len receives actual length.
export fn bsvz_brc77_sign_anyone(
    signer_privkey: [*c]const u8,
    msg_ptr: [*c]const u8,
    msg_len: usize,
    out_sig: [*c]u8,
    out_capacity: usize,
    out_sig_len: [*c]usize,
) c_int {
    const signer_bytes = inFixed(signer_privkey, 32) orelse return ERR_INVALID_INPUT;
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    const signer = ec.PrivateKey.fromBytes(signer_bytes.*) catch return ERR_CRYPTO;
    const sig = msg_signed.signAlloc(alloc, message, signer, null) catch return ERR_CRYPTO;
    defer alloc.free(sig);
    return copyToOut(sig, out_sig, out_capacity, out_sig_len);
}

/// BRC-77: Sign a message for a specific recipient (33-byte compressed pubkey).
/// out_sig must be at least 256 bytes. out_sig_len receives actual length.
export fn bsvz_brc77_sign_for(
    signer_privkey: [*c]const u8,
    recipient_pubkey: [*c]const u8,
    msg_ptr: [*c]const u8,
    msg_len: usize,
    out_sig: [*c]u8,
    out_capacity: usize,
    out_sig_len: [*c]usize,
) c_int {
    const signer_bytes = inFixed(signer_privkey, 32) orelse return ERR_INVALID_INPUT;
    const recipient_bytes = inFixed(recipient_pubkey, 33) orelse return ERR_INVALID_INPUT;
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    const signer = ec.PrivateKey.fromBytes(signer_bytes.*) catch return ERR_CRYPTO;
    const recipient = ec.PublicKey.fromSec1(recipient_bytes) catch return ERR_CRYPTO;
    const sig = msg_signed.signAlloc(alloc, message, signer, recipient) catch return ERR_CRYPTO;
    defer alloc.free(sig);
    return copyToOut(sig, out_sig, out_capacity, out_sig_len);
}

/// BRC-77: Verify an "anyone" signed message. Returns 0 if valid.
export fn bsvz_brc77_verify_anyone(
    msg_ptr: [*c]const u8,
    msg_len: usize,
    sig_ptr: [*c]const u8,
    sig_len: usize,
) c_int {
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    const sig = inSlice(sig_ptr, sig_len) orelse return ERR_INVALID_INPUT;
    const valid = msg_signed.verify(message, sig, null) catch return ERR_CRYPTO;
    if (!valid) return ERR_CRYPTO;
    return OK;
}

/// BRC-77: Verify a targeted signed message. Provide recipient privkey (32 bytes).
/// Returns 0 if valid, negative if invalid.
export fn bsvz_brc77_verify_for(
    msg_ptr: [*c]const u8,
    msg_len: usize,
    sig_ptr: [*c]const u8,
    sig_len: usize,
    recipient_privkey: [*c]const u8,
) c_int {
    const message = inSlice(msg_ptr, msg_len) orelse return ERR_INVALID_INPUT;
    const sig = inSlice(sig_ptr, sig_len) orelse return ERR_INVALID_INPUT;
    const recipient_bytes = inFixed(recipient_privkey, 32) orelse return ERR_INVALID_INPUT;
    const recipient = ec.PrivateKey.fromBytes(recipient_bytes.*) catch return ERR_CRYPTO;
    const valid = msg_signed.verify(message, sig, recipient) catch return ERR_CRYPTO;
    if (!valid) return ERR_CRYPTO;
    return OK;
}

// ── Addresses ───────────────────────────────────────────────────────────

/// Decode a P2PKH address. out_pubkey_hash must have capacity >= 20.
/// out_network receives 0 for mainnet, 1 for testnet.
export fn bsvz_address_decode_p2pkh(
    address_ptr: [*c]const u8,
    address_len: usize,
    out_pubkey_hash: [*c]u8,
    out_hash_capacity: usize,
    out_network: [*c]u8,
) c_int {
    const address = inSlice(address_ptr, address_len) orelse return ERR_INVALID_INPUT;
    const decoded = compat_address.decodeP2pkh(alloc, address) catch return ERR_INVALID_INPUT;
    const rc = copyFixedOut(&decoded.pubkey_hash.bytes, out_pubkey_hash, out_hash_capacity);
    if (rc != OK) return rc;
    if (out_network == null) return ERR_INVALID_INPUT;
    out_network[0] = switch (decoded.network) {
        .mainnet => 0,
        .testnet, .regtest => 1,
    };
    return OK;
}

// ── ECDSA (DER) ─────────────────────────────────────────────────────────

/// Sign a 32-byte digest with a 32-byte private key. DER signature is written
/// to out_sig (capacity should be >= 72). out_sig_len receives the length.
export fn bsvz_ecdsa_sign_der(
    privkey_ptr: [*c]const u8,
    digest_ptr: [*c]const u8,
    out_sig: [*c]u8,
    out_capacity: usize,
    out_sig_len: [*c]usize,
) c_int {
    const priv_bytes = inFixed(privkey_ptr, 32) orelse return ERR_INVALID_INPUT;
    const digest_bytes = inFixed(digest_ptr, 32) orelse return ERR_INVALID_INPUT;
    const priv = ec.PrivateKey.fromBytes(priv_bytes.*) catch return ERR_CRYPTO;
    const sig = priv.signDigest(digest_bytes.*) catch return ERR_CRYPTO;
    return copyToOut(sig.asSlice(), out_sig, out_capacity, out_sig_len);
}

/// Verify a DER signature over a 32-byte digest with a compressed SEC1 public
/// key. Returns 0 if valid, ERR_INVALID_INPUT if invalid.
export fn bsvz_ecdsa_verify_der(
    pubkey_ptr: [*c]const u8,
    pubkey_len: usize,
    digest_ptr: [*c]const u8,
    sig_ptr: [*c]const u8,
    sig_len: usize,
) c_int {
    const pub_bytes = inSlice(pubkey_ptr, pubkey_len) orelse return ERR_INVALID_INPUT;
    const digest_bytes = inFixed(digest_ptr, 32) orelse return ERR_INVALID_INPUT;
    const sig_bytes = inSlice(sig_ptr, sig_len) orelse return ERR_INVALID_INPUT;
    const pubkey = ec.PublicKey.fromSec1(pub_bytes) catch return ERR_INVALID_INPUT;
    const der = crypto.signature.DerSignature.fromDer(sig_bytes) catch return ERR_INVALID_INPUT;
    const ok = pubkey.verifyDigest(digest_bytes.*, der) catch return ERR_CRYPTO;
    return if (ok) OK else ERR_INVALID_INPUT;
}

// ── Transactions ────────────────────────────────────────────────────────

/// Compute the txid (double-SHA256 of raw tx bytes) in internal byte order.
/// out_txid must have capacity >= 32.
export fn bsvz_tx_id(raw_ptr: [*c]const u8, raw_len: usize, out_txid: [*c]u8, out_capacity: usize) c_int {
    const raw = inSlice(raw_ptr, raw_len) orelse return ERR_INVALID_INPUT;
    var tx = txmod.Transaction.parse(alloc, raw) catch return ERR_INVALID_INPUT;
    defer tx.deinit(alloc);
    const id = tx.txid(alloc) catch return ERR_INTERNAL;
    return copyFixedOut(&id.bytes, out_txid, out_capacity);
}

/// Compute the txid as display-order hex string. out_hex capacity >= 64.
export fn bsvz_tx_id_hex(
    raw_ptr: [*c]const u8,
    raw_len: usize,
    out_hex: [*c]u8,
    out_capacity: usize,
    out_hex_len: [*c]usize,
) c_int {
    const raw = inSlice(raw_ptr, raw_len) orelse return ERR_INVALID_INPUT;
    var tx = txmod.Transaction.parse(alloc, raw) catch return ERR_INVALID_INPUT;
    defer tx.deinit(alloc);
    const id = tx.txid(alloc) catch return ERR_INTERNAL;
    const h = bsvz.primitives.chainhash.Hash{ .bytes = id.bytes };
    var hex_buf: [bsvz.primitives.chainhash.MaxHashStringSize]u8 = undefined;
    const hex_str = h.toHex(&hex_buf);
    return copyToOut(hex_str, out_hex, out_capacity, out_hex_len);
}

// ── Script ──────────────────────────────────────────────────────────────

/// Build a standard P2PKH locking script from a 20-byte pubkey hash.
/// out_script capacity should be >= 25 bytes. out_len receives actual length.
export fn bsvz_script_p2pkh_lock(
    pubkey_hash_ptr: [*c]const u8,
    out_script: [*c]u8,
    out_capacity: usize,
    out_script_len: [*c]usize,
) c_int {
    const pkh = inFixed(pubkey_hash_ptr, 20) orelse return ERR_INVALID_INPUT;
    const script_bytes = script_mod.templates.p2pkh.encode(.{ .bytes = pkh.* });
    return copyToOut(&script_bytes, out_script, out_capacity, out_script_len);
}
