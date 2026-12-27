//! Minimal Unicode NFKD normalization for BIP39 (mnemonic/passphrase).
//! Uses precomputed decomposition and canonical-combining-class tables.

const std = @import("std");
const data = @import("nfkd_data.zig");

/// Errors from NFKD normalization.
pub const Error = error{InvalidUtf8} || std.mem.Allocator.Error;

const SBase: u21 = 0xAC00;
const LBase: u21 = 0x1100;
const VBase: u21 = 0x1161;
const TBase: u21 = 0x11A7;
const LCount: u21 = 19;
const VCount: u21 = 21;
const TCount: u21 = 28;
const NCount: u21 = VCount * TCount; // 588
const SCount: u21 = LCount * NCount; // 11172

fn decomposeOne(cp: u21, out: *std.ArrayList(u21), allocator: std.mem.Allocator) Error!void {
    // Hangul syllables (algorithmic, not in the table).
    if (cp >= SBase and cp < SBase + SCount) {
        const s_index = cp - SBase;
        const l = LBase + s_index / NCount;
        const v = VBase + (s_index % NCount) / TCount;
        const t = TBase + s_index % TCount;
        try out.append(allocator, l);
        try out.append(allocator, v);
        if (t != TBase) try out.append(allocator, t);
        return;
    }

    // Binary search in the decomposition table.
    var lo: usize = 0;
    var hi: usize = data.entries.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const e = data.entries[mid];
        if (e.cp < cp) {
            lo = mid + 1;
        } else if (e.cp > cp) {
            hi = mid;
        } else {
            const start: usize = e.offset;
            const end: usize = start + e.len;
            for (data.data[start..end]) |dcp| try out.append(allocator, dcp);
            return;
        }
    }
    try out.append(allocator, cp);
}

fn combiningClass(cp: u21) u8 {
    var lo: usize = 0;
    var hi: usize = data.combining_classes.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const e = data.combining_classes[mid];
        if (e.cp < cp) {
            lo = mid + 1;
        } else if (e.cp > cp) {
            hi = mid;
        } else {
            return e.ccc;
        }
    }
    return 0;
}

fn canonicalOrder(buf: []u21) void {
    // Stable sort by CCC within runs of non-starter (CCC != 0) codepoints.
    var i: usize = 0;
    while (i < buf.len) {
        const ccc_i = combiningClass(buf[i]);
        if (ccc_i == 0) {
            i += 1;
            continue;
        }
        var j = i + 1;
        while (j < buf.len and combiningClass(buf[j]) != 0) : (j += 1) {}
        // Insertion sort [i, j) by CCC (stable).
        var k = i + 1;
        while (k < j) : (k += 1) {
            const key = buf[k];
            const key_ccc = combiningClass(key);
            var m = k;
            while (m > i and combiningClass(buf[m - 1]) > key_ccc) : (m -= 1) {
                buf[m] = buf[m - 1];
            }
            buf[m] = key;
        }
        i = j;
    }
}

/// Returns the NFKD form of `input` as newly allocated UTF-8. Caller frees.
pub fn normalizeAlloc(allocator: std.mem.Allocator, input: []const u8) Error![]u8 {
    var codepoints: std.ArrayList(u21) = .empty;
    defer codepoints.deinit(allocator);

    const view = std.unicode.Utf8View.init(input) catch return error.InvalidUtf8;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        try decomposeOne(cp, &codepoints, allocator);
    }

    canonicalOrder(codepoints.items);

    // Encode back to UTF-8.
    var total: usize = 0;
    for (codepoints.items) |cp| {
        total += std.unicode.utf8CodepointSequenceLength(cp) catch return error.InvalidUtf8;
    }
    const out = try allocator.alloc(u8, total);
    errdefer allocator.free(out);
    var pos: usize = 0;
    for (codepoints.items) |cp| {
        const n = std.unicode.utf8Encode(cp, out[pos..]) catch return error.InvalidUtf8;
        pos += n;
    }
    return out;
}

/// NFKD-normalizes `input` into `buf`. Returns the number of bytes written.
/// If the normalized form does not fit, returns `error.NoSpaceLeft`.
pub fn normalizeInto(buf: []u8, input: []const u8) error{ InvalidUtf8, NoSpaceLeft }!usize {
    // Bounded stack path for small inputs (mnemonics/passphrases).
    var codepoints_buf: [256]u21 = undefined;
    var cp_len: usize = 0;

    const view = std.unicode.Utf8View.init(input) catch return error.InvalidUtf8;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        cp_len = try decomposeOneBounded(&codepoints_buf, cp_len, cp);
    }

    const codepoints = codepoints_buf[0..cp_len];
    canonicalOrder(codepoints);

    var pos: usize = 0;
    for (codepoints) |cp| {
        const n = std.unicode.utf8CodepointSequenceLength(cp) catch return error.InvalidUtf8;
        if (pos + n > buf.len) return error.NoSpaceLeft;
        const written = std.unicode.utf8Encode(cp, buf[pos..]) catch return error.InvalidUtf8;
        pos += written;
    }
    return pos;
}

fn decomposeOneBounded(buf: []u21, len: usize, cp: u21) error{NoSpaceLeft}!usize {
    if (cp >= SBase and cp < SBase + SCount) {
        const s_index = cp - SBase;
        const l = LBase + s_index / NCount;
        const v = VBase + (s_index % NCount) / TCount;
        const t = TBase + s_index % TCount;
        if (len + 2 + @as(usize, @intFromBool(t != TBase)) > buf.len) return error.NoSpaceLeft;
        buf[len] = l;
        buf[len + 1] = v;
        var n: usize = 2;
        if (t != TBase) {
            buf[len + 2] = t;
            n = 3;
        }
        return len + n;
    }

    var lo: usize = 0;
    var hi: usize = data.entries.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const e = data.entries[mid];
        if (e.cp < cp) {
            lo = mid + 1;
        } else if (e.cp > cp) {
            hi = mid;
        } else {
            const start: usize = e.offset;
            const end: usize = start + e.len;
            const seq = data.data[start..end];
            if (len + seq.len > buf.len) return error.NoSpaceLeft;
            for (seq, 0..) |dcp, i| buf[len + i] = dcp;
            return len + seq.len;
        }
    }
    if (len >= buf.len) return error.NoSpaceLeft;
    buf[len] = cp;
    return len + 1;
}

test "nfkd decomposes compatibility forms and composes order" {
    const allocator = std.testing.allocator;
    // U+212B ANGSTROM SIGN -> A + combining ring above
    const a = try normalizeAlloc(allocator, "\u{212B}");
    defer allocator.free(a);
    try std.testing.expectEqualSlices(u8, "A\u{030A}", a);

    // Fullwidth A -> A
    const b = try normalizeAlloc(allocator, "\u{FF21}");
    defer allocator.free(b);
    try std.testing.expectEqualSlices(u8, "A", b);

    // Hangul syllable 가 (U+AC00) -> ᄀ ᅡ
    const c = try normalizeAlloc(allocator, "\u{AC00}");
    defer allocator.free(c);
    try std.testing.expectEqualSlices(u8, "\u{1100}\u{1161}", c);
}
