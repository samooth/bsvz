//! Small stdlib compatibility shims for Zig 0.16/0.17 and 0.18-dev.

const std = @import("std");

/// Unmanaged ArrayList across Zig versions.
/// 0.16/0.17: std.ArrayListUnmanaged (alias to ArrayList). 0.18+: std.ArrayList.
pub fn ArrayList(comptime T: type) type {
    if (@hasDecl(std, "ArrayListUnmanaged")) return std.ArrayListUnmanaged(T);
    return std.ArrayList(T);
}

/// Managed-style AutoHashMap wrapper that works on Zig 0.16/0.17 (managed
/// AutoHashMap) and 0.18-dev (where AutoHashMap is unmanaged).
pub fn AutoHashMap(comptime K: type, comptime V: type) type {
    if (@hasDecl(std, "ArrayListUnmanaged")) {
        // 0.16/0.17: std.AutoHashMap is managed.
        return std.AutoHashMap(K, V);
    }
    // 0.18-dev: std.AutoHashMap is unmanaged; wrap it with stored allocator.
    return struct {
        const Inner = std.AutoHashMap(K, V);
        inner: Inner = .empty,
        allocator: std.mem.Allocator,

        pub const Iterator = Inner.Iterator;
        pub const Entry = Inner.Entry;
        pub const KV = Inner.KV;
        pub const GetOrPutResult = Inner.GetOrPutResult;

        pub fn init(allocator: std.mem.Allocator) @This() {
            return .{ .inner = .empty, .allocator = allocator };
        }

        pub fn deinit(self: *@This()) void {
            self.inner.deinit(self.allocator);
        }

        pub fn put(self: *@This(), key: K, value: V) !void {
            try self.inner.put(self.allocator, key, value);
        }

        pub fn getOrPut(self: *@This(), key: K) !GetOrPutResult {
            return self.inner.getOrPut(self.allocator, key);
        }

        pub fn getOrPutAdapted(self: *@This(), key: anytype, ctx: anytype) !Inner.GetOrPutResult {
            return self.inner.getOrPutAdapted(self.allocator, key, ctx);
        }

        pub fn get(self: *const @This(), key: K) ?V {
            return self.inner.get(key);
        }

        pub fn getPtr(self: *const @This(), key: K) ?*V {
            return @constCast(&self.inner).getPtr(key);
        }

        pub fn contains(self: *const @This(), key: K) bool {
            return self.inner.contains(key);
        }

        pub fn iterator(self: *const @This()) Iterator {
            return @constCast(&self.inner).iterator();
        }

        pub fn count(self: *const @This()) usize {
            return self.inner.count();
        }

        pub fn remove(self: *@This(), key: K) bool {
            return self.inner.remove(key);
        }

        pub fn fetchSwapRemove(self: *@This(), key: K) ?KV {
            return self.inner.fetchSwapRemove(key);
        }

        pub fn clone(self: *const @This()) !@This() {
            return .{ .inner = try self.inner.clone(self.allocator), .allocator = self.allocator };
        }

        pub fn clearRetainingCapacity(self: *@This()) void {
            self.inner.clearRetainingCapacity();
        }

        pub fn keyIterator(self: *const @This()) Inner.KeyIterator {
            return self.inner.keyIterator();
        }

        pub fn valueIterator(self: *const @This()) Inner.ValueIterator {
            return self.inner.valueIterator();
        }
    };
}
