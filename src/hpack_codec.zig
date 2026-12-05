//! HPACK low-level primitives (RFC 7541), vendored and dependency-free.
//!
//! This is the self-contained subset of the codec that `hpack.zig` builds its
//! split-direction `Decoder`/`Encoder` on top of:
//!   * `StaticTable`  — the 61-entry RFC 7541 Appendix A table + lookups.
//!   * `DynamicTable` — FIFO-evicted dynamic table (size = name + value + 32).
//!   * `encodeInteger`/`decodeInteger` — prefix-bit integer coding (§5.1).
//!   * `encodeString`/`decodeString`   — length-prefixed strings, with the
//!     Huffman flag honored automatically.
//!   * `HuffmanCodec` — RFC 7541 Appendix B codes/lengths + encode/decode.
//!
//! The combined-table `HpackContext` / `encodeHeaders` / `decodeHeaders` from
//! the upstream source are deliberately NOT vendored: they share one dynamic
//! table across both directions, which corrupts indices under real
//! multiplexing (RFC 7541 §3.2 requires separate encoder/decoder tables).
//! `hpack.zig` owns that split instead.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;

/// HPACK static table entries (RFC 7541 Appendix A). Index 1-61 are
/// pre-defined header name/value pairs.
pub const StaticTable = struct {
    pub const Entry = struct { name: []const u8, value: []const u8 };

    const raw_entries = [_]Entry{
        .{ .name = ":authority", .value = "" }, // 1
        .{ .name = ":method", .value = "GET" }, // 2
        .{ .name = ":method", .value = "POST" }, // 3
        .{ .name = ":path", .value = "/" }, // 4
        .{ .name = ":path", .value = "/index.html" }, // 5
        .{ .name = ":scheme", .value = "http" }, // 6
        .{ .name = ":scheme", .value = "https" }, // 7
        .{ .name = ":status", .value = "200" }, // 8
        .{ .name = ":status", .value = "204" }, // 9
        .{ .name = ":status", .value = "206" }, // 10
        .{ .name = ":status", .value = "304" }, // 11
        .{ .name = ":status", .value = "400" }, // 12
        .{ .name = ":status", .value = "404" }, // 13
        .{ .name = ":status", .value = "500" }, // 14
        .{ .name = "accept-charset", .value = "" }, // 15
        .{ .name = "accept-encoding", .value = "gzip, deflate" }, // 16
        .{ .name = "accept-language", .value = "" }, // 17
        .{ .name = "accept-ranges", .value = "" }, // 18
        .{ .name = "accept", .value = "" }, // 19
        .{ .name = "access-control-allow-origin", .value = "" }, // 20
        .{ .name = "age", .value = "" }, // 21
        .{ .name = "allow", .value = "" }, // 22
        .{ .name = "authorization", .value = "" }, // 23
        .{ .name = "cache-control", .value = "" }, // 24
        .{ .name = "content-disposition", .value = "" }, // 25
        .{ .name = "content-encoding", .value = "" }, // 26
        .{ .name = "content-language", .value = "" }, // 27
        .{ .name = "content-length", .value = "" }, // 28
        .{ .name = "content-location", .value = "" }, // 29
        .{ .name = "content-range", .value = "" }, // 30
        .{ .name = "content-type", .value = "" }, // 31
        .{ .name = "cookie", .value = "" }, // 32
        .{ .name = "date", .value = "" }, // 33
        .{ .name = "etag", .value = "" }, // 34
        .{ .name = "expect", .value = "" }, // 35
        .{ .name = "expires", .value = "" }, // 36
        .{ .name = "from", .value = "" }, // 37
        .{ .name = "host", .value = "" }, // 38
        .{ .name = "if-match", .value = "" }, // 39
        .{ .name = "if-modified-since", .value = "" }, // 40
        .{ .name = "if-none-match", .value = "" }, // 41
        .{ .name = "if-range", .value = "" }, // 42
        .{ .name = "if-unmodified-since", .value = "" }, // 43
        .{ .name = "last-modified", .value = "" }, // 44
        .{ .name = "link", .value = "" }, // 45
        .{ .name = "location", .value = "" }, // 46
        .{ .name = "max-forwards", .value = "" }, // 47
        .{ .name = "proxy-authenticate", .value = "" }, // 48
        .{ .name = "proxy-authorization", .value = "" }, // 49
        .{ .name = "range", .value = "" }, // 50
        .{ .name = "referer", .value = "" }, // 51
        .{ .name = "refresh", .value = "" }, // 52
        .{ .name = "retry-after", .value = "" }, // 53
        .{ .name = "server", .value = "" }, // 54
        .{ .name = "set-cookie", .value = "" }, // 55
        .{ .name = "strict-transport-security", .value = "" }, // 56
        .{ .name = "transfer-encoding", .value = "" }, // 57
        .{ .name = "user-agent", .value = "" }, // 58
        .{ .name = "vary", .value = "" }, // 59
        .{ .name = "via", .value = "" }, // 60
        .{ .name = "www-authenticate", .value = "" }, // 61
    };

    const blob_len = blk: {
        @setEvalBranchQuota(100_000);
        var total: usize = 1; // byte 0 reserved as empty-slice anchor `< static_blob.len`
        for (raw_entries) |e| total += e.name.len + e.value.len;
        break :blk total;
    };

    /// Single contiguous `.rodata` backing array for all 61 RFC 7541 static
    /// header names and values so `isStaticSlice` is an O(1) range check.
    pub const static_blob: [blob_len]u8 = blk: {
        @setEvalBranchQuota(200_000);
        var b: [blob_len]u8 = @splat(0);
        var pos: usize = 1;
        for (raw_entries) |e| {
            @memcpy(b[pos .. pos + e.name.len], e.name);
            pos += e.name.len;
            if (e.value.len > 0) {
                @memcpy(b[pos .. pos + e.value.len], e.value);
                pos += e.value.len;
            }
        }
        break :blk b;
    };

    pub const entries: [raw_entries.len]Entry = blk: {
        @setEvalBranchQuota(200_000);
        var t: [raw_entries.len]Entry = undefined;
        var pos: usize = 1;
        for (raw_entries, 0..) |e, i| {
            const n_start = pos;
            pos += e.name.len;
            const v_start = if (e.value.len == 0) 0 else pos;
            pos += e.value.len;
            t[i] = .{
                .name = static_blob[n_start .. n_start + e.name.len],
                .value = static_blob[v_start .. v_start + e.value.len],
            };
        }
        break :blk t;
    };

    /// Returns true when `s` points into `StaticTable.static_blob` (immortal
    /// `.rodata` memory that must never be passed to `Allocator.free`).
    pub inline fn isStaticSlice(s: []const u8) bool {
        const start = @intFromPtr(&static_blob[0]);
        const end = start + static_blob.len;
        const p = @intFromPtr(s.ptr);
        return p >= start and p < end;
    }

    const max_name_len = blk: {
        var m: usize = 0;
        for (entries) |e| m = @max(m, e.name.len);
        break :blk m;
    };

    const NameBucket = struct {
        indices: [12]u8 = undefined,
        len: u8 = 0,
    };

    /// Length-indexed lookup buckets for the 51 distinct static header names,
    /// preserving first-match order (`findName` checks only entries of the same
    /// length rather than scanning all 61 entries).
    const name_buckets = blk: {
        @setEvalBranchQuota(100_000);
        var buckets: [max_name_len + 1]NameBucket = @splat(.{});
        for (entries, 0..) |entry, i| {
            var dup = false;
            for (entries[0..i]) |prev| {
                if (mem.eql(u8, prev.name, entry.name)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            const l = entry.name.len;
            buckets[l].indices[buckets[l].len] = @intCast(i);
            buckets[l].len += 1;
        }
        break :blk buckets;
    };

    /// Looks up a header by index (1-based).
    pub fn get(index: usize) ?Entry {
        if (index == 0 or index > entries.len) return null;
        return entries[index - 1];
    }

    /// Finds the index of a header name (returns first match).
    pub fn findName(name: []const u8) ?usize {
        if (name.len > max_name_len) return null;
        const bucket = name_buckets[name.len];
        for (bucket.indices[0..bucket.len]) |idx| {
            if (std.ascii.eqlIgnoreCase(entries[idx].name, name)) {
                return @as(usize, idx) + 1;
            }
        }
        return null;
    }

    /// Exact lowercase fast path for `findName` when `lname` is already lowercase.
    pub fn findNameLower(lname: []const u8) ?usize {
        if (lname.len > max_name_len) return null;
        const bucket = name_buckets[lname.len];
        for (bucket.indices[0..bucket.len]) |idx| {
            if (mem.eql(u8, entries[idx].name, lname)) {
                return @as(usize, idx) + 1;
            }
        }
        return null;
    }

    const non_empty_indices = blk: {
        var count: usize = 0;
        for (entries) |e| if (e.value.len > 0) {
            count += 1;
        };
        var idxs: [count]u8 = undefined;
        var pos: usize = 0;
        for (entries, 0..) |e, i| if (e.value.len > 0) {
            idxs[pos] = @intCast(i);
            pos += 1;
        };
        break :blk idxs;
    };

    /// Finds the 1-based index of a header name+value pair, scanning only the
    /// 14 non-empty static entries when `value.len > 0`.
    pub fn findNameValue(name: []const u8, value: []const u8) ?usize {
        if (name.len > max_name_len) return null;
        if (value.len == 0) {
            // Every empty-valued static entry is the first occurrence of its name
            // EXCEPT `:method`, `:path`, `:scheme`, `:status`, `accept-encoding`
            // (none of which have an empty-valued duplicate).
            if (findName(name)) |idx1| {
                if (entries[idx1 - 1].value.len == 0) return idx1;
            }
            return null;
        }
        if (name.len != 5 and name.len != 7 and name.len != 15) return null;
        if (name[0] != ':' and name[0] != 'a' and name[0] != 'A') return null;
        for (non_empty_indices) |idx| {
            const entry = entries[idx];
            if (entry.value.len == value.len and entry.name.len == name.len and
                mem.eql(u8, entry.value, value) and std.ascii.eqlIgnoreCase(entry.name, name))
            {
                return @as(usize, idx) + 1;
            }
        }
        return null;
    }
};

fn hashExact(s: []const u8) u32 {
    var h: u32 = 2166136261;
    for (s) |b| {
        h ^= b;
        h *%= 16777619;
    }
    return h;
}

/// Dynamic table entry descriptor (kept for public compatibility).
pub const DynamicEntry = struct {
    name: []u8,
    value: []u8,

    pub fn size(self: DynamicEntry) usize {
        // RFC 7541: size = len(name) + len(value) + 32
        return self.name.len + self.value.len + 32;
    }
};

/// HPACK dynamic table with O(1) FIFO eviction backed by a contiguous circular
/// byte pool (`storage.len >= 2 * max_size`).
///
/// Mathematical Contiguity Guarantee:
/// Live entries satisfy `sum(name.len + value.len) + 32 * count <= max_size`.
/// When appending `str_len` bytes after evicting to fit `max_size`, total live
/// string bytes plus `str_len` is strictly `< max_size`. Wrapping `write_pos`
/// to `0` whenever `write_pos + str_len > storage.len` (>= `2 * max_size`)
/// guarantees `oldest.offset > max_size > str_len`, so `[0 .. str_len]` never
/// overlaps any live entry, every `name`/`value` slice stays contiguous, and
/// steady-state insertion + eviction perform **zero heap allocations/frees**.
pub const DynamicTable = struct {
    pub const Slot = struct {
        offset: u32,
        name_meta: u32,
        value_len: u32,
        name_hash: u32,

        const name_len_mask: u32 = (1 << 26) - 1;

        pub inline fn packMeta(name_len: usize, static_idx: u8) u32 {
            const sidx: u32 = if (static_idx <= 61 and name_len <= name_len_mask) static_idx else 0;
            return @as(u32, @intCast(name_len)) | (sidx << 26);
        }

        pub inline fn nameLen(self: Slot) usize {
            return self.name_meta & name_len_mask;
        }

        pub inline fn staticNameIdx(self: Slot) u8 {
            return @intCast(self.name_meta >> 26);
        }
    };

    const HashLink = struct {
        prev: u32 = no_slot,
        next: u32 = no_slot,
    };

    const no_slot: u32 = std.math.maxInt(u32);

    pub const Match = struct {
        /// 0-based dynamic index of an exact `(name, value)` match, if any.
        full: ?usize = null,
        /// 0-based dynamic index of a `name`-only match, if any.
        name_only: ?usize = null,
    };

    allocator: ?Allocator = null,
    slots: []Slot = &.{},
    storage: []u8 = &.{},
    /// Optional O(1) name-hash bucket table & intrusive doubly-linked slot
    /// chains, allocated only when `index_enabled == true` (outbound encoders).
    /// Inbound decoders leave `index_enabled == false` and pay 0 extra RAM/CPU.
    buckets: []u32 = &.{},
    hash_links: []HashLink = &.{},
    index_enabled: bool = false,
    /// Physical index of the newest entry (logical dynamic index 0).
    head: usize = 0,
    /// Number of live entries currently stored in `slots`.
    count: usize = 0,
    /// Next byte write position in `storage`.
    write_pos: usize = 0,
    current_size: usize = 0,
    max_size: usize = 4096, // Default per RFC 7541

    const Self = @This();

    pub fn init(allocator: Allocator) Self {
        return .{ .allocator = allocator };
    }

    pub fn initWithSize(allocator: Allocator, max_size: usize) Self {
        return .{ .allocator = allocator, .max_size = max_size };
    }

    pub fn deinitWithAllocator(self: *Self, gpa: Allocator) void {
        if (self.storage.len > 0) gpa.free(self.storage);
        if (self.slots.len > 0) gpa.free(self.slots);
        if (self.buckets.len > 0) gpa.free(self.buckets);
        if (self.hash_links.len > 0) gpa.free(self.hash_links);
        self.slots = &.{};
        self.storage = &.{};
        self.buckets = &.{};
        self.hash_links = &.{};
        self.head = 0;
        self.count = 0;
        self.write_pos = 0;
        self.current_size = 0;
    }

    pub fn deinit(self: *Self) void {
        if (self.allocator) |gpa| self.deinitWithAllocator(gpa);
    }

    fn hashInsert(self: *Self, phys: u32) void {
        const mask: u32 = @intCast(self.buckets.len - 1);
        const b = self.slots[phys].name_hash & mask;
        const old_head = self.buckets[b];
        self.hash_links[phys] = .{ .prev = no_slot, .next = old_head };
        if (old_head != no_slot) {
            self.hash_links[old_head].prev = phys;
        }
        self.buckets[b] = phys;
    }

    fn hashRemove(self: *Self, phys: u32) void {
        const link = self.hash_links[phys];
        if (link.prev != no_slot) {
            self.hash_links[link.prev].next = link.next;
        } else {
            const mask: u32 = @intCast(self.buckets.len - 1);
            const b = self.slots[phys].name_hash & mask;
            self.buckets[b] = link.next;
        }
        if (link.next != no_slot) {
            self.hash_links[link.next].prev = link.prev;
        }
        self.hash_links[phys] = .{};
    }

    fn clearAll(self: *Self) void {
        if (self.buckets.len > 0) @memset(self.buckets, no_slot);
        self.head = 0;
        self.count = 0;
        self.write_pos = 0;
        self.current_size = 0;
    }

    /// Adds a new entry to the beginning of the dynamic table using `gpa` only
    /// on initial/growth backing-pool allocation (zero allocations in steady state).
    pub fn addWithAllocator(self: *Self, gpa: Allocator, name: []const u8, value: []const u8) !void {
        return self.addWithStaticHint(gpa, name, value, null);
    }

    /// Like `addWithAllocator`, passing an optional pre-resolved `StaticTable`
    /// 1-based name index (`0` = known non-static, `1..61` = static match,
    /// `null` = resolve lazily) so `get()` borrows `.rodata` name slices.
    pub fn addWithStaticHint(self: *Self, gpa: Allocator, name: []const u8, value: []const u8, static_hint: ?u8) !void {
        const str_len = std.math.add(usize, name.len, value.len) catch {
            self.clearAll();
            return;
        };
        const entry_size = std.math.add(usize, str_len, 32) catch {
            self.clearAll();
            return;
        };

        // If a single entry is larger than max_size, RFC 7541 §4.4 empties the table.
        if (entry_size > self.max_size) {
            self.clearAll();
            return;
        }

        const full_storage = std.math.mul(usize, @max(self.max_size, 64), 2) catch return error.OutOfMemory;
        if (full_storage > std.math.maxInt(u32) or name.len > Slot.name_len_mask) return error.OutOfMemory;

        // Compute surviving count/bytes after eviction BEFORE allocating or
        // mutating live state so an `OutOfMemory` error leaves `self` intact.
        var surv_count = self.count;
        var surv_size = self.current_size;
        const old_slot_mask = self.slots.len -% 1;
        while (surv_count > 0 and surv_size > self.max_size - entry_size) {
            const oldest_phys = (self.head + surv_count - 1) & old_slot_mask;
            const oldest_sl = self.slots[oldest_phys];
            surv_size -= oldest_sl.nameLen() + @as(usize, oldest_sl.value_len) + 32;
            surv_count -= 1;
        }
        const surv_str_bytes = surv_size - surv_count * 32;
        const needed_str_bytes = surv_str_bytes + str_len;

        const fits_current_storage = blk: {
            if (self.storage.len == 0) break :blk false;
            if (surv_count == 0 or surv_str_bytes == 0) break :blk str_len <= self.storage.len;
            const surv_oldest = self.slots[(self.head + surv_count - 1) & old_slot_mask];
            const oldest_off: usize = surv_oldest.offset;
            if (self.write_pos > oldest_off) {
                break :blk (self.write_pos + str_len <= self.storage.len) or (str_len <= oldest_off);
            }
            break :blk self.write_pos + str_len <= oldest_off;
        };

        var new_storage_opt: ?[]u8 = if (!fits_current_storage) blk: {
            var cap: usize = if (self.storage.len == 0) 512 else self.storage.len;
            const min_cap = @min(full_storage, @max(needed_str_bytes *| 2, str_len));
            while (cap < min_cap or cap <= self.storage.len) {
                if (cap >= full_storage / 2) {
                    cap = full_storage;
                    break;
                }
                cap *= 2;
            }
            if (cap > full_storage) cap = full_storage;
            break :blk try gpa.alloc(u8, cap);
        } else null;
        errdefer if (new_storage_opt) |buf| gpa.free(buf);

        var new_slots_opt: ?[]Slot = if (surv_count == self.slots.len) blk: {
            const new_cap: usize = if (self.slots.len == 0)
                16
            else
                (std.math.mul(usize, self.slots.len, 2) catch return error.OutOfMemory);
            break :blk try gpa.alloc(Slot, new_cap);
        } else null;
        errdefer if (new_slots_opt) |s| gpa.free(s);

        const index_cap: usize = if (new_slots_opt) |ns| ns.len else self.slots.len;
        const need_index_alloc = self.index_enabled and index_cap >= 32 and (new_slots_opt != null or self.buckets.len != index_cap);
        var new_buckets_opt: ?[]u32 = if (need_index_alloc) try gpa.alloc(u32, index_cap) else null;
        errdefer if (new_buckets_opt) |b| gpa.free(b);
        var new_links_opt: ?[]HashLink = if (need_index_alloc) try gpa.alloc(HashLink, index_cap) else null;
        errdefer if (new_links_opt) |l| gpa.free(l);

        // Allocations succeeded — now commit evictions and buffer swaps infallibly.
        while (self.count > 0 and self.current_size > self.max_size - entry_size) {
            self.evictOne();
        }
        if (new_storage_opt) |new_storage| {
            new_storage_opt = null;
            var pos: usize = 0;
            var rev: usize = self.count;
            const slot_mask = self.slots.len -% 1;
            while (rev > 0) {
                rev -= 1;
                const phys = (self.head + rev) & slot_mask;
                const sl = &self.slots[phys];
                const sl_bytes: usize = sl.nameLen() + @as(usize, sl.value_len);
                @memcpy(new_storage[pos .. pos + sl_bytes], self.storage[sl.offset .. sl.offset + sl_bytes]);
                sl.offset = @intCast(pos);
                pos += sl_bytes;
            }
            if (self.storage.len > 0) gpa.free(self.storage);
            self.storage = new_storage;
            self.write_pos = pos;
        }
        if (new_slots_opt) |new_slots| {
            new_slots_opt = null;
            const slot_mask = self.slots.len -% 1;
            for (0..self.count) |i| {
                new_slots[i] = self.slots[(self.head + i) & slot_mask];
            }
            if (self.slots.len > 0) gpa.free(self.slots);
            self.slots = new_slots;
            self.head = 0;
        }
        if (new_buckets_opt) |new_buckets| {
            new_buckets_opt = null;
            const new_links = new_links_opt.?;
            new_links_opt = null;
            @memset(new_buckets, no_slot);
            if (self.buckets.len > 0) gpa.free(self.buckets);
            if (self.hash_links.len > 0) gpa.free(self.hash_links);
            self.buckets = new_buckets;
            self.hash_links = new_links;
            const slot_mask = self.slots.len - 1;
            var rev: usize = self.count;
            while (rev > 0) {
                rev -= 1;
                const phys: u32 = @intCast((self.head + rev) & slot_mask);
                self.hashInsert(phys);
            }
        }

        if (self.count == 0 or surv_str_bytes == 0 or self.write_pos + str_len > self.storage.len) {
            self.write_pos = 0;
        }
        const cur_slot_mask = self.slots.len - 1;
        if (self.count > 0 and surv_str_bytes > 0) {
            const oldest = self.slots[(self.head + self.count - 1) & cur_slot_mask];
            const oldest_start: usize = oldest.offset;
            const oldest_end: usize = oldest_start + oldest.nameLen() + oldest.value_len;
            std.debug.assert(self.write_pos + str_len <= oldest_start or self.write_pos >= oldest_end);
        }

        const off = self.write_pos;
        if (name.len > 0) @memcpy(self.storage[off .. off + name.len], name);
        if (value.len > 0) @memcpy(self.storage[off + name.len .. off + str_len], value);
        self.write_pos = off + str_len;

        const resolved_sidx: u8 = static_hint orelse
            if (StaticTable.findNameLower(name)) |idx| @intCast(idx) else 0;

        self.head = (self.head -% 1) & cur_slot_mask;
        self.slots[self.head] = .{
            .offset = @intCast(off),
            .name_meta = Slot.packMeta(name.len, resolved_sidx),
            .value_len = @intCast(value.len),
            .name_hash = hashExact(name),
        };
        if (self.buckets.len > 0) {
            self.hashInsert(@intCast(self.head));
        }
        self.count += 1;
        self.current_size += entry_size;
    }

    pub fn add(self: *Self, name: []const u8, value: []const u8) !void {
        return self.addWithStaticHint(self.allocator.?, name, value, null);
    }

    pub fn addWithStatic(self: *Self, name: []const u8, value: []const u8, static_hint: ?u8) !void {
        return self.addWithStaticHint(self.allocator.?, name, value, static_hint);
    }

    /// Evicts the oldest entry (logical index `count - 1`) in O(1) with zero frees.
    fn evictOne(self: *Self) void {
        if (self.count == 0) return;
        const tail = (self.head + self.count - 1) & (self.slots.len - 1);
        if (self.buckets.len > 0) {
            self.hashRemove(@intCast(tail));
        }
        const sl = self.slots[tail];
        self.count -= 1;
        self.current_size -= sl.nameLen() + @as(usize, sl.value_len) + 32;
        if (self.count == 0) {
            self.head = 0;
            self.write_pos = 0;
        }
    }

    /// Gets an entry by index (0-based within the dynamic table, newest first).
    pub fn get(self: *const Self, index: usize) ?StaticTable.Entry {
        if (index >= self.count) return null;
        const sl = self.slots[(self.head + index) & (self.slots.len - 1)];
        const n_off: usize = sl.offset;
        const n_len = sl.nameLen();
        const v_off: usize = n_off + n_len;
        const sidx = sl.staticNameIdx();
        return .{
            .name = if (sidx != 0) StaticTable.entries[sidx - 1].name else self.storage[n_off .. n_off + n_len],
            .value = self.storage[v_off .. v_off + sl.value_len],
        };
    }

    /// Searches the dynamic table (newest-first) for an exact `(name, value)`
    /// or `name`-only match.
    pub fn find(self: *const Self, name: []const u8, value: []const u8) Match {
        return self.findWithStatic(name, value, null);
    }

    pub fn findWithStatic(self: *const Self, name: []const u8, value: []const u8, static_hint: ?u8) Match {
        if (self.count == 0) return .{};
        const mask = self.slots.len - 1;
        if (self.buckets.len == self.slots.len) {
            const h = hashExact(name);
            var cur = self.buckets[h & mask];
            var name_only: ?usize = null;
            while (cur != no_slot) {
                const sl = self.slots[cur];
                const name_eq = if (static_hint) |sh|
                    (if (sh != 0) sl.staticNameIdx() == sh else (sl.staticNameIdx() == 0 and sl.nameLen() == name.len and sl.name_hash == h and mem.eql(u8, self.storage[sl.offset .. sl.offset + name.len], name)))
                else
                    (sl.nameLen() == name.len and sl.name_hash == h and mem.eql(u8, self.storage[sl.offset .. sl.offset + name.len], name));
                if (name_eq) {
                    const logical_idx = (@as(usize, cur) -% self.head) & mask;
                    if (name_only == null) name_only = logical_idx;
                    if (sl.value_len == value.len) {
                        const v_off: usize = @as(usize, sl.offset) + sl.nameLen();
                        if (mem.eql(u8, self.storage[v_off .. v_off + sl.value_len], value)) {
                            return .{ .full = logical_idx, .name_only = name_only };
                        }
                    }
                }
                cur = self.hash_links[cur].next;
            }
            return .{ .full = null, .name_only = name_only };
        }
        var name_only: ?usize = null;
        if (static_hint) |sh| {
            if (sh != 0) {
                for (0..self.count) |i| {
                    const sl = self.slots[(self.head + i) & mask];
                    if (sl.staticNameIdx() != sh) continue;
                    if (name_only == null) name_only = i;
                    if (sl.value_len == value.len) {
                        const v_off: usize = @as(usize, sl.offset) + sl.nameLen();
                        if (mem.eql(u8, self.storage[v_off .. v_off + sl.value_len], value)) {
                            return .{ .full = i, .name_only = name_only };
                        }
                    }
                }
                return .{ .full = null, .name_only = name_only };
            }
        }
        const h = hashExact(name);
        for (0..self.count) |i| {
            const sl = self.slots[(self.head + i) & mask];
            if (sl.nameLen() != name.len or sl.name_hash != h) continue;
            const n_off: usize = sl.offset;
            if (!mem.eql(u8, self.storage[n_off .. n_off + name.len], name)) continue;
            if (name_only == null) name_only = i;
            if (sl.value_len == value.len) {
                const v_off: usize = n_off + name.len;
                if (mem.eql(u8, self.storage[v_off .. v_off + sl.value_len], value)) {
                    return .{ .full = i, .name_only = name_only };
                }
            }
        }
        return .{ .full = null, .name_only = name_only };
    }

    /// Updates the maximum size and evicts entries if needed.
    pub fn setMaxSize(self: *Self, new_max: usize) void {
        self.max_size = new_max;
        while (self.current_size > self.max_size and self.count > 0) {
            self.evictOne();
        }
    }

    pub fn len(self: *const Self) usize {
        return self.count;
    }
};

/// Encodes an integer with the given prefix bits. `prefix_bits`: bits available
/// in the first byte (1-8). Returns the number of bytes written to `out`.
pub fn encodeInteger(value: u64, prefix_bits: u4, out: []u8) !usize {
    std.debug.assert(prefix_bits >= 1 and prefix_bits <= 8);
    const max_prefix: u64 = (@as(u64, 1) << prefix_bits) - 1;

    if (value < max_prefix) {
        if (out.len < 1) return error.BufferTooSmall;
        out[0] = @intCast(value);
        return 1;
    }

    if (out.len < 1) return error.BufferTooSmall;
    out[0] = @intCast(max_prefix);

    var remaining = value - max_prefix;
    var i: usize = 1;

    while (remaining >= 128) {
        if (i >= out.len) return error.BufferTooSmall;
        out[i] = @intCast((remaining & 0x7F) | 0x80);
        remaining >>= 7;
        i += 1;
    }

    if (i >= out.len) return error.BufferTooSmall;
    out[i] = @intCast(remaining);
    return i + 1;
}

/// Decodes an integer with the given prefix bits. Returns the value and the
/// number of bytes consumed.
pub fn decodeInteger(data: []const u8, prefix_bits: u4) !struct { value: u64, len: usize } {
    std.debug.assert(prefix_bits >= 1 and prefix_bits <= 8);
    if (data.len == 0) return error.UnexpectedEof;

    const max_prefix: u64 = (@as(u64, 1) << prefix_bits) - 1;
    const first_byte_mask: u8 = @intCast(max_prefix);

    var value: u64 = data[0] & first_byte_mask;

    if (value < max_prefix) {
        return .{ .value = value, .len = 1 };
    }

    var i: usize = 1;
    var m: u6 = 0;

    while (i < data.len) {
        const b = data[i];
        // RFC 7541 §5.1: a continuation whose accumulated value does not fit is
        // malformed. Shift and add are BOTH checked — with plain `<<`/`+=` a
        // crafted integer (~10 continuation bytes) overflows u64 and panics in
        // safe builds, i.e. any peer could crash us via a HEADERS block.
        const chunk: u64 = b & 0x7F;
        const shifted = std.math.shlExact(u64, chunk, m) catch return error.IntegerOverflow;
        value = std.math.add(u64, value, shifted) catch return error.IntegerOverflow;
        i += 1;

        if (b & 0x80 == 0) {
            return .{ .value = value, .len = i };
        }

        // Guard before bumping `m`: m is u6, so `m += 7` past 63 would itself
        // overflow. 63 bits of continuation is already more than any real value.
        if (m >= 63) return error.IntegerOverflow;
        m += 7;
    }

    return error.UnexpectedEof;
}

/// Encodes a string (with optional Huffman encoding), writing directly into
/// `out` without allocating a temporary Huffman buffer.
pub fn encodeString(str: []const u8, use_huffman: bool, allocator: Allocator, out: *std.ArrayList(u8)) !void {
    if (use_huffman) {
        try encodeStringHuffman(str, huffmanLen(str), allocator, out);
    } else {
        try encodeStringRaw(str, allocator, out);
    }
}

/// Encodes a string using Huffman iff strictly shorter than raw (RFC 7541 §5.2),
/// computing `huffmanLen` once and writing directly into `out`.
pub fn encodeStringShortest(str: []const u8, allocator: Allocator, out: *std.ArrayList(u8)) !void {
    return encodeStringWithHuffmanLen(str, huffmanLen(str), allocator, out);
}

/// Like `encodeStringShortest`, reusing a caller-precomputed `hlen == huffmanLen(str)`.
pub fn encodeStringWithHuffmanLen(str: []const u8, hlen: usize, allocator: Allocator, out: *std.ArrayList(u8)) !void {
    if (hlen < str.len) {
        try encodeStringHuffman(str, hlen, allocator, out);
    } else {
        try encodeStringRaw(str, allocator, out);
    }
}

fn encodeStringRaw(str: []const u8, allocator: Allocator, out: *std.ArrayList(u8)) !void {
    var len_buf: [11]u8 = undefined;
    const len_bytes = try encodeInteger(str.len, 7, &len_buf);
    try out.ensureUnusedCapacity(allocator, len_bytes + str.len);
    out.appendSliceAssumeCapacity(len_buf[0..len_bytes]);
    out.appendSliceAssumeCapacity(str);
}

fn encodeStringHuffman(str: []const u8, hlen: usize, allocator: Allocator, out: *std.ArrayList(u8)) !void {
    var len_buf: [11]u8 = undefined;
    const len_bytes = try encodeInteger(hlen, 7, &len_buf);
    len_buf[0] |= 0x80; // Set Huffman flag.
    try out.ensureUnusedCapacity(allocator, len_bytes + hlen);
    out.appendSliceAssumeCapacity(len_buf[0..len_bytes]);
    const dst = out.addManyAsSliceAssumeCapacity(hlen);
    HuffmanCodec.encodeInto(str, dst);
}

/// Decodes a string (handles Huffman encoding automatically).
pub fn decodeString(data: []const u8, allocator: Allocator) !struct { value: []u8, len: usize } {
    if (data.len == 0) return error.UnexpectedEof;

    const huffman = (data[0] & 0x80) != 0;
    const len_result = try decodeInteger(data, 7);
    // Bound the declared length against what is actually left BEFORE narrowing
    // it to usize or adding it to the prefix length. `decodeInteger` yields up
    // to 2^64-1, and the old `data.len < len + str_len` check did that add
    // first: a crafted prefix wrapped it, so the check passed and, in a safe
    // build, the add itself panicked — an integer-overflow abort reachable from
    // one 12-byte HEADERS block, i.e. any peer could kill the process.
    // Comparing on the u64 also keeps the @intCast in range on a 32-bit usize.
    const remaining = data.len - len_result.len; // decodeInteger consumed <= data.len
    if (len_result.value > remaining) return error.UnexpectedEof;
    const str_len: usize = @intCast(len_result.value);
    const total_len = len_result.len + str_len;

    const str_data = data[len_result.len..total_len];

    if (huffman) {
        const decoded = try HuffmanCodec.decode(str_data, allocator);
        return .{ .value = decoded, .len = total_len };
    } else {
        const copy = try allocator.dupe(u8, str_data);
        return .{ .value = copy, .len = total_len };
    }
}

/// Huffman codec for HPACK encoding/decoding. Codes and lengths are from
/// RFC 7541 Appendix B.
pub const HuffmanCodec = struct {
    const codes = [256]u32{
        0x1ff8,    0x7fffd8,  0xfffffe2,  0xfffffe3, 0xfffffe4, 0xfffffe5,  0xfffffe6,  0xfffffe7,
        0xfffffe8, 0xffffea,  0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb,  0xfffffec,
        0xfffffed, 0xfffffee, 0xfffffef,  0xffffff0, 0xffffff1, 0xffffff2,  0x3ffffffe, 0xffffff3,
        0xffffff4, 0xffffff5, 0xffffff6,  0xffffff7, 0xffffff8, 0xffffff9,  0xffffffa,  0xffffffb,
        0x14,      0x3f8,     0x3f9,      0xffa,     0x1ff9,    0x15,       0xf8,       0x7fa,
        0x3fa,     0x3fb,     0xf9,       0x7fb,     0xfa,      0x16,       0x17,       0x18,
        0x0,       0x1,       0x2,        0x19,      0x1a,      0x1b,       0x1c,       0x1d,
        0x1e,      0x1f,      0x5c,       0xfb,      0x7ffc,    0x20,       0xffb,      0x3fc,
        0x1ffa,    0x21,      0x5d,       0x5e,      0x5f,      0x60,       0x61,       0x62,
        0x63,      0x64,      0x65,       0x66,      0x67,      0x68,       0x69,       0x6a,
        0x6b,      0x6c,      0x6d,       0x6e,      0x6f,      0x70,       0x71,       0x72,
        0xfc,      0x73,      0xfd,       0x1ffb,    0x7fff0,   0x1ffc,     0x3ffc,     0x22,
        0x7ffd,    0x3,       0x23,       0x4,       0x24,      0x5,        0x25,       0x26,
        0x27,      0x6,       0x74,       0x75,      0x28,      0x29,       0x2a,       0x7,
        0x2b,      0x76,      0x2c,       0x8,       0x9,       0x2d,       0x77,       0x78,
        0x79,      0x7a,      0x7b,       0x7ffe,    0x7fc,     0x3ffd,     0x1ffd,     0xffffffc,
        0xfffe6,   0x3fffd2,  0xfffe7,    0xfffe8,   0x3fffd3,  0x3fffd4,   0x3fffd5,   0x7fffd9,
        0x3fffd6,  0x7fffda,  0x7fffdb,   0x7fffdc,  0x7fffdd,  0x7fffde,   0xffffeb,   0x7fffdf,
        0xffffec,  0xffffed,  0x3fffd7,   0x7fffe0,  0xffffee,  0x7fffe1,   0x7fffe2,   0x7fffe3,
        0x7fffe4,  0x1fffdc,  0x3fffd8,   0x7fffe5,  0x3fffd9,  0x7fffe6,   0x7fffe7,   0xffffef,
        0x3fffda,  0x1fffdd,  0xfffe9,    0x3fffdb,  0x3fffdc,  0x7fffe8,   0x7fffe9,   0x1fffde,
        0x7fffea,  0x3fffdd,  0x3fffde,   0xfffff0,  0x1fffdf,  0x3fffdf,   0x7fffeb,   0x7fffec,
        0x1fffe0,  0x1fffe1,  0x3fffe0,   0x1fffe2,  0x7fffed,  0x3fffe1,   0x7fffee,   0x7fffef,
        0xfffea,   0x3fffe2,  0x3fffe3,   0x3fffe4,  0x7ffff0,  0x3fffe5,   0x3fffe6,   0x7ffff1,
        0x3ffffe0, 0x3ffffe1, 0xfffeb,    0x7fff1,   0x3fffe7,  0x7ffff2,   0x3fffe8,   0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4,  0x7ffffde, 0x7ffffdf, 0x3ffffe5,  0xfffff1,   0x1ffffed,
        0x7fff2,   0x1fffe3,  0x3ffffe6,  0x7ffffe0, 0x7ffffe1, 0x3ffffe7,  0x7ffffe2,  0xfffff2,
        0x1fffe4,  0x1fffe5,  0x3ffffe8,  0x3ffffe9, 0xffffffd, 0x7ffffe3,  0x7ffffe4,  0x7ffffe5,
        0xfffec,   0xfffff3,  0xfffed,    0x1fffe6,  0x3fffe9,  0x1fffe7,   0x1fffe8,   0x7ffff3,
        0x3fffea,  0x3fffeb,  0x1ffffee,  0x1ffffef, 0xfffff4,  0xfffff5,   0x3ffffea,  0x7ffff4,
        0x3ffffeb, 0x7ffffe6, 0x3ffffec,  0x3ffffed, 0x7ffffe7, 0x7ffffe8,  0x7ffffe9,  0x7ffffea,
        0x7ffffeb, 0xffffffe, 0x7ffffec,  0x7ffffed, 0x7ffffee, 0x7ffffef,  0x7fffff0,  0x3ffffee,
    };

    const lengths = [256]u5{
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6,  10, 10, 12, 13, 6,  8,  11, 10, 10, 8,  11, 8,  6,  6,  6,
        5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8,  15, 6,  12, 10,
        13, 6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
        7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8,  13, 19, 13, 14, 6,
        15, 5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
        6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7,  15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    };

    /// Encodes `data` into `out`, which MUST have exact length `huffmanLen(data)`.
    /// Writes directly with zero heap allocations.
    pub fn encodeInto(data: []const u8, out: []u8) void {
        var bit_buffer: u64 = 0;
        var bit_count: u6 = 0;
        var pos: usize = 0;

        for (data) |byte| {
            const code = codes[byte];
            const len = lengths[byte];

            bit_buffer = (bit_buffer << len) | code;
            bit_count += len;

            if (bit_count >= 32) {
                bit_count -= 32;
                std.mem.writeInt(u32, out[pos..][0..4], @truncate(bit_buffer >> bit_count), .big);
                pos += 4;
            }
        }

        while (bit_count >= 8) {
            bit_count -= 8;
            out[pos] = @truncate(bit_buffer >> bit_count);
            pos += 1;
        }

        if (bit_count > 0) {
            const pad_bits: u6 = 8 - bit_count;
            bit_buffer = (bit_buffer << pad_bits) | ((@as(u64, 1) << pad_bits) - 1);
            out[pos] = @truncate(bit_buffer);
            pos += 1;
        }
        std.debug.assert(pos == out.len);
    }

    /// Encodes data using Huffman coding.
    pub fn encode(data: []const u8, allocator: Allocator) ![]u8 {
        const out = try allocator.alloc(u8, huffmanLen(data));
        encodeInto(data, out);
        return out;
    }

    const flag_emit: u8 = 1 << 0;
    const flag_accept: u8 = 1 << 1;
    const flag_fail: u8 = 1 << 2;

    const NibbleTrans = struct {
        next_state: u8,
        sym: u8,
        flags: u8,
        _pad: u8 = 0,
    };

    /// Comptime-built RFC 7541 Appendix B 4-bit nibble DFA (`256 states × 16`
    /// transitions = 16 KiB in `.rodata`). Because the shortest Huffman code is
    /// 5 bits (`> 4`), every nibble emits at most 1 symbol, decoding each input
    /// byte in exactly 2 table lookups with zero inner loops or bit-length scans
    /// while validating EOS / <=7-bit all-1s padding via `flag_accept` / `flag_fail`.
    const nibble_table: [256][16]NibbleTrans = blk: {
        @setEvalBranchQuota(400_000);
        const invalid_node: u16 = 0xffff;
        const TrieNode = struct {
            child: [2]u16 = .{ invalid_node, invalid_node },
            is_leaf: bool = false,
            is_eos: bool = false,
            sym: u8 = 0,
            state_id: u16 = invalid_node,
        };

        var nodes: [600]TrieNode = @splat(.{});
        var node_count: u16 = 1; // 0 = root

        // Insert all 256 byte symbols.
        for (codes, 0..) |code, sym| {
            const len = lengths[sym];
            var cur: u16 = 0;
            var shift: u8 = len;
            while (shift > 0) {
                shift -= 1;
                const bit: u1 = @intCast((code >> @intCast(shift)) & 1);
                if (nodes[cur].child[bit] == invalid_node) {
                    nodes[cur].child[bit] = node_count;
                    node_count += 1;
                }
                cur = nodes[cur].child[bit];
            }
            if (nodes[cur].is_leaf) @compileError("Duplicate Huffman code");
            nodes[cur].is_leaf = true;
            nodes[cur].sym = @intCast(sym);
        }

        // Insert 30-bit all-1s EOS symbol (0x3fffffff).
        {
            var cur: u16 = 0;
            for (0..30) |_| {
                if (nodes[cur].child[1] == invalid_node) {
                    nodes[cur].child[1] = node_count;
                    node_count += 1;
                }
                cur = nodes[cur].child[1];
            }
            nodes[cur].is_leaf = true;
            nodes[cur].is_eos = true;
        }

        // Assign compact state IDs `0..255` to every internal node (`0` = root).
        var internal_to_node: [256]u16 = @splat(invalid_node);
        var state_count: u16 = 0;
        for (0..node_count) |idx| {
            if (!nodes[idx].is_leaf) {
                nodes[idx].state_id = state_count;
                internal_to_node[state_count] = @intCast(idx);
                state_count += 1;
            }
        }
        if (state_count != 256) @compileError("Expected exactly 256 internal Huffman states");

        // Mark accepting states: root (depth 0) + all-1s EOS prefix of depth 1..7.
        var accepting: [256]bool = @splat(false);
        {
            var cur: u16 = 0;
            accepting[nodes[cur].state_id] = true;
            for (0..7) |_| {
                cur = nodes[cur].child[1];
                if (cur == invalid_node or nodes[cur].is_leaf) @compileError("Unexpected short EOS");
                accepting[nodes[cur].state_id] = true;
            }
        }

        // Build 256 × 16 nibble transition table.
        var tbl: [256][16]NibbleTrans = undefined;
        for (0..256) |st| {
            const start_node = internal_to_node[st];
            for (0..16) |nib| {
                var cur: u16 = start_node;
                var emit_sym: u8 = 0;
                var flags: u8 = 0;
                for (0..4) |bi| {
                    const bit: u1 = @intCast((nib >> @intCast(3 - bi)) & 1);
                    const child = nodes[cur].child[bit];
                    if (child == invalid_node) {
                        flags = flag_fail;
                        break;
                    }
                    if (nodes[child].is_leaf) {
                        if (nodes[child].is_eos) {
                            flags = flag_fail;
                            break;
                        }
                        if ((flags & flag_emit) != 0) @compileError("Two symbols emitted in 4 bits");
                        emit_sym = nodes[child].sym;
                        flags |= flag_emit;
                        cur = 0; // reset to root for remaining bits in nibble
                    } else {
                        cur = child;
                    }
                }
                if ((flags & flag_fail) != 0) {
                    tbl[st][nib] = .{ .next_state = 0, .sym = 0, .flags = flag_fail };
                } else {
                    const next_st: u8 = @intCast(nodes[cur].state_id);
                    if (accepting[next_st]) flags |= flag_accept;
                    tbl[st][nib] = .{ .next_state = next_st, .sym = emit_sym, .flags = flags };
                }
            }
        }
        break :blk tbl;
    };

    /// Decodes Huffman-encoded `data` in a single pass into `out` via the 4-bit
    /// nibble DFA, validating codes and RFC 7541 §5.2 EOS padding.
    pub fn decodeBoundedInto(data: []const u8, out: []u8) !usize {
        if (data.len == 0) return 0;
        var pos: usize = 0;
        var state: u8 = 0;
        var accept: bool = true;

        // Branchless fast path when `out` has `>= floor(data.len * 8 / 5) + 1` bytes
        // (`flag_emit == 1`, so `pos += flags & flag_emit` advances without branches).
        const max_syms = (data.len *| 8) / 5;
        if (max_syms < std.math.maxInt(usize) and out.len >= max_syms + 1) {
            for (data) |byte| {
                const t1 = nibble_table[state][byte >> 4];
                out[pos] = t1.sym;
                pos += t1.flags & flag_emit;
                const t2 = nibble_table[t1.next_state][byte & 0x0f];
                out[pos] = t2.sym;
                pos += t2.flags & flag_emit;
                if (((t1.flags | t2.flags) & flag_fail) != 0) return error.InvalidHuffmanCode;
                state = t2.next_state;
                accept = (t2.flags & flag_accept) != 0;
            }
            if (!accept) return error.InvalidHuffmanPadding;
            return pos;
        }

        for (data) |byte| {
            const t1 = nibble_table[state][byte >> 4];
            if ((t1.flags & flag_fail) != 0) return error.InvalidHuffmanCode;
            if ((t1.flags & flag_emit) != 0) {
                if (pos >= out.len) return error.BufferTooSmall;
                out[pos] = t1.sym;
                pos += 1;
            }
            const t2 = nibble_table[t1.next_state][byte & 0x0f];
            if ((t2.flags & flag_fail) != 0) return error.InvalidHuffmanCode;
            if ((t2.flags & flag_emit) != 0) {
                if (pos >= out.len) return error.BufferTooSmall;
                out[pos] = t2.sym;
                pos += 1;
            }
            state = t2.next_state;
            accept = (t2.flags & flag_accept) != 0;
        }

        if (!accept) return error.InvalidHuffmanPadding;
        return pos;
    }

    /// Decodes `data` that was already validated by `decodeLengthOnly` into an
    /// exact-length `out` slice (`out.len == needed`).
    pub fn decodeExactInto(data: []const u8, out: []u8) void {
        var pos: usize = 0;
        var state: u8 = 0;
        var i: usize = 0;
        while (i < data.len and pos + 2 <= out.len) : (i += 1) {
            const byte = data[i];
            const t1 = nibble_table[state][byte >> 4];
            out[pos] = t1.sym;
            pos += t1.flags & flag_emit;
            const t2 = nibble_table[t1.next_state][byte & 0x0f];
            out[pos] = t2.sym;
            pos += t2.flags & flag_emit;
            state = t2.next_state;
        }
        for (data[i..]) |byte| {
            const t1 = nibble_table[state][byte >> 4];
            if ((t1.flags & flag_emit) != 0) {
                out[pos] = t1.sym;
                pos += 1;
            }
            const t2 = nibble_table[t1.next_state][byte & 0x0f];
            if ((t2.flags & flag_emit) != 0) {
                out[pos] = t2.sym;
                pos += 1;
            }
            state = t2.next_state;
        }
        std.debug.assert(pos == out.len);
    }

    /// Decodes Huffman-encoded data with a single exact allocation (zero
    /// intermediate `ArrayList` reallocations).
    pub fn decode(data: []const u8, allocator: Allocator) ![]u8 {
        if ((data.len *| 8) / 5 <= 512) {
            var stack: [513]u8 = undefined;
            const n = try decodeBoundedInto(data, &stack);
            return allocator.dupe(u8, stack[0..n]);
        }
        const needed = try decodeLengthOnly(data);
        const out = try allocator.alloc(u8, needed);
        decodeExactInto(data, out);
        return out;
    }

    /// Validates Huffman-encoded `data` (including EOS padding) and returns its
    /// exact decoded byte length with **zero heap allocations**.
    pub fn decodeLengthOnly(data: []const u8) !usize {
        var decoded_len: usize = 0;
        var state: u8 = 0;
        var accept: bool = true;

        for (data) |byte| {
            const t1 = nibble_table[state][byte >> 4];
            decoded_len += t1.flags & flag_emit;
            const t2 = nibble_table[t1.next_state][byte & 0x0f];
            decoded_len += t2.flags & flag_emit;
            if (((t1.flags | t2.flags) & flag_fail) != 0) return error.InvalidHuffmanCode;
            state = t2.next_state;
            accept = (t2.flags & flag_accept) != 0;
        }

        if (!accept) return error.InvalidHuffmanPadding;
        return decoded_len;
    }

    /// Decodes Huffman `data` into caller stack `scratch` when it fits, falling
    /// back to a single exact `allocator.alloc` only when `needed > scratch.len`.
    pub fn decodeIntoScratch(data: []const u8, scratch: []u8, allocator: Allocator) !struct { slice: []const u8, owned: ?[]u8 } {
        const needed = try decodeLengthOnly(data);
        if (needed > scratch.len) {
            const heap_slice = try allocator.alloc(u8, needed);
            decodeExactInto(data, heap_slice);
            return .{ .slice = heap_slice, .owned = heap_slice };
        }
        decodeExactInto(data, scratch[0..needed]);
        return .{ .slice = scratch[0..needed], .owned = null };
    }
};

/// Byte length `str` would occupy Huffman-encoded (RFC 7541 §5.2): the sum of
/// per-symbol code lengths in bits, rounded up to whole bytes (the EOS padding
/// fills the final partial byte). Cheap O(n) scan, no allocation — used to
/// decide whether Huffman is shorter than the raw string before encoding.
pub fn huffmanLen(str: []const u8) usize {
    var bits: usize = 0;
    for (str) |b| bits += HuffmanCodec.lengths[b];
    return (bits + 7) / 8;
}

test "Batch 2: canonical Huffman 256-byte round-trip and DynamicTable OOM preserves live entries" {
    const testing = std.testing;

    // Encode and decode all 256 byte values (including 28- and 30-bit Huffman symbols).
    var all_bytes: [256]u8 = undefined;
    for (0..256) |i| all_bytes[i] = @intCast(i);

    const enc_bytes = try HuffmanCodec.encode(&all_bytes, testing.allocator);
    defer testing.allocator.free(enc_bytes);
    try testing.expectEqual(huffmanLen(&all_bytes), enc_bytes.len);

    const decoded = try HuffmanCodec.decode(enc_bytes, testing.allocator);
    defer testing.allocator.free(decoded);
    try testing.expectEqualSlices(u8, &all_bytes, decoded);

    try testing.expectEqual(@as(usize, 256), try HuffmanCodec.decodeLengthOnly(enc_bytes));

    var scratch: [256]u8 = undefined;
    const dec_scratch = try HuffmanCodec.decodeIntoScratch(enc_bytes, &scratch, testing.allocator);
    defer if (dec_scratch.owned) |o| testing.allocator.free(o);
    try testing.expectEqual(@as(?[]u8, null), dec_scratch.owned);
    try testing.expectEqualSlices(u8, &all_bytes, dec_scratch.slice);

    // DynamicTable.addWithAllocator must preserve live entries if buffer growth OOMs.
    var dt: DynamicTable = .{ .max_size = 256 };
    defer dt.deinitWithAllocator(testing.allocator);
    try dt.addWithAllocator(testing.allocator, "x-keep", "alive");
    try testing.expectEqual(@as(usize, 1), dt.len());

    dt.setMaxSize(4096);
    var fail_alloc = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const big_val: [4000]u8 = @splat('v');
    try testing.expectError(error.OutOfMemory, dt.addWithAllocator(fail_alloc.allocator(), "x-huge", &big_val));
    try testing.expectEqual(@as(usize, 1), dt.len());
    const kept = dt.get(0).?;
    try testing.expectEqualStrings("x-keep", kept.name);
    try testing.expectEqualStrings("alive", kept.value);
}

test "CDN audit: DynamicTable uses power-of-2 slots and Huffman 4-bit nibble DFA enforces RFC 7541 §5.2" {
    const testing = std.testing;

    // 1. DynamicTable slot capacity starts at 16 and stays a power of 2 across growth.
    var dt: DynamicTable = .{ .max_size = 4096 };
    defer dt.deinitWithAllocator(testing.allocator);
    try dt.addWithAllocator(testing.allocator, "x-cdn", "edge-1");
    try testing.expect(std.math.isPowerOfTwo(dt.slots.len));
    try testing.expectEqual(@as(usize, 16), dt.slots.len);
    for (0..200) |i| {
        var nbuf: [16]u8 = undefined;
        var vbuf: [32]u8 = undefined;
        const nm = std.fmt.bufPrint(&nbuf, "x-h-{d}", .{i}) catch unreachable;
        const vl = std.fmt.bufPrint(&vbuf, "val-{d}", .{i}) catch unreachable;
        try dt.addWithAllocator(testing.allocator, nm, vl);
        try testing.expect(std.math.isPowerOfTwo(dt.slots.len));
        const m = dt.find(nm, vl);
        try testing.expectEqual(@as(?usize, 0), m.full);
    }

    // 2. Huffman 4-bit nibble DFA rejects EOS, >=8-bit padding, non-1 padding, and truncated symbols.
    var out_buf: [64]u8 = undefined;
    try testing.expectError(error.InvalidHuffmanPadding, HuffmanCodec.decodeBoundedInto(&.{0xff}, &out_buf));
    try testing.expectError(error.InvalidHuffmanPadding, HuffmanCodec.decodeLengthOnly(&.{0xff}));
    // '0' is 5-bit 00000; trailing 000 is non-1 padding.
    try testing.expectError(error.InvalidHuffmanPadding, HuffmanCodec.decodeBoundedInto(&.{0x00}, &out_buf));
    // 30-bit all-1s EOS symbol (0x3fffffff) in-stream -> InvalidHuffmanCode.
    try testing.expectError(error.InvalidHuffmanCode, HuffmanCodec.decodeBoundedInto(&.{ 0xff, 0xff, 0xff, 0xfc }, &out_buf));
    try testing.expectError(error.InvalidHuffmanCode, HuffmanCodec.decodeLengthOnly(&.{ 0xff, 0xff, 0xff, 0xfc }));
    // Short output buffer triggers BufferTooSmall.
    const enc_hi = try HuffmanCodec.encode("hello-cdn-edge", testing.allocator);
    defer testing.allocator.free(enc_hi);
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, HuffmanCodec.decodeBoundedInto(enc_hi, &tiny));

    // 3. Long (>512 byte) mixed ASCII + high-byte round-trip through decode/decodeLengthOnly/decodeExactInto.
    var long_in: [768]u8 = undefined;
    for (0..long_in.len) |i| long_in[i] = @truncate(i *% 37 +% 13);
    const enc_long = try HuffmanCodec.encode(&long_in, testing.allocator);
    defer testing.allocator.free(enc_long);
    const dec_long = try HuffmanCodec.decode(enc_long, testing.allocator);
    defer testing.allocator.free(dec_long);
    try testing.expectEqualSlices(u8, &long_in, dec_long);
}
