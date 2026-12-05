//! HPACK (RFC 7541) for HTTP/2, split by direction.
//!
//! Builds on the low-level codec in `hpack_codec.zig` (static table, Huffman
//! codec, integer/string coders) but supplies its own `Decoder`/`Encoder`
//! rather than a shared combined context: RFC 7541 §3.2 requires separate
//! encoder and decoder tables, and sharing one corrupts indices under real
//! multiplexing.
//!
//! Split by direction to match RFC 7541 §3.2:
//!   * `Decoder` — owns the inbound dynamic table. Only the connection reader
//!     thread decodes (HEADERS must be processed in on-wire order), so it needs
//!     no lock. Implements every representation incl. incremental indexing.
//!   * `EncoderContext` — connection-stateful outbound encoder with a bounded
//!     circular dynamic table, RFC 7541 §4.2 table-size updates, and selective
//!     indexing (serialized under `FrameWriter.mu` in exact wire order).
//!   * `Encoder` — stateless static-table + literal-without-indexing encoder
//!     with the same outbound RFC 9113/9110 header validation guards (plus
//!     `*Unchecked` raw wire helpers for tests/fuzzing).

const std = @import("std");
const types = @import("types.zig");
const proto = @import("proto.zig");
const hp = @import("hpack_codec.zig");

pub const Header = types.Header;

/// Returns true when `s` points into the static table's `.rodata` blob and
/// therefore must not be passed to `Allocator.free` (nor re-duped into arenas).
pub inline fn isStaticSlice(s: []const u8) bool {
    return hp.StaticTable.isStaticSlice(s);
}

/// Frees `s` iff it is a non-empty heap slice outside `StaticTable.static_blob`.
pub inline fn freeSlice(alloc: std.mem.Allocator, s: []const u8) void {
    if (s.len > 0 and !hp.StaticTable.isStaticSlice(s)) alloc.free(s);
}

/// Frees a `Header` slice allocated by `Decoder.decode` on a general-purpose
/// allocator, safely skipping borrowed `StaticTable` slices.
pub fn freeHeaders(alloc: std.mem.Allocator, hs: []const Header) void {
    for (hs) |h| {
        freeSlice(alloc, h.name);
        freeSlice(alloc, h.value);
    }
    alloc.free(hs);
}

/// Number of entries in the RFC 7541 static table (61). The combined HPACK
/// index space is `1..=static_len` static, then `static_len+1..` dynamic
/// (newest first).
const static_len = hp.StaticTable.entries.len;

const arena_vtable: *const std.mem.Allocator.VTable = blk: {
    var dummy = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    break :blk dummy.allocator().vtable;
};

inline fn isArenaAllocator(alloc: std.mem.Allocator) bool {
    return alloc.vtable == arena_vtable;
}

const DecodeBump = struct {
    arena: std.mem.Allocator,
    buf: []align(@alignOf(Header)) u8 = &.{},
    pos: usize = 0,
    hint_cap: usize = 0,
    is_arena: bool = false,

    fn init(arena: std.mem.Allocator, block_len: usize, include_headers_slice: bool) DecodeBump {
        if (!isArenaAllocator(arena) or block_len == 0) {
            return .{ .arena = arena };
        }
        const hint_cap: usize = if (include_headers_slice)
            @min(@as(usize, 2048), @max(@as(usize, 384), block_len *| 4 + 384))
        else
            @min(@as(usize, 1024), @max(@as(usize, 96), block_len *| 4));
        return .{
            .arena = arena,
            .hint_cap = hint_cap,
            .is_arena = true,
        };
    }

    inline fn ensureSlab(self: *DecodeBump, min_need: usize) Error!void {
        if (self.is_arena and self.buf.len == 0 and min_need <= self.hint_cap) {
            self.buf = try self.arena.alignedAlloc(u8, .of(Header), self.hint_cap);
        }
    }

    inline fn contains(self: *const DecodeBump, s: []const u8) bool {
        if (self.buf.len == 0) return false;
        const start = @intFromPtr(self.buf.ptr);
        const p = @intFromPtr(s.ptr);
        return p >= start and p <= start + self.buf.len;
    }

    inline fn freeIfStandalone(self: *const DecodeBump, s: []const u8) void {
        if (s.len > 0 and !hp.StaticTable.isStaticSlice(s) and !self.contains(s)) {
            self.arena.free(s);
        }
    }

    inline fn allocBytes(self: *DecodeBump, n: usize) Error![]u8 {
        if (n == 0) return &.{};
        try self.ensureSlab(n);
        if (self.buf.len - self.pos >= n) {
            const out = self.buf[self.pos .. self.pos + n];
            self.pos += n;
            return out;
        }
        return self.arena.alloc(u8, n);
    }

    inline fn dupeBytes(self: *DecodeBump, src: []const u8) Error![]u8 {
        if (src.len == 0) return &.{};
        const dst = try self.allocBytes(src.len);
        @memcpy(dst, src);
        return dst;
    }

    inline fn trimUnused(self: *DecodeBump) void {
        if (self.buf.len == 0) return;
        if (self.pos == 0) {
            self.arena.free(self.buf);
            self.buf = &.{};
        } else if (self.pos < self.buf.len) {
            _ = self.arena.resize(self.buf, self.pos);
        }
    }

    fn finishHeaders(self: *DecodeBump, src: []const Header) Error![]Header {
        if (src.len == 0) {
            self.trimUnused();
            return try self.arena.alloc(Header, 0);
        }
        if (self.buf.len > 0) {
            const aligned_pos = std.mem.alignForward(usize, self.pos, @alignOf(Header));
            const hdr_bytes = src.len * @sizeOf(Header);
            if (aligned_pos <= self.buf.len and self.buf.len - aligned_pos >= hdr_bytes) {
                const dst: []Header = @as([*]Header, @ptrCast(@alignCast(self.buf.ptr + aligned_pos)))[0..src.len];
                @memcpy(dst, src);
                self.pos = aligned_pos + hdr_bytes;
                self.trimUnused();
                return dst;
            }
        }
        self.trimUnused();
        const res = try self.arena.alloc(Header, src.len);
        @memcpy(res, src);
        return res;
    }

    fn rollback(self: *DecodeBump) void {
        if (self.buf.len > 0) {
            self.arena.free(self.buf);
            self.buf = &.{};
            self.pos = 0;
        }
    }
};

pub const Error = error{
    InvalidIndex,
    InvalidZeroIndex,
    TableSizeExceeded,
    /// A dynamic table size update appeared after a header field representation
    /// (RFC 7541 §4.2 / §6.3: updates may only occur at the start of a block).
    InvalidTableSizeUpdate,
    Truncated,
    /// Decoded header list exceeded `Decoder.max_list_size` — an HPACK
    /// decompression bomb (RFC 7540 §6.5.2 SETTINGS_MAX_HEADER_LIST_SIZE).
    HeaderListTooLarge,
    /// Outbound header name or value violated RFC 9113 / RFC 9110 syntax
    /// (e.g. CRLF, NUL, leading/trailing whitespace, or injected `:pseudo`).
    InvalidHeader,
    /// From the codec's integer coder; unreachable in practice (our buffers are
    /// sized for 64-bit values) but part of its return type, so we admit it.
    BufferTooSmall,
} || std.mem.Allocator.Error;

/// Default cap on the *decoded* header-list size — the RFC 7540 §6.5.2 metric:
/// sum over fields of (name.len + value.len + 32). Bounds HPACK decompression
/// bombs, where a small block of 1-byte indexed references to a large dynamic
/// table entry expands to gigabytes. Sized above any legitimate header set that
/// fits the wire-side block cap, so it never rejects real traffic.
pub const default_max_header_list_size: usize = 512 * 1024;

/// Decodes a request header block. Holds the connection's request-side dynamic
/// table; single-threaded use (connection reader) only.
pub const Decoder = struct {
    dyn: hp.DynamicTable,
    /// Upper bound the peer may set via a dynamic-table-size-update; equals the
    /// `SETTINGS_HEADER_TABLE_SIZE` we advertised.
    max_table_size: usize,
    /// Cap on the decoded header-list size for a single block; 0 disables it.
    /// Defaults to `default_max_header_list_size`; callers may lower it.
    max_list_size: usize = default_max_header_list_size,

    pub fn init(gpa: std.mem.Allocator, max_table_size: usize) Decoder {
        // RFC 9113 §6.5.2: the dynamic table starts at min(max_table_size, 4096)
        // and only grows past 4096 when the peer emits an explicit TSU (001xxxxx).
        return .{
            .dyn = hp.DynamicTable.initWithSize(gpa, @min(max_table_size, proto.our_header_table_size)),
            .max_table_size = max_table_size,
        };
    }

    /// Initializes a connection decoder starting at the RFC 9113 §6.5.2
    /// initial 4096-byte table until the peer acknowledges our initial SETTINGS
    /// via `applyAckedMaxTableSize`, allowing valid 0.5-RTT pipelined blocks
    /// even when `target_max_table_size < 4096`.
    pub fn initConn(gpa: std.mem.Allocator, target_max_table_size: usize) Decoder {
        return .{
            .dyn = hp.DynamicTable.initWithSize(gpa, proto.our_header_table_size),
            .max_table_size = @max(proto.our_header_table_size, target_max_table_size),
        };
    }

    /// Applies our advertised `SETTINGS_HEADER_TABLE_SIZE` once the peer
    /// acknowledges our initial `SETTINGS` frame (`SETTINGS(ACK)`).
    pub fn applyAckedMaxTableSize(self: *Decoder, target_max_table_size: usize) void {
        self.max_table_size = target_max_table_size;
        if (self.dyn.max_size > target_max_table_size) {
            self.dyn.setMaxSize(target_max_table_size);
        }
    }

    pub fn deinit(self: *Decoder) void {
        self.dyn.deinit();
    }

    /// Resolves a combined HPACK index (1-based) to a name/value pair, slices
    /// into either static program memory or the dynamic table's storage.
    fn lookup(self: *const Decoder, idx: u64) Error!hp.StaticTable.Entry {
        if (idx == 0) return Error.InvalidZeroIndex;
        if (idx <= static_len) return hp.StaticTable.get(@intCast(idx)) orelse Error.InvalidIndex;
        const dyn_idx = std.math.cast(usize, idx - static_len - 1) orelse return Error.InvalidIndex;
        return self.dyn.get(dyn_idx) orelse Error.InvalidIndex;
    }

    /// Decodes `block` into headers allocated on `arena`. Static-table names
    /// and values are borrowed directly from `.rodata` with zero `dupe` calls;
    /// dynamic-table and literal strings are duped onto `arena` so they stay
    /// valid after later dynamic evictions (safe to hand to a worker thread).
    pub fn decode(self: *Decoder, arena: std.mem.Allocator, block: []const u8) Error![]Header {
        var inline_hdrs: [32]Header = undefined;
        var out: std.ArrayList(Header) = .empty;
        var bump = DecodeBump.init(arena, block.len, true);
        const inline_len = self.decodeIntoBuffers(&bump, block, &inline_hdrs, &out) catch |err| {
            const items = if (out.items.len > 0) out.items else inline_hdrs[0..0];
            for (items) |h| {
                bump.freeIfStandalone(h.name);
                bump.freeIfStandalone(h.value);
            }
            out.deinit(arena);
            bump.rollback();
            return err;
        };
        if (out.items.len > 0) {
            errdefer {
                for (out.items) |h| {
                    bump.freeIfStandalone(h.name);
                    bump.freeIfStandalone(h.value);
                }
                out.deinit(arena);
                bump.rollback();
            }
            bump.trimUnused();
            return out.toOwnedSlice(arena);
        }
        return bump.finishHeaders(inline_hdrs[0..inline_len]) catch |err| {
            for (inline_hdrs[0..inline_len]) |h| {
                bump.freeIfStandalone(h.name);
                bump.freeIfStandalone(h.value);
            }
            bump.rollback();
            return err;
        };
    }

    /// Like `decode`, borrowing `scratch` directly on the caller's stack for
    /// blocks with `<= 32` headers (`overflow` is used only when `> 32` headers;
    /// caller must pass an `ArenaAllocator` or call `overflow.deinit(arena)`).
    pub fn decodeScratch(
        self: *Decoder,
        arena: std.mem.Allocator,
        block: []const u8,
        scratch: *[32]Header,
        overflow: *std.ArrayList(Header),
    ) Error![]const Header {
        var bump = DecodeBump.init(arena, block.len, false);
        const inline_len = self.decodeIntoBuffers(&bump, block, scratch, overflow) catch |err| {
            for (overflow.items) |h| {
                bump.freeIfStandalone(h.name);
                bump.freeIfStandalone(h.value);
            }
            overflow.deinit(arena);
            overflow.* = .empty;
            bump.rollback();
            return err;
        };
        bump.trimUnused();
        if (overflow.items.len > 0) return overflow.items;
        return scratch[0..inline_len];
    }

    fn decodeIntoBuffers(
        self: *Decoder,
        bump: *DecodeBump,
        block: []const u8,
        inline_hdrs: *[32]Header,
        out: *std.ArrayList(Header),
    ) Error!usize {
        const arena = bump.arena;
        var inline_len: usize = 0;
        errdefer {
            if (out.items.len == 0) {
                for (inline_hdrs[0..inline_len]) |h| {
                    bump.freeIfStandalone(h.name);
                    bump.freeIfStandalone(h.value);
                }
            }
        }
        var list_size: usize = 0;
        var saw_field = false;
        var i: usize = 0;
        while (i < block.len) {
            const b = block[i];
            if (b & 0x80 != 0) {
                saw_field = true;
                const low7 = b & 0x7f;
                const idx: u64 = if (low7 < 0x7f) blk: {
                    i += 1;
                    break :blk low7;
                } else blk: {
                    const r = hp.decodeInteger(block[i..], 7) catch return Error.Truncated;
                    i += r.len;
                    break :blk r.value;
                };
                if (idx == 0) return Error.InvalidZeroIndex;
                if (idx <= static_len) {
                    const e = hp.StaticTable.entries[@intCast(idx - 1)];
                    try self.account(&list_size, e.name, e.value);
                    try pushDecodedHeader(arena, inline_hdrs, &inline_len, out, .{ .name = e.name, .value = e.value });
                } else {
                    const dyn_idx = std.math.cast(usize, idx - static_len - 1) orelse return Error.InvalidIndex;
                    const e = self.dyn.get(dyn_idx) orelse return Error.InvalidIndex;
                    try self.account(&list_size, e.name, e.value);
                    const name = if (isStaticSlice(e.name)) e.name else try bump.dupeBytes(e.name);
                    errdefer bump.freeIfStandalone(name);
                    const value = try bump.dupeBytes(e.value);
                    errdefer bump.freeIfStandalone(value);
                    try pushDecodedHeader(arena, inline_hdrs, &inline_len, out, .{ .name = name, .value = value });
                }
            } else if (b & 0xC0 == 0x40) {
                saw_field = true;
                const h = try self.literal(bump, block[i..], 6, list_size);
                i += h.consumed;
                try ownBump(bump, inline_hdrs, &inline_len, out, h.name, h.value);
                try self.account(&list_size, h.name, h.value);
                try self.dyn.addWithStatic(h.name, h.value, h.static_hint);
            } else if (b & 0xE0 == 0x20) {
                if (saw_field) return Error.InvalidTableSizeUpdate;
                const n = try decInt(block[i..], 5);
                i += n.len;
                if (n.value > self.max_table_size) return Error.TableSizeExceeded;
                self.dyn.setMaxSize(@intCast(n.value));
            } else {
                saw_field = true;
                const h = try self.literal(bump, block[i..], 4, list_size);
                i += h.consumed;
                try ownBump(bump, inline_hdrs, &inline_len, out, h.name, h.value);
                try self.account(&list_size, h.name, h.value);
            }
        }
        return inline_len;
    }

    /// Advances the HPACK dynamic table and enforces all wire/Huffman/`max_list_size`
    /// invariants on `block` **without** allocating a `[]Header` output list or
    /// duping non-indexed strings. Used when refusing streams (`REFUSED_STREAM`,
    /// `STREAM_CLOSED`) under load so excess streams incur zero output heap churn.
    pub fn decodeDiscard(self: *Decoder, block: []const u8) Error!void {
        const gpa = self.dyn.allocator orelse return Error.OutOfMemory;
        var list_size: usize = 0;
        var saw_field = false;
        var i: usize = 0;
        while (i < block.len) {
            const b = block[i];
            if (b & 0x80 != 0) {
                saw_field = true;
                const n = try decInt(block[i..], 7);
                i += n.len;
                const e = try self.lookup(n.value);
                try self.account(&list_size, e.name, e.value);
            } else if (b & 0xC0 == 0x40) {
                saw_field = true;
                const n = try decInt(block[i..], 6);
                i += n.len;

                var name_scratch: [512]u8 = undefined;
                var val_scratch: [512]u8 = undefined;
                var name_owned: ?[]u8 = null;
                defer if (name_owned) |no| gpa.free(no);
                var val_owned: ?[]u8 = null;
                defer if (val_owned) |vo| gpa.free(vo);

                var rem_budget: ?usize = null;
                var name_slice: []const u8 = undefined;
                if (n.value != 0) {
                    const e = try self.lookup(n.value);
                    rem_budget = try self.remainingFieldBudget(list_size);
                    if (rem_budget) |rb| {
                        if (e.name.len > rb) return Error.HeaderListTooLarge;
                        rem_budget = rb - e.name.len;
                    }
                    if (n.value <= static_len) {
                        name_slice = e.name;
                    } else if (e.name.len <= name_scratch.len) {
                        // Copy out of `self.dyn.storage` before `self.dyn.add`
                        // can evict or compact the dynamic byte pool.
                        @memcpy(name_scratch[0..e.name.len], e.name);
                        name_slice = name_scratch[0..e.name.len];
                    } else {
                        const duped = try gpa.dupe(u8, e.name);
                        name_owned = duped;
                        name_slice = duped;
                    }
                } else {
                    rem_budget = try self.remainingFieldBudget(list_size);
                    const ns = try decStrScratchBounded(block[i..], &name_scratch, gpa, rem_budget);
                    name_owned = ns.owned;
                    name_slice = ns.slice;
                    i += ns.consumed;
                    if (rem_budget) |rb| rem_budget = rb - name_slice.len;
                }

                const vs = try decStrScratchBounded(block[i..], &val_scratch, gpa, rem_budget);
                val_owned = vs.owned;
                i += vs.consumed;

                try self.account(&list_size, name_slice, vs.slice);
                try self.dyn.add(name_slice, vs.slice);
            } else if (b & 0xE0 == 0x20) {
                if (saw_field) return Error.InvalidTableSizeUpdate;
                const n = try decInt(block[i..], 5);
                i += n.len;
                if (n.value > self.max_table_size) return Error.TableSizeExceeded;
                self.dyn.setMaxSize(@intCast(n.value));
            } else {
                saw_field = true;
                const n = try decInt(block[i..], 4);
                i += n.len;
                var rem_budget: ?usize = null;
                var name_len: usize = 0;
                if (n.value != 0) {
                    const e = try self.lookup(n.value);
                    rem_budget = try self.remainingFieldBudget(list_size);
                    name_len = e.name.len;
                    if (rem_budget) |rb| {
                        if (name_len > rb) return Error.HeaderListTooLarge;
                        rem_budget = rb - name_len;
                    }
                } else {
                    rem_budget = try self.remainingFieldBudget(list_size);
                    const ns = try decStrLenOnlyBounded(block[i..], rem_budget);
                    name_len = ns.decoded_len;
                    i += ns.consumed;
                    if (rem_budget) |rb| rem_budget = rb - name_len;
                }
                const vs = try decStrLenOnlyBounded(block[i..], rem_budget);
                i += vs.consumed;
                list_size = list_size +| name_len +| vs.decoded_len +| 32;
                if (self.max_list_size != 0 and list_size > self.max_list_size) return Error.HeaderListTooLarge;
            }
        }
    }

    /// Adds one field's RFC 7540 §6.5.2 size (name + value + 32) to the running
    /// decoded-list total and rejects the block once it exceeds `max_list_size`
    /// — the guard against HPACK decompression bombs.
    fn account(self: *const Decoder, list_size: *usize, name: []const u8, value: []const u8) Error!void {
        list_size.* = list_size.* +| name.len +| value.len +| 32;
        if (self.max_list_size != 0 and list_size.* > self.max_list_size) return Error.HeaderListTooLarge;
    }

    const Literal = struct { name: []const u8, value: []const u8, consumed: usize, static_hint: ?u8 };

    inline fn pushDecodedHeader(
        arena: std.mem.Allocator,
        inline_hdrs: *[32]Header,
        inline_len: *usize,
        out: *std.ArrayList(Header),
        h: Header,
    ) Error!void {
        if (out.items.len == 0 and inline_len.* < inline_hdrs.len) {
            inline_hdrs[inline_len.*] = h;
            inline_len.* += 1;
            return;
        }
        if (out.items.len == 0) {
            try out.ensureTotalCapacity(arena, 64);
            out.appendSliceAssumeCapacity(inline_hdrs[0..inline_len.*]);
        }
        try out.append(arena, h);
    }

    fn ownBump(
        bump: *DecodeBump,
        inline_hdrs: *[32]Header,
        inline_len: *usize,
        out: *std.ArrayList(Header),
        name: []const u8,
        value: []const u8,
    ) Error!void {
        errdefer {
            bump.freeIfStandalone(name);
            bump.freeIfStandalone(value);
        }
        try pushDecodedHeader(bump.arena, inline_hdrs, inline_len, out, .{ .name = name, .value = value });
    }

    fn remainingFieldBudget(self: *const Decoder, list_size: usize) Error!?usize {
        if (self.max_list_size == 0) return null;
        if (list_size +| 32 > self.max_list_size) return Error.HeaderListTooLarge;
        return self.max_list_size - list_size - 32;
    }

    fn literal(self: *const Decoder, bump: *DecodeBump, data: []const u8, comptime prefix_bits: u4, list_size: usize) Error!Literal {
        const n = try decInt(data, prefix_bits);
        var i = n.len;
        var name: []const u8 = undefined;
        var static_hint: ?u8 = null;
        var rem_budget: ?usize = null;
        if (n.value != 0) {
            const e = try self.lookup(n.value);
            rem_budget = try self.remainingFieldBudget(list_size);
            if (rem_budget) |rb| {
                if (e.name.len > rb) return Error.HeaderListTooLarge;
                rem_budget = rb - e.name.len;
            }
            if (n.value <= static_len) {
                name = e.name;
                static_hint = @intCast(n.value);
            } else if (isStaticSlice(e.name)) {
                name = e.name;
            } else {
                name = try bump.dupeBytes(e.name);
                static_hint = 0;
            }
        } else {
            rem_budget = try self.remainingFieldBudget(list_size);
            const s = try decStrBump(data[i..], bump, rem_budget);
            name = s.value;
            i += s.len;
            if (rem_budget) |rb| rem_budget = rb - name.len;
        }
        errdefer bump.freeIfStandalone(name);
        const v = try decStrBump(data[i..], bump, rem_budget);
        i += v.len;
        return .{ .name = name, .value = v.value, .consumed = i, .static_hint = static_hint };
    }
};

/// Connection-stateful HPACK encoder (RFC 7541) with bounded circular dynamic
/// table, RFC 7541 §4.2 Dynamic Table Size Update tracking, and CDN-oriented
/// selective indexing.
///
/// Must be invoked exclusively under the connection's outbound write lock in
/// exact on-wire `HEADERS` emission order.
pub const EncoderContext = struct {
    dyn: hp.DynamicTable = .{ .max_size = 4096, .index_enabled = true },
    local_max_size: usize = 4096,
    peer_max_size: usize = 4096,
    pending_min_size: ?usize = null,
    pending_target_size: ?usize = null,

    pub fn initWithMaxSize(local_max: usize) EncoderContext {
        const eff = @min(local_max, 4096);
        return .{
            .dyn = .{ .max_size = eff, .index_enabled = true },
            .local_max_size = local_max,
            .peer_max_size = 4096,
            .pending_min_size = if (eff < 4096) eff else null,
            .pending_target_size = if (eff < 4096) eff else null,
        };
    }

    pub fn deinit(self: *EncoderContext, gpa: std.mem.Allocator) void {
        self.dyn.deinitWithAllocator(gpa);
    }

    /// Configures `local_max_size` before the first outbound header block on a
    /// connection (e.g. from `Config.max_encoder_table_size`).
    pub fn configureLocalMax(self: *EncoderContext, local_max: usize) void {
        self.local_max_size = local_max;
        const eff = @min(local_max, self.peer_max_size);
        if (self.pending_target_size != null or eff != self.dyn.max_size) {
            const prev_min = self.pending_min_size orelse self.dyn.max_size;
            self.pending_min_size = @min(prev_min, eff);
            self.pending_target_size = eff;
        }
    }

    /// Records acknowledged peer `SETTINGS_HEADER_TABLE_SIZE` updates (`min_seen`
    /// and `last_seen` within a SETTINGS frame). Preserves intermediate minima
    /// across multiple SETTINGS frames per RFC 7541 §4.2.
    pub fn notePeerHeaderTableSize(self: *EncoderContext, min_seen: u32, last_seen: u32) void {
        self.notePeerHeaderTableSizeEx(min_seen, last_seen, false);
    }

    /// Like `notePeerHeaderTableSize`, with `reduced` indicating that an
    /// intermediate reduction occurred across raise-then-lower entries within one
    /// SETTINGS frame or across coalesced `SETTINGS(ACK)` frames so RFC 7541 §4.2
    /// still emits a Dynamic Table Size Update even when `min_seen == prev_peer`.
    pub fn notePeerHeaderTableSizeEx(self: *EncoderContext, min_seen: u32, last_seen: u32, reduced: bool) void {
        const prev_peer = self.peer_max_size;
        self.peer_max_size = last_seen;
        const min_eff = @min(@as(usize, min_seen), self.local_max_size);
        const target_eff = @min(@as(usize, last_seen), self.local_max_size);
        if (self.pending_target_size != null) {
            const prev_min = self.pending_min_size orelse self.dyn.max_size;
            self.pending_min_size = @min(prev_min, min_eff);
            self.pending_target_size = target_eff;
            return;
        }
        // RFC 7541 §4.2: any acknowledged reduction in peer `SETTINGS_HEADER_TABLE_SIZE`
        // requires emitting a Dynamic Table Size Update even if `local_max_size` was
        // already below `min_seen` or a raise-then-lower returned to `prev_peer`.
        if (min_eff < self.dyn.max_size or target_eff != self.dyn.max_size or @as(usize, min_seen) < prev_peer or reduced) {
            self.pending_min_size = min_eff;
            self.pending_target_size = target_eff;
        }
    }

    fn flushPendingTableSizeUpdates(self: *EncoderContext, gpa: std.mem.Allocator, out: *std.ArrayList(u8)) Error!void {
        const target = self.pending_target_size orelse return;
        const min_s = self.pending_min_size orelse target;
        // Reserve capacity for up to two 11-byte 64-bit TSUs BEFORE mutating `self.dyn`.
        try out.ensureUnusedCapacity(gpa, 22);
        var tbuf: [11]u8 = undefined;
        if (min_s < target) {
            out.appendSliceAssumeCapacity(Encoder.encodeTableSizeUpdate(min_s, &tbuf));
            self.dyn.setMaxSize(min_s);
        }
        out.appendSliceAssumeCapacity(Encoder.encodeTableSizeUpdate(target, &tbuf));
        self.dyn.setMaxSize(target);
        self.pending_min_size = null;
        self.pending_target_size = null;
    }

    pub fn encodeResponse(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
        auto_content_length: ?u64,
    ) Error!void {
        return self.encodeResponseEx(gpa, out, status, headers, auto_content_length, false);
    }

    /// Like `encodeResponse`, with an explicit `forbid_content_length` flag for
    /// contexts where RFC 9110 §8.6 prohibits `content-length` (e.g. 2xx `CONNECT`).
    pub fn encodeResponseEx(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
        auto_content_length: ?u64,
        forbid_content_length: bool,
    ) Error!void {
        try validateResponseFields(status, headers);
        return self.encodeResponseExUnchecked(gpa, out, status, headers, auto_content_length, forbid_content_length);
    }

    pub fn encodeResponseExUnchecked(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
        auto_content_length: ?u64,
        forbid_content_length: bool,
    ) Error!void {
        try self.flushPendingTableSizeUpdates(gpa, out);

        const static_status_byte: ?u8 = switch (status) {
            200 => 0x80 | 8,
            204 => 0x80 | 9,
            206 => 0x80 | 10,
            304 => 0x80 | 11,
            400 => 0x80 | 12,
            404 => 0x80 | 13,
            500 => 0x80 | 14,
            else => null,
        };
        if (static_status_byte) |b| {
            try out.append(gpa, b);
        } else {
            var sbuf: [5]u8 = undefined;
            const status_str = std.fmt.bufPrint(&sbuf, "{d}", .{status}) catch unreachable;
            try self.emitFieldLower(gpa, out, ":status", status_str);
        }

        // RFC 9110 §8.6: MUST NOT send `content-length` on 1xx, 204, or 2xx CONNECT responses.
        const forbid_cl = forbid_content_length or status < 200 or status == 204;
        var saw_cl = false;
        for (headers) |h| {
            if (isConnectionSpecific(h.name) or (h.name.len == 2 and std.ascii.eqlIgnoreCase(h.name, "te"))) continue;
            if (h.name.len == 14 and std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                if (forbid_cl) continue;
                saw_cl = true;
            }
            try self.emitField(gpa, out, h.name, h.value);
        }
        if (!forbid_cl) {
            if (auto_content_length) |cl| {
                if (!saw_cl) {
                    try emitContentLengthLiteral(gpa, out, cl);
                }
            }
        }
    }

    pub fn encodeRequest(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        headers: []const Header,
    ) Error!void {
        return self.encodeRequestEx(gpa, out, method, scheme, path, authority, null, headers);
    }

    pub fn encodeRequestEx(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        protocol: ?[]const u8,
        headers: []const Header,
    ) Error!void {
        try validateRequestFields(method, scheme, path, authority, protocol, headers);
        return self.encodeRequestExUnchecked(gpa, out, method, scheme, path, authority, protocol, headers);
    }

    pub fn encodeRequestExUnchecked(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        protocol: ?[]const u8,
        headers: []const Header,
    ) Error!void {
        const is_plain_connect = method.len == 7 and std.mem.eql(u8, method, "CONNECT") and protocol == null;
        try self.flushPendingTableSizeUpdates(gpa, out);

        if (std.mem.eql(u8, method, "GET")) {
            try out.append(gpa, 0x80 | 2);
        } else if (std.mem.eql(u8, method, "POST")) {
            try out.append(gpa, 0x80 | 3);
        } else {
            try self.emitFieldLower(gpa, out, ":method", method);
        }
        if (protocol) |proto_val| try self.emitFieldLower(gpa, out, ":protocol", proto_val);
        if (!is_plain_connect) {
            if (std.mem.eql(u8, scheme, "https")) {
                try out.append(gpa, 0x80 | 7);
            } else if (std.mem.eql(u8, scheme, "http")) {
                try out.append(gpa, 0x80 | 6);
            } else {
                try self.emitFieldLower(gpa, out, ":scheme", scheme);
            }
            if (path.len == 1 and path[0] == '/') {
                try out.append(gpa, 0x80 | 4);
            } else if (path.len == 11 and std.mem.eql(u8, path, "/index.html")) {
                try out.append(gpa, 0x80 | 5);
            } else {
                try Encoder.emitLiteral(gpa, out, 4, "", path, false);
            }
        }
        if (authority.len > 0) try self.emitFieldLowerWithStatic(gpa, out, ":authority", authority, 1);

        for (headers) |h| {
            if (isConnectionSpecific(h.name)) continue;
            if (h.name.len == 2 and std.ascii.eqlIgnoreCase(h.name, "te")) {
                const trimmed = std.mem.trim(u8, h.value, " \t");
                if (!std.ascii.eqlIgnoreCase(trimmed, "trailers")) continue;
                try self.emitFieldLower(gpa, out, "te", "trailers");
                continue;
            }
            try self.emitField(gpa, out, h.name, h.value);
        }
    }

    pub fn encodeTrailers(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        headers: []const Header,
    ) Error!void {
        try validateTrailerFields(headers);
        return self.encodeTrailersUnchecked(gpa, out, headers);
    }

    pub fn encodeTrailersUnchecked(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        headers: []const Header,
    ) Error!void {
        try self.flushPendingTableSizeUpdates(gpa, out);
        for (headers) |h| {
            try self.emitField(gpa, out, h.name, h.value);
        }
    }

    fn emitField(self: *EncoderContext, gpa: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, value: []const u8) Error!void {
        if (!hasUpper(name)) {
            return self.emitFieldLower(gpa, out, name, value);
        }
        var stack_buf: [256]u8 = undefined;
        if (name.len <= stack_buf.len) {
            for (name, 0..) |ch, i| stack_buf[i] = std.ascii.toLower(ch);
            return self.emitFieldLower(gpa, out, stack_buf[0..name.len], value);
        }
        const lname = try gpa.alloc(u8, name.len);
        defer gpa.free(lname);
        for (name, 0..) |ch, i| lname[i] = std.ascii.toLower(ch);
        return self.emitFieldLower(gpa, out, lname, value);
    }

    fn emitFieldLower(self: *EncoderContext, gpa: std.mem.Allocator, out: *std.ArrayList(u8), lname: []const u8, value: []const u8) Error!void {
        return self.emitFieldLowerWithStatic(gpa, out, lname, value, null);
    }

    fn emitFieldLowerWithStatic(
        self: *EncoderContext,
        gpa: std.mem.Allocator,
        out: *std.ArrayList(u8),
        lname: []const u8,
        value: []const u8,
        known_static: ?u8,
    ) Error!void {
        // 1. Sensitive fields MUST always be emitted as Never Indexed (0x10)
        //    and MUST NOT enter or match dynamic table values (RFC 7541 §7.1.3).
        if (isSensitiveLower(lname)) {
            const s_nidx: usize = if (known_static) |ks| ks else (hp.StaticTable.findNameLower(lname) orelse 0);
            const nidx = if (s_nidx != 0) s_nidx else if (self.dyn.findWithStatic(lname, "", 0).name_only) |dn| static_len + 1 + dn else 0;
            return Encoder.emitLiteral(gpa, out, nidx, if (nidx == 0) lname else "", value, true);
        }

        // 2. Exact `(lname, value)` match in the static table (1-byte indexed).
        if (hp.StaticTable.findNameValue(lname, value)) |s_idx| {
            return out.append(gpa, 0x80 | @as(u8, @intCast(s_idx)));
        }

        const s_nidx: usize = if (known_static) |ks| ks else (hp.StaticTable.findNameLower(lname) orelse 0);

        // Never-indexed high-churn fields are never inserted into `self.dyn`,
        // so skip scanning `self.dyn` completely for them.
        if (shouldSkipIndexingLower(lname)) {
            return Encoder.emitLiteral(gpa, out, s_nidx, if (s_nidx == 0) lname else "", value, false);
        }

        // 3. Search connection dynamic table for full or name-only match.
        const static_hint: u8 = @intCast(s_nidx);
        const dyn_match = self.dyn.findWithStatic(lname, value, static_hint);
        if (dyn_match.full) |d_idx| {
            const full_idx = static_len + 1 + d_idx;
            if (full_idx < 127) {
                return out.append(gpa, 0x80 | @as(u8, @intCast(full_idx)));
            }
            return Encoder.emitIndexed(gpa, out, full_idx);
        }

        const nidx = if (s_nidx != 0) s_nidx else if (dyn_match.name_only) |dn| static_len + 1 + dn else 0;

        // 4. CDN selective indexing: skip dynamic insertion for entries > 3/4 of `dyn.max_size`.
        const entry_size = (lname.len +| value.len) +| 32;
        const can_index = self.dyn.max_size >= 64 and
            entry_size <= (self.dyn.max_size / 4) * 3;

        if (!can_index) {
            return Encoder.emitLiteral(gpa, out, nidx, if (nidx == 0) lname else "", value, false);
        }

        var buf: [11]u8 = undefined;
        const n = hp.encodeInteger(nidx, 6, &buf) catch unreachable;
        const name_hlen: usize = if (nidx == 0) hp.huffmanLen(lname) else 0;
        const val_hlen: usize = hp.huffmanLen(value);
        const name_wire: usize = if (nidx == 0) 11 +| @min(lname.len, name_hlen) else 0;
        const val_wire: usize = 11 +| @min(value.len, val_hlen);
        try out.ensureUnusedCapacity(gpa, 11 +| name_wire +| val_wire);
        self.dyn.addWithStaticHint(gpa, lname, value, static_hint) catch {
            return Encoder.emitLiteral(gpa, out, nidx, if (nidx == 0) lname else "", value, false);
        };
        buf[0] |= 0x40;
        out.appendSliceAssumeCapacity(buf[0..n]);
        if (nidx == 0) Encoder.appendEncodedStrAssumeCapacity(out, lname, name_hlen);
        Encoder.appendEncodedStrAssumeCapacity(out, value, val_hlen);
    }
};

/// Fast literal-without-indexing emitter for `content-length` (static index 28 => `0x0f, 0x0d`).
fn emitContentLengthLiteral(gpa: std.mem.Allocator, out: *std.ArrayList(u8), cl: u64) Error!void {
    if (cl < 10) {
        return out.appendSlice(gpa, &.{ 0x0f, 0x0d, 1, '0' + @as(u8, @intCast(cl)) });
    }
    if (cl < 100) {
        return out.appendSlice(gpa, &.{ 0x0f, 0x0d, 2, '0' + @as(u8, @intCast(cl / 10)), '0' + @as(u8, @intCast(cl % 10)) });
    }
    var digits: [20]u8 = undefined;
    var pos: usize = digits.len;
    var v = cl;
    while (v > 0) {
        pos -= 1;
        digits[pos] = '0' + @as(u8, @intCast(v % 10));
        v /= 10;
    }
    const cl_str = digits[pos..];
    try out.appendSlice(gpa, &.{ 0x0f, 0x0d });
    return hp.encodeStringShortest(cl_str, gpa, out);
}

fn validateResponseFields(status: u16, headers: []const Header) Error!void {
    if (status < 100 or status > 599 or status == 101) return Error.InvalidHeader;
    for (headers) |h| {
        if (!proto.isValidOutboundHeaderName(h.name) or !proto.isValidFieldValue(h.value)) {
            return Error.InvalidHeader;
        }
    }
}

fn validateRequestFields(
    method: []const u8,
    scheme: []const u8,
    path: []const u8,
    authority: []const u8,
    protocol: ?[]const u8,
    headers: []const Header,
) Error!void {
    const is_get_or_post = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "POST");
    if (!is_get_or_post and !proto.isValidToken(method)) return Error.InvalidHeader;
    const is_connect = !is_get_or_post and method.len == 7 and std.mem.eql(u8, method, "CONNECT");
    const is_plain_connect = is_connect and protocol == null;
    if (is_plain_connect) {
        // RFC 9113 §8.5 / RFC 9110 §9.3.6: plain CONNECT MUST include `host:port` `:authority` and omit `:scheme`/`:path`.
        if (!proto.isValidConnectAuthority(authority)) return Error.InvalidHeader;
    } else {
        if (protocol) |pr| {
            // RFC 8441 §4: `:protocol` is only valid on Extended CONNECT with non-empty valid `:authority`.
            if (!is_connect or !proto.isValidToken(pr) or !proto.isValidAuthority(authority)) {
                return Error.InvalidHeader;
            }
        }
        const is_https_or_http = std.mem.eql(u8, scheme, "https") or std.mem.eql(u8, scheme, "http");
        if (!is_https_or_http and !proto.isValidScheme(scheme)) return Error.InvalidHeader;
        if (path.len == 0) return Error.InvalidHeader;
        for (path) |ch| {
            if (ch <= 0x20 or ch >= 0x7f) return Error.InvalidHeader;
        }
        const is_http_like = is_https_or_http or
            std.ascii.eqlIgnoreCase(scheme, "http") or
            std.ascii.eqlIgnoreCase(scheme, "https") or
            std.ascii.eqlIgnoreCase(scheme, "ws") or
            std.ascii.eqlIgnoreCase(scheme, "wss");
        if (is_http_like and path[0] != '/' and !(method.len == 7 and std.mem.eql(u8, method, "OPTIONS") and std.mem.eql(u8, path, "*"))) {
            return Error.InvalidHeader;
        }
        if (authority.len > 0 and !proto.isValidAuthority(authority)) {
            return Error.InvalidHeader;
        }
    }
    var saw_host = false;
    for (headers) |h| {
        if (!proto.isValidOutboundHeaderName(h.name)) return Error.InvalidHeader;
        if (h.name.len == 2 and std.ascii.eqlIgnoreCase(h.name, "te")) {
            if (!proto.isValidFieldValue(std.mem.trim(u8, h.value, " \t"))) return Error.InvalidHeader;
            continue;
        }
        if (!proto.isValidFieldValue(h.value)) return Error.InvalidHeader;
        if (h.name.len == 4 and std.ascii.eqlIgnoreCase(h.name, "host")) {
            if (saw_host) return Error.InvalidHeader;
            saw_host = true;
            const valid_host = if (is_plain_connect)
                proto.isValidConnectAuthority(h.value)
            else
                proto.isValidAuthority(h.value);
            if (!valid_host) return Error.InvalidHeader;
            if (authority.len > 0 and !std.ascii.eqlIgnoreCase(h.value, authority)) {
                return Error.InvalidHeader;
            }
        }
    }
}

fn validateTrailerFields(headers: []const Header) Error!void {
    for (headers) |h| {
        if (!proto.isValidOutboundHeaderName(h.name) or !proto.isValidFieldValue(h.value) or
            isConnectionSpecific(h.name) or std.ascii.eqlIgnoreCase(h.name, "te"))
        {
            return Error.InvalidHeader;
        }
    }
}

/// Stateless header encoder: static-table indexed where possible, otherwise
/// literal-without-indexing (no dynamic-table mutation). Names are lowercased
/// (h2 requires it), connection-specific headers are dropped, and outbound
/// status/pseudo-header/field syntax is validated identically to `EncoderContext`.
pub const Encoder = struct {
    /// Appends a validated response header block (`:status` first, then `headers`)
    /// to `out`. Strips `content-length` on `1xx` / `204` responses (RFC 9110 §8.6).
    pub fn encodeResponse(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
    ) Error!void {
        try validateResponseFields(status, headers);
        return encodeResponseInner(arena, out, status, headers, status < 200 or status == 204);
    }

    /// Raw unchecked response header encoder (skips RFC 9113/9110 validation and
    /// `1xx`/`204` `content-length` stripping). Intended for tests/fuzzers that
    /// deliberately construct malformed wire blocks.
    pub fn encodeResponseUnchecked(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
    ) Error!void {
        return encodeResponseInner(arena, out, status, headers, false);
    }

    fn encodeResponseInner(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        status: u16,
        headers: []const Header,
        forbid_cl: bool,
    ) Error!void {
        const static_status_byte: ?u8 = switch (status) {
            200 => 0x80 | 8,
            204 => 0x80 | 9,
            206 => 0x80 | 10,
            304 => 0x80 | 11,
            400 => 0x80 | 12,
            404 => 0x80 | 13,
            500 => 0x80 | 14,
            else => null,
        };
        if (static_status_byte) |b| {
            try out.append(arena, b);
        } else {
            var sbuf: [5]u8 = undefined;
            const status_str = std.fmt.bufPrint(&sbuf, "{d}", .{status}) catch unreachable;
            try emitLiteral(arena, out, 8, "", status_str, false);
        }

        for (headers) |h| {
            if (isConnectionSpecific(h.name) or (h.name.len == 2 and std.ascii.eqlIgnoreCase(h.name, "te"))) continue;
            if (forbid_cl and h.name.len == 14 and std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            try emitField(arena, out, h.name, h.value);
        }
    }

    /// Appends a validated **request** header block: the pseudo-headers
    /// `:method`/`:scheme`/`:path`/`:authority` (in order) followed by `headers`.
    pub fn encodeRequest(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        headers: []const Header,
    ) Error!void {
        return encodeRequestEx(arena, out, method, scheme, path, authority, null, headers);
    }

    /// Raw unchecked request header encoder for tests/fuzzing.
    pub fn encodeRequestUnchecked(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        headers: []const Header,
    ) Error!void {
        return encodeRequestExUnchecked(arena, out, method, scheme, path, authority, null, headers);
    }

    pub fn encodeRequestEx(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        protocol: ?[]const u8,
        headers: []const Header,
    ) Error!void {
        try validateRequestFields(method, scheme, path, authority, protocol, headers);
        return encodeRequestExUnchecked(arena, out, method, scheme, path, authority, protocol, headers);
    }

    /// Raw unchecked extended request header encoder for tests/fuzzing.
    pub fn encodeRequestExUnchecked(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        protocol: ?[]const u8,
        headers: []const Header,
    ) Error!void {
        const is_plain_connect = method.len == 7 and std.mem.eql(u8, method, "CONNECT") and protocol == null;
        if (std.mem.eql(u8, method, "GET")) {
            try out.append(arena, 0x80 | 2);
        } else if (std.mem.eql(u8, method, "POST")) {
            try out.append(arena, 0x80 | 3);
        } else {
            try emitLiteral(arena, out, 2, "", method, false);
        }
        if (protocol) |proto_val| try emitLiteral(arena, out, 0, ":protocol", proto_val, false);
        if (!is_plain_connect) {
            if (std.mem.eql(u8, scheme, "https")) {
                try out.append(arena, 0x80 | 7);
            } else if (std.mem.eql(u8, scheme, "http")) {
                try out.append(arena, 0x80 | 6);
            } else {
                try emitLiteral(arena, out, 6, "", scheme, false);
            }
            if (path.len == 1 and path[0] == '/') {
                try out.append(arena, 0x80 | 4);
            } else if (path.len == 11 and std.mem.eql(u8, path, "/index.html")) {
                try out.append(arena, 0x80 | 5);
            } else {
                try emitLiteral(arena, out, 4, "", path, false);
            }
        }
        if (authority.len > 0) try emitLiteral(arena, out, 1, "", authority, false);
        for (headers) |h| {
            if (isConnectionSpecific(h.name)) continue;
            if (h.name.len == 2 and std.ascii.eqlIgnoreCase(h.name, "te")) {
                const trimmed = std.mem.trim(u8, h.value, " \t");
                if (!std.ascii.eqlIgnoreCase(trimmed, "trailers")) continue;
                try emitField(arena, out, "te", "trailers");
                continue;
            }
            try emitField(arena, out, h.name, h.value);
        }
    }

    /// Appends a validated header-only trailer block (no pseudo-headers,
    /// connection-specific headers, or `te`).
    pub fn encodeTrailers(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        headers: []const Header,
    ) Error!void {
        try validateTrailerFields(headers);
        return encodeTrailersUnchecked(arena, out, headers);
    }

    /// Raw unchecked trailer encoder for tests/fuzzing.
    pub fn encodeTrailersUnchecked(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        headers: []const Header,
    ) Error!void {
        for (headers) |h| {
            try emitField(arena, out, h.name, h.value);
        }
    }

    fn emitField(arena: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, value: []const u8) Error!void {
        if (!hasUpper(name)) {
            const nidx = hp.StaticTable.findNameLower(name) orelse 0;
            const never_index = isSensitiveLower(name);
            return emitLiteral(arena, out, nidx, if (nidx != 0) "" else name, value, never_index);
        }
        const nidx = hp.StaticTable.findName(name) orelse 0;
        const never_index = isSensitiveHeader(name);
        if (nidx != 0) {
            return emitLiteral(arena, out, nidx, "", value, never_index);
        }
        var stack_buf: [256]u8 = undefined;
        if (name.len <= stack_buf.len) {
            for (name, 0..) |ch, i| stack_buf[i] = std.ascii.toLower(ch);
            return emitLiteral(arena, out, 0, stack_buf[0..name.len], value, never_index);
        }
        const lname = try lower(arena, name);
        defer arena.free(lname);
        return emitLiteral(arena, out, 0, lname, value, never_index);
    }

    pub fn encodeTableSizeUpdate(max_size: usize, buf: *[11]u8) []const u8 {
        const n = hp.encodeInteger(max_size, 5, buf) catch unreachable;
        buf[0] |= 0x20;
        return buf[0..n];
    }

    fn emitIndexed(arena: std.mem.Allocator, out: *std.ArrayList(u8), idx: usize) Error!void {
        if (idx < 127) {
            return out.append(arena, 0x80 | @as(u8, @intCast(idx)));
        }
        var buf: [11]u8 = undefined;
        const n = hp.encodeInteger(idx, 7, &buf) catch unreachable;
        buf[0] |= 0x80;
        try out.appendSlice(arena, buf[0..n]);
    }

    fn appendEncodedStrAssumeCapacity(out: *std.ArrayList(u8), str: []const u8, hlen: usize) void {
        if (hlen < str.len) {
            if (hlen < 127) {
                out.appendAssumeCapacity(0x80 | @as(u8, @intCast(hlen)));
            } else {
                var lbuf: [11]u8 = undefined;
                const ln = hp.encodeInteger(hlen, 7, &lbuf) catch unreachable;
                lbuf[0] |= 0x80;
                out.appendSliceAssumeCapacity(lbuf[0..ln]);
            }
            const dst = out.addManyAsSliceAssumeCapacity(hlen);
            hp.HuffmanCodec.encodeInto(str, dst);
        } else {
            if (str.len < 127) {
                out.appendAssumeCapacity(@intCast(str.len));
            } else {
                var lbuf: [11]u8 = undefined;
                const ln = hp.encodeInteger(str.len, 7, &lbuf) catch unreachable;
                out.appendSliceAssumeCapacity(lbuf[0..ln]);
            }
            out.appendSliceAssumeCapacity(str);
        }
    }

    fn emitLiteral(
        arena: std.mem.Allocator,
        out: *std.ArrayList(u8),
        name_idx: usize,
        name: []const u8,
        value: []const u8,
        never_index: bool,
    ) Error!void {
        const flag: u8 = if (never_index) 0x10 else 0x00;
        const name_hlen: usize = if (name_idx == 0) hp.huffmanLen(name) else 0;
        const val_hlen: usize = hp.huffmanLen(value);
        const name_wire: usize = if (name_idx == 0) 11 +| @min(name.len, name_hlen) else 0;
        const val_wire: usize = 11 +| @min(value.len, val_hlen);
        try out.ensureUnusedCapacity(arena, 11 +| name_wire +| val_wire);

        if (name_idx < 15) {
            out.appendAssumeCapacity(flag | @as(u8, @intCast(name_idx)));
        } else if (name_idx < 15 + 128) {
            out.appendAssumeCapacity(flag | 0x0f);
            out.appendAssumeCapacity(@intCast(name_idx - 15));
        } else {
            var buf: [11]u8 = undefined;
            const n = hp.encodeInteger(name_idx, 4, &buf) catch unreachable;
            buf[0] |= flag;
            out.appendSliceAssumeCapacity(buf[0..n]);
        }
        if (name_idx == 0) appendEncodedStrAssumeCapacity(out, name, name_hlen);
        appendEncodedStrAssumeCapacity(out, value, val_hlen);
    }
};

fn hasUpper(s: []const u8) bool {
    for (s) |ch| if (std.ascii.isUpper(ch)) return true;
    return false;
}

fn lower(arena: std.mem.Allocator, s: []const u8) Error![]const u8 {
    const out = try arena.alloc(u8, s.len);
    for (s, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

/// Headers forbidden on HTTP/2 (RFC 9113 §8.2.2). Case-insensitive so callers
/// do not have to allocate a lowercased copy before filtering.
fn isConnectionSpecific(name: []const u8) bool {
    return switch (name.len) {
        7 => std.ascii.eqlIgnoreCase(name, "upgrade"),
        10 => std.ascii.eqlIgnoreCase(name, "connection") or std.ascii.eqlIgnoreCase(name, "keep-alive"),
        16 => std.ascii.eqlIgnoreCase(name, "proxy-connection"),
        17 => std.ascii.eqlIgnoreCase(name, "transfer-encoding"),
        else => false,
    };
}

/// Sensitive header fields emitted as Never Indexed (RFC 7541 §6.2.3) so
/// intermediaries do not compress secrets into shared dynamic tables.
fn isSensitiveHeader(name: []const u8) bool {
    return switch (name.len) {
        6 => std.ascii.eqlIgnoreCase(name, "cookie"),
        10 => std.ascii.eqlIgnoreCase(name, "set-cookie"),
        13 => std.ascii.eqlIgnoreCase(name, "authorization"),
        19 => std.ascii.eqlIgnoreCase(name, "proxy-authorization"),
        else => false,
    };
}

fn isSensitiveLower(lname: []const u8) bool {
    return switch (lname.len) {
        6 => std.mem.eql(u8, lname, "cookie"),
        10 => std.mem.eql(u8, lname, "set-cookie"),
        13 => std.mem.eql(u8, lname, "authorization"),
        19 => std.mem.eql(u8, lname, "proxy-authorization"),
        else => false,
    };
}

/// High-churn per-request / per-asset fields that should not evict stable site
/// and caching headers from a connection's 4 KiB HPACK dynamic table.
fn shouldSkipIndexingLower(lname: []const u8) bool {
    return switch (lname.len) {
        3 => std.mem.eql(u8, lname, "age"),
        4 => std.mem.eql(u8, lname, "etag"),
        5 => std.mem.eql(u8, lname, ":path") or std.mem.eql(u8, lname, "range"),
        8 => std.mem.eql(u8, lname, "if-range") or std.mem.eql(u8, lname, "location"),
        11 => std.mem.eql(u8, lname, "traceparent"),
        12 => std.mem.eql(u8, lname, "x-request-id"),
        13 => std.mem.eql(u8, lname, "content-range") or std.mem.eql(u8, lname, "if-none-match"),
        14 => std.mem.eql(u8, lname, "content-length"),
        17 => std.mem.eql(u8, lname, "if-modified-since"),
        else => false,
    };
}

// Thin wrappers so the rest of the file reads against local names. They rebuild
// the result into our own named structs (the codec returns anonymous struct
// types that don't coerce across a `catch`).
const IntResult = struct { value: u64, len: usize };
const StrResult = struct { value: []u8, len: usize };
const StrLenOnly = struct { decoded_len: usize, consumed: usize };
const StrScratch = struct { slice: []const u8, owned: ?[]u8, consumed: usize };

inline fn decInt(data: []const u8, comptime prefix_bits: u4) Error!IntResult {
    if (data.len == 0) return Error.Truncated;
    const max_prefix: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
    const first = data[0] & max_prefix;
    if (first < max_prefix) return .{ .value = first, .len = 1 };
    const r = hp.decodeInteger(data, prefix_bits) catch return Error.Truncated;
    return .{ .value = r.value, .len = r.len };
}

fn decStrBump(data: []const u8, bump: *DecodeBump, max_len: ?usize) Error!StrResult {
    if (data.len == 0) return Error.Truncated;
    const huffman = (data[0] & 0x80) != 0;
    const len_res = try decInt(data, 7);
    const rem = data.len - len_res.len;
    if (len_res.value > rem) return Error.Truncated;
    const str_len: usize = @intCast(len_res.value);
    const total_len = len_res.len + str_len;
    const str_data = data[len_res.len..total_len];
    if (!huffman) {
        if (max_len) |cap| {
            if (str_len > cap) return Error.HeaderListTooLarge;
        }
        return .{ .value = try bump.dupeBytes(str_data), .len = total_len };
    }
    const max_dec = (str_len *| 8) / 5;
    if (max_dec <= 512) {
        if (max_len == null or max_dec <= max_len.?) {
            try bump.ensureSlab(max_dec + 1);
        }
        if (bump.buf.len - bump.pos >= max_dec + 1) {
            const dst = bump.buf[bump.pos .. bump.pos + max_dec + 1];
            const n = hp.HuffmanCodec.decodeBoundedInto(str_data, dst) catch return Error.Truncated;
            if (max_len) |cap| {
                if (n > cap) return Error.HeaderListTooLarge;
            }
            const out = bump.buf[bump.pos .. bump.pos + n];
            bump.pos += n;
            return .{ .value = out, .len = total_len };
        }
        var stack: [513]u8 = undefined;
        const n = hp.HuffmanCodec.decodeBoundedInto(str_data, &stack) catch return Error.Truncated;
        if (max_len) |cap| {
            if (n > cap) return Error.HeaderListTooLarge;
        }
        return .{ .value = try bump.dupeBytes(stack[0..n]), .len = total_len };
    }
    const dec_len = hp.HuffmanCodec.decodeLengthOnly(str_data) catch return Error.Truncated;
    if (max_len) |cap| {
        if (dec_len > cap) return Error.HeaderListTooLarge;
    }
    const decoded = try bump.allocBytes(dec_len);
    hp.HuffmanCodec.decodeExactInto(str_data, decoded);
    return .{ .value = decoded, .len = total_len };
}

fn decStrLenOnlyBounded(data: []const u8, max_len: ?usize) Error!StrLenOnly {
    if (data.len == 0) return Error.Truncated;
    const huffman = (data[0] & 0x80) != 0;
    const len_res = hp.decodeInteger(data, 7) catch return Error.Truncated;
    const rem = data.len - len_res.len;
    if (len_res.value > rem) return Error.Truncated;
    const str_len: usize = @intCast(len_res.value);
    const total_len = len_res.len + str_len;
    const str_data = data[len_res.len..total_len];
    if (!huffman) {
        if (max_len) |cap| {
            if (str_len > cap) return Error.HeaderListTooLarge;
        }
        return .{ .decoded_len = str_len, .consumed = total_len };
    }
    const dec_len = hp.HuffmanCodec.decodeLengthOnly(str_data) catch return Error.Truncated;
    if (max_len) |cap| {
        if (dec_len > cap) return Error.HeaderListTooLarge;
    }
    return .{ .decoded_len = dec_len, .consumed = total_len };
}

fn decStrScratchBounded(data: []const u8, scratch: []u8, gpa: std.mem.Allocator, max_len: ?usize) Error!StrScratch {
    if (data.len == 0) return Error.Truncated;
    const huffman = (data[0] & 0x80) != 0;
    const len_res = hp.decodeInteger(data, 7) catch return Error.Truncated;
    const rem = data.len - len_res.len;
    if (len_res.value > rem) return Error.Truncated;
    const str_len: usize = @intCast(len_res.value);
    const total_len = len_res.len + str_len;
    const str_data = data[len_res.len..total_len];
    if (!huffman) {
        if (max_len) |cap| {
            if (str_len > cap) return Error.HeaderListTooLarge;
        }
        return .{ .slice = str_data, .owned = null, .consumed = total_len };
    }
    if (max_len) |cap| {
        if ((str_len *| 8) / 5 > cap) {
            const dec_len = hp.HuffmanCodec.decodeLengthOnly(str_data) catch return Error.Truncated;
            if (dec_len > cap) return Error.HeaderListTooLarge;
        }
    }
    const r = hp.HuffmanCodec.decodeIntoScratch(str_data, scratch, gpa) catch |err| {
        return if (err == error.OutOfMemory) Error.OutOfMemory else Error.Truncated;
    };
    return .{ .slice = r.slice, .owned = r.owned, .consumed = total_len };
}

// --- tests ------------------------------------------------------------------

const testing = std.testing;

fn findHeader(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| if (std.mem.eql(u8, h.name, name)) return h.value;
    return null;
}

test "decode RFC 7541 C.3.1 first request (no Huffman)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    // :method GET, :scheme http, :path /, :authority www.example.com
    const block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    };
    const hs = try dec.decode(arena, &block);
    try testing.expectEqualStrings("GET", findHeader(hs, ":method").?);
    try testing.expectEqualStrings("http", findHeader(hs, ":scheme").?);
    try testing.expectEqualStrings("/", findHeader(hs, ":path").?);
    try testing.expectEqualStrings("www.example.com", findHeader(hs, ":authority").?);
    // C.2.1-style incremental indexing added :authority to the dynamic table.
    try testing.expectEqual(@as(usize, 1), dec.dyn.len());
}

test "decode RFC 7541 C.4.1 first request (Huffman :authority)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    const block = [_]u8{
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2,
        0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    };
    const hs = try dec.decode(arena, &block);
    try testing.expectEqualStrings("GET", findHeader(hs, ":method").?);
    try testing.expectEqualStrings("www.example.com", findHeader(hs, ":authority").?);
}

test "decode literal with incremental indexing populates dynamic table (C.2.1)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    // 0x40 (literal+index, new name) "custom-key": "custom-header"
    const block = [_]u8{
        0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y',
        0x0d, 'c',  'u', 's', 't', 'o', 'm', '-', 'h', 'e', 'a', 'd',
        'e',  'r',
    };
    const hs = try dec.decode(arena, &block);
    try testing.expectEqualStrings("custom-header", findHeader(hs, "custom-key").?);

    // Index 62 now resolves to the freshly added entry.
    const e = try dec.lookup(static_len + 1);
    try testing.expectEqualStrings("custom-key", e.name);
    try testing.expectEqualStrings("custom-header", e.value);
}

test "encode/decode response round trip" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    const headers = [_]Header{
        .{ .name = "Content-Type", .value = "text/plain" }, // mixed case -> lowercased
        .{ .name = "x-cache", .value = "HIT" },
        .{ .name = "transfer-encoding", .value = "chunked" }, // must be dropped
    };
    try Encoder.encodeResponse(arena, &out, 200, &headers);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);

    try testing.expectEqualStrings("200", findHeader(hs, ":status").?);
    try testing.expectEqualStrings("text/plain", findHeader(hs, "content-type").?);
    try testing.expectEqualStrings("HIT", findHeader(hs, "x-cache").?);
    try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "transfer-encoding"));
}

test "encodeTrailers emits header-only block (grpc-status)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    const trailers = [_]Header{
        .{ .name = "grpc-status", .value = "0" },
        .{ .name = "Grpc-Message", .value = "" }, // mixed case -> lowercased
    };
    try Encoder.encodeTrailers(arena, &out, &trailers);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("0", findHeader(hs, "grpc-status").?);
    try testing.expectEqualStrings("", findHeader(hs, "grpc-message").?);
    try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, ":status"));
}

test "encodeRequest emits pseudo-headers then fields (gRPC call)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    const headers = [_]Header{
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "te", .value = "trailers" },
    };
    try Encoder.encodeRequest(arena, &out, "POST", "https", "/example.greet.Greeter/SayHello", "api.example.com", &headers);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("POST", findHeader(hs, ":method").?);
    try testing.expectEqualStrings("https", findHeader(hs, ":scheme").?);
    try testing.expectEqualStrings("/example.greet.Greeter/SayHello", findHeader(hs, ":path").?);
    try testing.expectEqualStrings("api.example.com", findHeader(hs, ":authority").?);
    try testing.expectEqualStrings("application/grpc", findHeader(hs, "content-type").?);
    try testing.expectEqualStrings("trailers", findHeader(hs, "te").?);
}

test "encode non-static status uses literal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    try Encoder.encodeResponse(arena, &out, 418, &.{});

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("418", findHeader(hs, ":status").?);
}

test "dynamic table size update beyond max errors" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    // 0x3f ... = dynamic table size update (5-bit prefix). Encodes 31 + (127 +
    // 127<<7 + 7<<14) = 131102, well above the 4096 max.
    const block = [_]u8{ 0x3f, 0xff, 0xff, 0x07 };
    try testing.expectError(Error.TableSizeExceeded, dec.decode(arena_state.allocator(), &block));
}

test "decode rejects an HPACK decompression bomb (bounded header-list size)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var block = std.ArrayList(u8).empty;
    defer block.deinit(testing.allocator);
    // Seed the dynamic table with a ~4KB entry: literal with incremental
    // indexing, name = static index 1 (":authority"), value = 4000 'a' bytes
    // (length 4000 as a 7-bit-prefix integer is 0x7f,0xA1,0x1E).
    try block.appendSlice(testing.allocator, &.{ 0x41, 0x7f, 0xA1, 0x1E });
    try block.appendNTimes(testing.allocator, 'a', 4000);
    // Then 140 one-byte indexed references (0x80|62) to that entry: ~570KB
    // decoded from 140 bytes on the wire — above the 512KB cap.
    try block.appendNTimes(testing.allocator, 0x80 | 62, 140);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    try testing.expectError(Error.HeaderListTooLarge, dec.decode(arena, block.items));
}

test "decode frees partial allocations when a block is malformed (no leak)" {
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    // A valid indexed field (:method GET, both duped) followed by a literal
    // whose value string is truncated. The decoder allocated ":method", "GET",
    // and the literal name "a" before failing; all must be freed on the error
    // path or testing.allocator flags a leak.
    const block = [_]u8{ 0x82, 0x40, 0x01, 'a' };
    try testing.expectError(Error.Truncated, dec.decode(testing.allocator, &block));
}

test "hpack integer decode rejects overflow instead of panicking" {
    // A prefix byte at max plus continuation bytes that push the accumulator
    // past 2^64. Before the fix this panicked (integer overflow) in safe
    // builds; now it must return a clean error so a peer can't crash us.
    const data = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
    try testing.expectError(error.IntegerOverflow, hp.decodeInteger(&data, 8));
}

test "Decoder.decode surfaces an overflowing indexed integer as an error" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    // 0x80|... = Indexed Header Field (7-bit prefix) with an overflowing index.
    // The whole server HEADERS path funnels through here; it must not crash.
    const block = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
    try testing.expectError(Error.Truncated, dec.decode(arena_state.allocator(), &block));
}

test "decodeString rejects a length that would overflow the buffer bound" {
    // A 7-bit-prefix length of 2^64-1. The old bound was
    // `data.len < len_result.len + str_len`, whose add wraps here: the check
    // passed and the add itself panicked in safe builds.
    var buf: [16]u8 = undefined;
    const n = try hp.encodeInteger(std.math.maxInt(u64), 7, &buf);
    try testing.expectError(error.UnexpectedEof, hp.decodeString(buf[0..n], testing.allocator));
}

test "Decoder.decode survives a literal declaring a 2^64-1 string length" {
    // The whole server/client HEADERS path funnels through here, so this 12-byte
    // block — 00 7f 80 ff ff ff ff ff ff ff ff 01 — was a remote process abort
    // from a single unauthenticated frame.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    var lenbuf: [16]u8 = undefined;
    const n = try hp.encodeInteger(std.math.maxInt(u64), 7, &lenbuf);
    var block: [12]u8 = undefined;
    block[0] = 0x00; // literal without indexing, new (literal) name
    @memcpy(block[1 .. 1 + n], lenbuf[0..n]);
    try testing.expectError(Error.Truncated, dec.decode(arena_state.allocator(), block[0 .. 1 + n]));
}

test "decode frees the pending literal when the header-list cap trips (no leak)" {
    // The field that pushes the running total past max_list_size is decoded
    // (name + value allocated) before `account` rejects it. It must reach `out`
    // first, or decode's errdefer misses it — testing.allocator flags the leak.
    // The client decodes onto its gpa, so this leaked per rejected block there.
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(testing.allocator);
    var i: usize = 0;
    while (i < 140) : (i += 1) {
        // Literal without indexing, new name: 0x00 | name "a" | value 4000*'v'
        // (4000 as a 7-bit-prefix integer is 0x7f,0xA1,0x1E). Each field is
        // 1 + 4000 + 32 = 4033 toward the 512KiB cap, so #131 trips it.
        try block.appendSlice(testing.allocator, &.{ 0x00, 0x01, 'a', 0x7f, 0xA1, 0x1E });
        try block.appendNTimes(testing.allocator, 'v', 4000);
    }
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    try testing.expectError(Error.HeaderListTooLarge, dec.decode(testing.allocator, block.items));
}

test "encodeResponse rejects invalid status codes while encodeResponseUnchecked tolerates wide codes" {
    // `status` comes from the handler; a 4-digit code must be rejected by
    // `encodeResponse`, while `encodeResponseUnchecked` formats wide codes safely.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(arena, &out, 65535, &.{}));
    try Encoder.encodeResponseUnchecked(arena, &out, 65535, &.{});

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("65535", findHeader(hs, ":status").?);
}

test "Huffman round trip over short and long codes" {
    // Mixes ≤8-bit codes (ASCII) with long codes (control bytes 0x01/0x02/0x09
    // are 23/28/24 bits) to exercise both the fast table and the slow scan.
    const input = [_]u8{ 'h', 'e', 'l', 'l', 'o', 0x01, ' ', 0x09, 'w', 'o', 'r', 'l', 'd', 0x02, '!' };
    const enc = try hp.HuffmanCodec.encode(&input, testing.allocator);
    defer testing.allocator.free(enc);
    const dec = try hp.HuffmanCodec.decode(enc, testing.allocator);
    defer testing.allocator.free(dec);
    try testing.expectEqualSlices(u8, &input, dec);
}

test "Huffman decode rejects an unmatchable bit run instead of overflowing" {
    // Eight 0xFF bytes are 64 all-ones bits. No non-EOS code (and EOS itself)
    // ever matches, so the decoder would keep accumulating bits; bit_count is a
    // u6, so the 8th byte's `+= 8` overflowed 63→panic. It must now be rejected
    // as a decode error. Single unauthenticated HEADERS frame, remote crash.
    const bomb = @as([8]u8, @splat(0xFF));
    try testing.expectError(error.InvalidHuffmanCode, hp.HuffmanCodec.decode(&bomb, testing.allocator));
}

test "huffmanLen computes the Huffman-encoded byte length" {
    try testing.expectEqual(@as(usize, 0), hp.huffmanLen(""));
    // 'a' is a 5-bit code: 4*5 = 20 bits → 3 bytes.
    try testing.expectEqual(@as(usize, 3), hp.huffmanLen("aaaa"));
    // 0x00 is a 13-bit code: → 2 bytes.
    try testing.expectEqual(@as(usize, 2), hp.huffmanLen("\x00"));
}

test "encode uses Huffman for a value when it is shorter" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    const headers = [_]Header{.{ .name = "x-test", .value = "aaaaaaaaaaaaaaaa" }};
    try Encoder.encodeResponse(arena, &out, 200, &headers);

    // The value's full HPACK string representation, Huffman-encoded (H-bit set).
    var exp: std.ArrayList(u8) = .empty;
    try hp.encodeString("aaaaaaaaaaaaaaaa", true, arena, &exp);
    try testing.expect(std.mem.indexOf(u8, out.items, exp.items) != null);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("aaaaaaaaaaaaaaaa", findHeader(hs, "x-test").?);
}

test "encode keeps a value raw when Huffman would not be shorter" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    // 0x00 Huffman-encodes to 2 bytes vs 1 raw → shorter-of-two keeps it raw.
    const headers = [_]Header{.{ .name = "x-test", .value = "\x00" }};
    try Encoder.encodeResponseUnchecked(arena, &out, 200, &headers);

    var exp_raw: std.ArrayList(u8) = .empty;
    try hp.encodeString("\x00", false, arena, &exp_raw);
    try testing.expect(std.mem.indexOf(u8, out.items, exp_raw.items) != null);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("\x00", findHeader(hs, "x-test").?);
}

test "encode uses Huffman for a literal header name when it is shorter" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    // Name not in the static table → literal-name path (name_idx == 0).
    // Value is a single char that stays raw, isolating the name.
    const headers = [_]Header{.{ .name = "x-custom-long-header-name", .value = "1" }};
    try Encoder.encodeResponse(arena, &out, 200, &headers);

    var exp_name: std.ArrayList(u8) = .empty;
    try hp.encodeString("x-custom-long-header-name", true, arena, &exp_name);
    try testing.expect(std.mem.indexOf(u8, out.items, exp_name.items) != null);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqualStrings("1", findHeader(hs, "x-custom-long-header-name").?);
}

test "decode rejects dynamic table size update after a header field (RFC 7541 §4.2, #23)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    // Multiple dynamic table size updates at the start of a block are allowed.
    const valid = [_]u8{ 0x20, 0x3e, 0x82 }; // size=0, size=30, :method GET
    const hs = try dec.decode(arena, &valid);
    try testing.expectEqualStrings("GET", findHeader(hs, ":method").?);
    try testing.expectEqual(@as(usize, 30), dec.dyn.max_size);

    // Dynamic table size update after a header field is a decoding error.
    const invalid = [_]u8{ 0x82, 0x20 }; // :method GET, then size=0
    try testing.expectError(Error.InvalidTableSizeUpdate, dec.decode(testing.allocator, &invalid));
}

test "encodeTableSizeUpdate emits valid RFC 7541 §6.3 dynamic table size updates" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    var tsu_buf: [11]u8 = undefined;
    try out.appendSlice(arena, Encoder.encodeTableSizeUpdate(0, &tsu_buf));
    try testing.expectEqualSlices(u8, &[_]u8{0x20}, out.items);
    // 64-bit max requires 11 bytes (5-bit prefix + 10 continuation bytes); must not overflow.
    const max_tsu = Encoder.encodeTableSizeUpdate(std.math.maxInt(usize), &tsu_buf);
    try testing.expect(max_tsu.len <= 11 and max_tsu.len >= 1);
    try Encoder.encodeResponse(arena, &out, 200, &.{.{ .name = "x-test", .value = "ok" }});

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(arena, out.items);
    try testing.expectEqual(@as(usize, 0), dec.dyn.max_size);
    try testing.expectEqualStrings("200", findHeader(hs, ":status").?);
    try testing.expectEqualStrings("ok", findHeader(hs, "x-test").?);
}

test "Encoder filters te per RFC 9113 §8.2.2 and marks sensitive fields Never Indexed (#37, #41)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // encodeResponse drops ALL `te` headers (even `te: trailers`) and connection-specific headers.
    {
        var out: std.ArrayList(u8) = .empty;
        const headers = [_]Header{
            .{ .name = "TE", .value = "trailers" },
            .{ .name = "te", .value = "gzip" },
            .{ .name = "Connection", .value = "keep-alive" },
            .{ .name = "Set-Cookie", .value = "sid=secret" },
            .{ .name = "X-Mixed-Custom", .value = "ok" },
        };
        try Encoder.encodeResponse(arena, &out, 200, &headers);

        // `:status 200` is 0x88 (1 byte); next field is `set-cookie` (static 55 > 15),
        // emitted as Never Indexed (`0x10 | 0x0f = 0x1f`, followed by `55 - 15 = 40`).
        try testing.expectEqual(@as(u8, 0x88), out.items[0]);
        try testing.expectEqual(@as(u8, 0x1f), out.items[1]);
        try testing.expectEqual(@as(u8, 40), out.items[2]);

        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        const hs = try dec.decode(arena, out.items);
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "te"));
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "connection"));
        try testing.expectEqualStrings("sid=secret", findHeader(hs, "set-cookie").?);
        try testing.expectEqualStrings("ok", findHeader(hs, "x-mixed-custom").?);
    }

    // encodeRequest retains `te: trailers` (folding case & OWS and normalizing to
    // lowercase "trailers") and drops multi-value or other transfer codings.
    {
        var out: std.ArrayList(u8) = .empty;
        const headers = [_]Header{
            .{ .name = "TE", .value = "gzip" },
            .{ .name = "te", .value = "Trailers" },
            .{ .name = "TE", .value = " \ttrailers " },
            .{ .name = "te", .value = "trailers, deflate" },
            .{ .name = "TE", .value = "trailers" },
            .{ .name = "Authorization", .value = "Bearer tok" },
        };
        try Encoder.encodeRequest(arena, &out, "POST", "https", "/rpc", "api.example.com", &headers);

        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        const hs = try dec.decode(arena, out.items);
        var te_count: usize = 0;
        for (hs) |h| {
            if (std.mem.eql(u8, h.name, "te")) {
                try testing.expectEqualStrings("trailers", h.value);
                te_count += 1;
            }
        }
        try testing.expectEqual(@as(usize, 3), te_count);
        try testing.expectEqualStrings("Bearer tok", findHeader(hs, "authorization").?);
    }
}

test "StaticTable.findName bucket lookup matches linear scan for all entries (#41)" {
    for (hp.StaticTable.entries, 0..) |entry, i| {
        // Compute expected first-match 1-based index linearly.
        var expected: usize = i + 1;
        for (hp.StaticTable.entries[0..i], 0..) |prev, j| {
            if (std.mem.eql(u8, prev.name, entry.name)) {
                expected = j + 1;
                break;
            }
        }
        try testing.expectEqual(@as(?usize, expected), hp.StaticTable.findName(entry.name));

        // Verify case-insensitive match with uppercased name.
        var upper: [64]u8 = undefined;
        for (entry.name, 0..) |ch, k| upper[k] = std.ascii.toUpper(ch);
        try testing.expectEqual(@as(?usize, expected), hp.StaticTable.findName(upper[0..entry.name.len]));
    }
    try testing.expectEqual(@as(?usize, null), hp.StaticTable.findName(""));
    try testing.expectEqual(@as(?usize, null), hp.StaticTable.findName("x-not-in-static-table"));
    try testing.expectEqual(@as(?usize, null), hp.StaticTable.findName("way-longer-than-any-static-table-header-name-ever"));
}

test "DynamicTable ring buffer handles wrap-around, growth, eviction, and resize (#41)" {
    var dt = hp.DynamicTable.initWithSize(testing.allocator, 4096);
    defer dt.deinit();

    // Insert 40 entries (crosses initial 16 -> 32 -> 64 capacity doublings) and
    // verify newest-first indexing order.
    var kbuf: [16]u8 = undefined;
    var vbuf: [16]u8 = undefined;
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&kbuf, "k-{d}", .{i}) catch unreachable;
        const v = std.fmt.bufPrint(&vbuf, "v-{d}", .{i}) catch unreachable;
        try dt.add(k, v);
    }
    try testing.expectEqual(@as(usize, 40), dt.len());
    try testing.expectEqualStrings("k-39", dt.get(0).?.name);
    try testing.expectEqualStrings("v-39", dt.get(0).?.value);
    try testing.expectEqualStrings("k-0", dt.get(39).?.name);
    try testing.expectEqual(@as(?hp.StaticTable.Entry, null), dt.get(40));

    // Shrink max_size to force FIFO eviction of oldest entries, then add more to wrap.
    dt.setMaxSize(256);
    try testing.expect(dt.current_size <= 256);
    const keep_newest = dt.get(0).?.name;
    try testing.expectEqualStrings("k-39", keep_newest);

    for (40..90) |i| {
        const k = std.fmt.bufPrint(&kbuf, "k-{d}", .{i}) catch unreachable;
        const v = std.fmt.bufPrint(&vbuf, "v-{d}", .{i}) catch unreachable;
        try dt.add(k, v);
        try testing.expect(dt.current_size <= 256);
        try testing.expectEqualStrings(k, dt.get(0).?.name);
    }

    // RFC 7541 §4.4: adding an entry larger than max_size empties the table.
    const huge = @as([300]u8, @splat('z'));
    try dt.add("x-big", &huge);
    try testing.expectEqual(@as(usize, 0), dt.len());
    try testing.expectEqual(@as(usize, 0), dt.current_size);
}

test "Encoder avoids temporary allocations when encoding into pre-sized buffer (#41)" {
    // Pre-size `out` on a tight FixedBufferAllocator; encoding static + mixed-case
    // custom headers with Huffman must succeed with zero extra heap allocations.
    var backing: [512]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    const alloc = fba.allocator();

    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(alloc, 256);
    const before = fba.end_index;

    const headers = [_]Header{
        .{ .name = "Content-Type", .value = "application/json; charset=utf-8" },
        .{ .name = "Cache-Control", .value = "public, max-age=3600" },
        .{ .name = "X-Custom-Edge-Cache", .value = "HIT-aaaaaaaaaaaaaaaa" },
    };
    try Encoder.encodeResponse(alloc, &out, 200, &headers);
    // Zero extra allocations beyond the pre-allocated `out` capacity.
    try testing.expectEqual(before, fba.end_index);

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var dec_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer dec_arena.deinit();
    const hs = try dec.decode(dec_arena.allocator(), out.items);
    try testing.expectEqualStrings("application/json; charset=utf-8", findHeader(hs, "content-type").?);
    try testing.expectEqualStrings("HIT-aaaaaaaaaaaaaaaa", findHeader(hs, "x-custom-edge-cache").?);
}

test "StaticTable.isStaticSlice and Decoder zero-copy static borrowing" {
    for (hp.StaticTable.entries) |e| {
        try testing.expect(isStaticSlice(e.name));
        try testing.expect(isStaticSlice(e.value));
    }
    try testing.expect(!isStaticSlice("outside-rodata"));

    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    // :method GET (0x82), :scheme https (0x87), :path / (0x84), literal static-name :authority = "cdn.example"
    const block = [_]u8{
        0x82, 0x87, 0x84, 0x01, 0x0b, 'c', 'd', 'n', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    };
    const hs = try dec.decode(testing.allocator, &block);
    defer freeHeaders(testing.allocator, hs);

    try testing.expect(isStaticSlice(hs[0].name));
    try testing.expect(isStaticSlice(hs[0].value));
    try testing.expect(isStaticSlice(hs[3].name));
    try testing.expect(!isStaticSlice(hs[3].value));
    try testing.expectEqualStrings("cdn.example", hs[3].value);
}

test "DynamicTable contiguous circular byte pool performs zero allocations in steady state" {
    var backing: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    const alloc = fba.allocator();

    var dt = hp.DynamicTable.initWithSize(alloc, 256);
    defer dt.deinit();

    try dt.add("x-seed", "initial");
    const steady_mark = fba.end_index;

    var kbuf: [16]u8 = undefined;
    var vbuf: [32]u8 = undefined;
    for (0..200) |i| {
        const k = std.fmt.bufPrint(&kbuf, "x-hdr-{d}", .{i}) catch unreachable;
        const v = std.fmt.bufPrint(&vbuf, "val-{d}-payload", .{i}) catch unreachable;
        try dt.add(k, v);
        try testing.expectEqual(steady_mark, fba.end_index);
        const top = dt.get(0).?;
        try testing.expectEqualStrings(k, top.name);
        try testing.expectEqualStrings(v, top.value);
    }
}

test "Decoder.decodeDiscard synchronizes dynamic table and rejects bombs with zero output allocs" {
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    var enc = EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);

    // Block 1 (refused stream): seeds dynamic table via EncoderContext.
    var b1: std.ArrayList(u8) = .empty;
    defer b1.deinit(testing.allocator);
    try enc.encodeRequest(testing.allocator, &b1, "GET", "https", "/refused", "edge.cdn.test", &.{
        .{ .name = "x-cdn-pop", .value = "hkg-01" },
        .{ .name = "user-agent", .value = "zig-cdn-bench/2.0" },
    });
    try dec.decodeDiscard(b1.items);

    // Block 2 (accepted stream): references dynamic indices from Block 1!
    var b2: std.ArrayList(u8) = .empty;
    defer b2.deinit(testing.allocator);
    try enc.encodeRequest(testing.allocator, &b2, "GET", "https", "/accepted", "edge.cdn.test", &.{
        .{ .name = "x-cdn-pop", .value = "hkg-01" },
        .{ .name = "user-agent", .value = "zig-cdn-bench/2.0" },
    });
    try testing.expect(b2.items.len < b1.items.len);

    const hs = try dec.decode(testing.allocator, b2.items);
    defer freeHeaders(testing.allocator, hs);
    try testing.expectEqualStrings("edge.cdn.test", findHeader(hs, ":authority").?);
    try testing.expectEqualStrings("hkg-01", findHeader(hs, "x-cdn-pop").?);
    try testing.expectEqualStrings("zig-cdn-bench/2.0", findHeader(hs, "user-agent").?);
}

test "EncoderContext compresses repeatable CDN headers, skips high-churn fields, and emits RFC 7541 §4.2 TSUs" {
    var enc = EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const resp_headers = [_]Header{
        .{ .name = "Server", .value = "zig-cdn-edge/2.0" },
        .{ .name = "Cache-Control", .value = "public, max-age=31536000, immutable" },
        .{ .name = "Strict-Transport-Security", .value = "max-age=63072000; includeSubDomains" },
        .{ .name = "ETag", .value = "\"obj-1\"" }, // high-churn -> not indexed
        .{ .name = "Set-Cookie", .value = "sid=topsecret" }, // sensitive -> Never Indexed (0x10)
    };

    var out1: std.ArrayList(u8) = .empty;
    defer out1.deinit(testing.allocator);
    try enc.encodeResponse(testing.allocator, &out1, 200, &resp_headers, 1024);
    const hs1 = try dec.decode(arena, out1.items);
    try testing.expectEqualStrings("zig-cdn-edge/2.0", findHeader(hs1, "server").?);
    try testing.expectEqualStrings("1024", findHeader(hs1, "content-length").?);

    // ETag and Content-Length must NOT have entered the encoder's dynamic table,
    // while Server, Cache-Control, and Strict-Transport-Security MUST be indexed (3 entries).
    try testing.expectEqual(@as(usize, 3), enc.dyn.len());

    var out2: std.ArrayList(u8) = .empty;
    defer out2.deinit(testing.allocator);
    try enc.encodeResponse(testing.allocator, &out2, 200, &resp_headers, 2048);
    // Second response compresses the 3 long headers to 3 single-byte indices!
    try testing.expect(out2.items.len * 2 < out1.items.len);
    const hs2 = try dec.decode(arena, out2.items);
    try testing.expectEqualStrings("public, max-age=31536000, immutable", findHeader(hs2, "cache-control").?);
    try testing.expectEqualStrings("sid=topsecret", findHeader(hs2, "set-cookie").?);
    try testing.expectEqualStrings("2048", findHeader(hs2, "content-length").?);

    // Simulate peer shrinking SETTINGS_HEADER_TABLE_SIZE to 64 then raising to 2048:
    // RFC 7541 §4.2 requires emitting TSU(64) followed by TSU(2048) on next block.
    enc.notePeerHeaderTableSize(64, 64);
    enc.notePeerHeaderTableSize(2048, 2048);

    var out3: std.ArrayList(u8) = .empty;
    defer out3.deinit(testing.allocator);
    try enc.encodeResponse(testing.allocator, &out3, 204, &.{.{ .name = "x-after", .value = "resize" }}, null);
    // TSU(64): 0x20 | 31 = 0x3f, 64 - 31 = 33 (0x21)
    try testing.expectEqual(@as(u8, 0x3f), out3.items[0]);
    try testing.expectEqual(@as(u8, 33), out3.items[1]);
    const hs3 = try dec.decode(arena, out3.items);
    try testing.expectEqual(@as(usize, 2048), dec.dyn.max_size);
    try testing.expectEqualStrings("204", findHeader(hs3, ":status").?);
    try testing.expectEqualStrings("resize", findHeader(hs3, "x-after").?);
}

test "Batch 2: HPACK OOM preservation, TSU edge cases, response status/204 CL, plain CONNECT, and trailer validation" {
    // 1. Decoder.literal preserves error.OutOfMemory rather than mapping to Truncated.
    {
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(testing.allocator);
        try Encoder.encodeTrailers(testing.allocator, &blk, &.{.{ .name = "x-oom", .value = "payload" }});
        var fail_alloc = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(error.OutOfMemory, dec.decode(fail_alloc.allocator(), blk.items));
    }

    // 2. configureLocalMax: shrink then revert to dyn.max_size before encoding still emits TSU pair.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        enc.configureLocalMax(64);
        enc.configureLocalMax(4096);
        try testing.expectEqual(@as(?usize, 64), enc.pending_min_size);
        try testing.expectEqual(@as(?usize, 4096), enc.pending_target_size);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &out, 200, &.{}, null);
        // Must begin with TSU(64) (0x3f 0x21).
        try testing.expectEqual(@as(u8, 0x3f), out.items[0]);
        try testing.expectEqual(@as(u8, 33), out.items[1]);
    }

    // 3. notePeerHeaderTableSize: peer lowers 4096 -> 2048 while local_max=1024 still emits TSU(1024).
    {
        var enc = EncoderContext.initWithMaxSize(1024);
        defer enc.deinit(testing.allocator);
        enc.notePeerHeaderTableSize(2048, 2048);
        try testing.expectEqual(@as(?usize, 1024), enc.pending_target_size);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &out, 200, &.{}, null);
        // TSU prefix byte has bits 001xxxxx (0x20..0x3f).
        try testing.expect((out.items[0] & 0xe0) == 0x20);
    }

    // 4. encodeResponse rejects invalid statuses (99, 101, 600) and suppresses content-length on 1xx/204.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);

        try testing.expectError(error.InvalidHeader, enc.encodeResponse(testing.allocator, &out, 99, &.{}, null));
        try testing.expectError(error.InvalidHeader, enc.encodeResponse(testing.allocator, &out, 101, &.{}, null));
        try testing.expectError(error.InvalidHeader, enc.encodeResponse(testing.allocator, &out, 600, &.{}, null));

        try enc.encodeResponse(testing.allocator, &out, 204, &.{
            .{ .name = "content-length", .value = "10" },
            .{ .name = "x-ok", .value = "1" },
        }, 10);
        const hs = try dec.decode(testing.allocator, out.items);
        defer freeHeaders(testing.allocator, hs);
        try testing.expectEqualStrings("204", findHeader(hs, ":status").?);
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "content-length"));
        try testing.expectEqualStrings("1", findHeader(hs, "x-ok").?);
    }

    // 5. Plain RFC 9113 §8.5 CONNECT omits :scheme/:path; encodeTrailers rejects connection-specific & te.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);

        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "", "", "bad/host", null, &.{}));
        try enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "", "", "proxy.test:443", null, &.{});
        const hs = try dec.decode(testing.allocator, out.items);
        defer freeHeaders(testing.allocator, hs);
        try testing.expectEqualStrings("CONNECT", findHeader(hs, ":method").?);
        try testing.expectEqualStrings("proxy.test:443", findHeader(hs, ":authority").?);
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, ":scheme"));
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, ":path"));

        out.clearRetainingCapacity();
        try testing.expectError(error.InvalidHeader, enc.encodeTrailers(testing.allocator, &out, &.{.{ .name = "connection", .value = "close" }}));
        try testing.expectError(error.InvalidHeader, enc.encodeTrailers(testing.allocator, &out, &.{.{ .name = "te", .value = "trailers" }}));
    }
}

test "R2 Batch 1: stateless Encoder long uppercase header leak-free and encodeResponseEx forbid_content_length" {
    // 1. Stateless Encoder.emitField must free >256B lowercased header names on GPA.
    {
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var long_upper: [272]u8 = @splat('A');
        long_upper[0] = 'X';
        long_upper[1] = '-';
        var long_lower: [272]u8 = @splat('a');
        long_lower[0] = 'x';
        long_lower[1] = '-';
        try Encoder.encodeRequest(testing.allocator, &out, "GET", "https", "/", "example.com", &.{
            .{ .name = &long_upper, .value = "val" },
        });
        const hs = try dec.decode(testing.allocator, out.items);
        defer freeHeaders(testing.allocator, hs);
        try testing.expectEqualStrings("val", findHeader(hs, &long_lower).?);
    }

    // 2. EncoderContext.encodeResponseEx(..., forbid_content_length=true) omits both explicit & auto CL.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try enc.encodeResponseEx(testing.allocator, &out, 200, &.{
            .{ .name = "content-length", .value = "42" },
            .{ .name = "x-connect", .value = "ok" },
        }, 42, true);
        const hs = try dec.decode(testing.allocator, out.items);
        defer freeHeaders(testing.allocator, hs);
        try testing.expectEqualStrings("200", findHeader(hs, ":status").?);
        try testing.expectEqualStrings("ok", findHeader(hs, "x-connect").?);
        try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "content-length"));
    }
}

test "R2 Batch 2: EncoderContext.encodeRequestEx strict CONNECT/protocol/path checks" {
    var enc = EncoderContext.initWithMaxSize(4096);
    defer enc.deinit(testing.allocator);
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);

    // Non-CONNECT must reject `:protocol`.
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/ws", "example.com", "websocket", &.{}));
    // Extended CONNECT requires valid token `:protocol` and non-empty valid `:authority`.
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "https", "/ws", "example.com", "bad proto", &.{}));
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "https", "/ws", "", "websocket", &.{}));
    // Plain CONNECT requires `host:port` `:authority`.
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "", "", "example.com", null, &.{}));
    // `:path` must reject SP / HTAB / CTLs.
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/a b", "example.com", null, &.{}));
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/a\tb", "example.com", null, &.{}));
    try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/a\x7fb", "example.com", null, &.{}));

    // Valid Extended CONNECT succeeds and round-trips all 5 pseudo-headers.
    try enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "https", "/ws", "example.com", "websocket", &.{});
    const hs1 = try dec.decode(testing.allocator, out.items);
    defer freeHeaders(testing.allocator, hs1);
    try testing.expectEqualStrings("CONNECT", findHeader(hs1, ":method").?);
    try testing.expectEqualStrings("websocket", findHeader(hs1, ":protocol").?);
    try testing.expectEqualStrings("https", findHeader(hs1, ":scheme").?);
    try testing.expectEqualStrings("/ws", findHeader(hs1, ":path").?);
    try testing.expectEqualStrings("example.com", findHeader(hs1, ":authority").?);

    // Valid IPv6 plain CONNECT with port succeeds.
    out.clearRetainingCapacity();
    try enc.encodeRequestEx(testing.allocator, &out, "CONNECT", "", "", "[::1]:443", null, &.{});
    const hs2 = try dec.decode(testing.allocator, out.items);
    defer freeHeaders(testing.allocator, hs2);
    try testing.expectEqualStrings("[::1]:443", findHeader(hs2, ":authority").?);
}

test "R3 Batch 2: encodeRequestEx host/:path RFC 9113 checks, TSU reduced flag, and emitFieldLower OOM atomicity" {
    // 1. RFC 9113 §8.3.1 host vs :authority and http/https/ws/wss :path leading '/'.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);

        // Mismatched host vs :authority, duplicate host, invalid host.
        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/", "good.example", null, &.{
            .{ .name = "Host", .value = "evil.example" },
        }));
        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/", "good.example", null, &.{
            .{ .name = "host", .value = "good.example" },
            .{ .name = "Host", .value = "good.example" },
        }));
        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "/", "", null, &.{
            .{ .name = "host", .value = "bad/host" },
        }));
        // Non-'/' path rejected on GET/http/https/ws/wss; allowed on OPTIONS *.
        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "https", "*", "example.com", null, &.{}));
        try testing.expectError(error.InvalidHeader, enc.encodeRequestEx(testing.allocator, &out, "GET", "http", "relative", "example.com", null, &.{}));

        try enc.encodeRequestEx(testing.allocator, &out, "OPTIONS", "https", "*", "example.com", null, &.{
            .{ .name = "Host", .value = "EXAMPLE.COM" },
        });
        try testing.expect(out.items.len > 0);
    }

    // 2. `notePeerHeaderTableSizeEx(..., reduced=true)` emits TSU even when min==prev_peer.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        enc.notePeerHeaderTableSizeEx(4096, 4096, true);
        try testing.expectEqual(@as(?usize, 4096), enc.pending_target_size);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &out, 200, &.{}, null);
        try testing.expect((out.items[0] & 0xe0) == 0x20); // TSU prefix
    }

    // 3. `emitFieldLower` under OOM on `dyn` allocation falls back to literal-without-indexing
    //    so wire output and `enc.dyn` remain strictly synchronized.
    {
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try out.ensureTotalCapacity(testing.allocator, 256);

        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try enc.encodeResponse(failing.allocator(), &out, 200, &.{
            .{ .name = "x-custom-hdr", .value = "edge-val" },
        }, null);
        // `dyn` remained empty AND wire output decoded cleanly without indexing (0x00, not 0x40).
        try testing.expectEqual(@as(usize, 0), enc.dyn.len());
        const hs = try dec.decode(testing.allocator, out.items);
        defer freeHeaders(testing.allocator, hs);
        try testing.expectEqualStrings("edge-val", findHeader(hs, "x-custom-hdr").?);
        try testing.expectEqual(@as(usize, 0), dec.dyn.len());
    }
}

test "R4: public stateless Encoder enforces outbound header/status/trailer validation and strips 1xx/204 CL" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);

    // Invalid response statuses & header injection rejected before writing output.
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(testing.allocator, &out, 101, &.{}));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(testing.allocator, &out, 99, &.{}));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(testing.allocator, &out, 600, &.{}));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(testing.allocator, &out, 200, &.{
        .{ .name = ":status", .value = "200" },
    }));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeResponse(testing.allocator, &out, 200, &.{
        .{ .name = "x-ok", .value = "bad\r\nvalue" },
    }));
    try testing.expectEqual(@as(usize, 0), out.items.len);

    // 204 strips content-length just like EncoderContext.
    try Encoder.encodeResponse(testing.allocator, &out, 204, &.{
        .{ .name = "content-length", .value = "10" },
        .{ .name = "x-tag", .value = "ok" },
    });
    var dec = Decoder.init(testing.allocator, 4096);
    defer dec.deinit();
    const hs = try dec.decode(testing.allocator, out.items);
    defer freeHeaders(testing.allocator, hs);
    try testing.expectEqualStrings("204", findHeader(hs, ":status").?);
    try testing.expectEqual(@as(?[]const u8, null), findHeader(hs, "content-length"));
    try testing.expectEqualStrings("ok", findHeader(hs, "x-tag").?);

    // Request validation rejects bad path/method/host mismatch/headers.
    out.clearRetainingCapacity();
    try testing.expectError(Error.InvalidHeader, Encoder.encodeRequest(testing.allocator, &out, "GET", "https", "no-slash", "example.com", &.{}));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeRequest(testing.allocator, &out, "GET", "https", "/", "example.com", &.{
        .{ .name = "host", .value = "other.example" },
    }));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeRequest(testing.allocator, &out, "GET", "https", "/", "example.com", &.{
        .{ .name = "bad=name", .value = "1" },
    }));

    // Trailer validation rejects pseudo-headers, connection-specific headers, and `te`.
    try testing.expectError(Error.InvalidHeader, Encoder.encodeTrailers(testing.allocator, &out, &.{
        .{ .name = ":status", .value = "200" },
    }));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeTrailers(testing.allocator, &out, &.{
        .{ .name = "te", .value = "trailers" },
    }));
    try testing.expectError(Error.InvalidHeader, Encoder.encodeTrailers(testing.allocator, &out, &.{
        .{ .name = "connection", .value = "close" },
    }));
}

test "R5: Decoder.decode and decodeDiscard reject oversized literals before allocating decoded payload" {
    const big_val: [4096]u8 = @splat('a');

    // 1. Static-table name + oversized raw/Huffman value (4 KiB > 256 B max_list_size):
    //    both decode() and decodeDiscard() reject with ZERO heap allocations.
    var raw_idx_blk: std.ArrayList(u8) = .empty;
    defer raw_idx_blk.deinit(testing.allocator);
    try raw_idx_blk.append(testing.allocator, 0x40 | 31); // incremental indexing, name idx 31 ("content-type")
    try hp.encodeString(&big_val, false, testing.allocator, &raw_idx_blk);

    var huff_idx_blk: std.ArrayList(u8) = .empty;
    defer huff_idx_blk.deinit(testing.allocator);
    try huff_idx_blk.append(testing.allocator, 0x40 | 31);
    try hp.encodeString(&big_val, true, testing.allocator, &huff_idx_blk);

    // 2. Oversized literal name (4 KiB > 256 B): rejected with ZERO heap allocations.
    var huff_name_blk: std.ArrayList(u8) = .empty;
    defer huff_name_blk.deinit(testing.allocator);
    try huff_name_blk.append(testing.allocator, 0x40);
    try hp.encodeString(&big_val, true, testing.allocator, &huff_name_blk);
    try hp.encodeString("v", false, testing.allocator, &huff_name_blk);

    for ([_][]const u8{ raw_idx_blk.items, huff_idx_blk.items, huff_name_blk.items }) |blk| {
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        dec.max_list_size = 256;
        var failing_arena = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(Error.HeaderListTooLarge, dec.decode(failing_arena.allocator(), blk));
        try testing.expectEqual(@as(usize, 0), failing_arena.alloc_index);

        var failing_gpa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        var dec_d = Decoder.init(failing_gpa.allocator(), 4096);
        defer dec_d.deinit();
        dec_d.max_list_size = 256;
        try testing.expectError(Error.HeaderListTooLarge, dec_d.decodeDiscard(blk));
        try testing.expectEqual(@as(usize, 0), failing_gpa.alloc_index);
    }

    // 3. Small literal name ("x-big") + oversized 4 KiB Huffman value:
    //    decode() allocates only the 5-byte name (freed by errdefer) and never allocates the 4 KiB value;
    //    decodeDiscard() decodes the small name onto stack scratch -> ZERO heap allocations.
    var lit_huff_blk: std.ArrayList(u8) = .empty;
    defer lit_huff_blk.deinit(testing.allocator);
    try lit_huff_blk.append(testing.allocator, 0x40);
    try hp.encodeString("x-big", true, testing.allocator, &lit_huff_blk);
    try hp.encodeString(&big_val, true, testing.allocator, &lit_huff_blk);
    {
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        dec.max_list_size = 256;
        var failing_arena = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
        try testing.expectError(Error.HeaderListTooLarge, dec.decode(failing_arena.allocator(), lit_huff_blk.items));
        try testing.expectEqual(@as(usize, 1), failing_arena.alloc_index);

        var failing_gpa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        var dec_d = Decoder.init(failing_gpa.allocator(), 4096);
        defer dec_d.deinit();
        dec_d.max_list_size = 256;
        try testing.expectError(Error.HeaderListTooLarge, dec_d.decodeDiscard(lit_huff_blk.items));
        try testing.expectEqual(@as(usize, 0), failing_gpa.alloc_index);
    }

    // 4. Invalid Huffman bits inside an oversized-candidate literal still report Truncated (compression error).
    var bad_huff: std.ArrayList(u8) = .empty;
    defer bad_huff.deinit(testing.allocator);
    try bad_huff.append(testing.allocator, 0x00);
    try hp.encodeString("x-k", false, testing.allocator, &bad_huff);
    // 200 bytes of 0xff (all-ones EOS pattern -> InvalidHuffmanCode).
    try bad_huff.append(testing.allocator, 0x80 | 0x7f);
    try bad_huff.append(testing.allocator, 200 - 127);
    try bad_huff.appendNTimes(testing.allocator, 0xff, 200);
    var dec_bad = Decoder.init(testing.allocator, 4096);
    defer dec_bad.deinit();
    dec_bad.max_list_size = 128;
    try testing.expectError(Error.Truncated, dec_bad.decode(testing.allocator, bad_huff.items));
    try testing.expectError(Error.Truncated, dec_bad.decodeDiscard(bad_huff.items));
}

test "Issue #70: single-allocation Huffman decode and StaticTable/EncoderContext fast paths" {
    const CountAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,
        resizes: usize = 0,

        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (alignment == .@"1") self.allocs += 1;
            return self.backing.rawAlloc(len, alignment, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.resizes += 1;
            return self.backing.rawResize(memory, alignment, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.resizes += 1;
            return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, alignment, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free },
            };
        }
    };

    try testing.expectEqual(@as(?usize, 16), hp.StaticTable.findNameValue("accept-encoding", "gzip, deflate"));
    try testing.expectEqual(@as(?usize, null), hp.StaticTable.findNameValue("accept-encoding", "br"));
    try testing.expectEqual(@as(?usize, null), hp.StaticTable.findNameValue("x-custom", "v"));

    for ([_]usize{ 120, 900 }) |val_len| {
        const plain = try testing.allocator.alloc(u8, val_len);
        defer testing.allocator.free(plain);
        @memset(plain, 'a');

        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var blk: std.ArrayList(u8) = .empty;
        defer blk.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &blk, 200, &.{
            .{ .name = "etag", .value = plain },
        }, null);
        try testing.expectEqual(@as(usize, 0), enc.dyn.count);

        var ca: CountAlloc = .{ .backing = testing.allocator };
        var dec = Decoder.init(testing.allocator, 4096);
        defer dec.deinit();
        const hs = try dec.decode(ca.allocator(), blk.items);
        defer {
            ca.allocator().free(hs[1].value);
            ca.allocator().free(hs);
        }
        try testing.expectEqual(@as(usize, 2), hs.len);
        try testing.expectEqualStrings(plain, hs[1].value);
        try testing.expectEqual(@as(usize, 1), ca.allocs);
    }
}

test "Decoder enforces initial 4096 cap above 4096 and transitions cleanly on applyAckedMaxTableSize" {
    // 1. max_table_size > 4096 keeps initial dyn.max_size at 4096 until explicit TSU.
    {
        var dec = Decoder.init(testing.allocator, 16_384);
        defer dec.deinit();
        try testing.expectEqual(@as(usize, 4096), dec.dyn.max_size);

        var big_val: [2048]u8 = undefined;
        @memset(&big_val, 'v');
        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);

        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var blk1: std.ArrayList(u8) = .empty;
        defer blk1.deinit(testing.allocator);
        try enc.encodeResponse(testing.allocator, &blk1, 200, &.{
            .{ .name = "x-a", .value = &big_val },
            .{ .name = "x-b", .value = &big_val },
        }, null);
        // Only x-b fits in 4096 (each entry = 3 + 2048 + 32 = 2083B; 2 entries = 4166 > 4096),
        // so x-a MUST have been evicted! Accessing dynamic index 63 must fail.
        _ = try dec.decode(arena.allocator(), blk1.items);
        try testing.expectEqual(@as(usize, 1), dec.dyn.len());
        const bad_idx63 = [_]u8{0xbf}; // indexed 63 (0x80 | 63)
        try testing.expectError(Error.InvalidIndex, dec.decode(arena.allocator(), &bad_idx63));
    }

    // 2. initConn allows 0.5-RTT 4096-table blocks pre-ACK even when target_max_table_size == 0,
    //    then evicts and enforces max_table_size == 0 after applyAckedMaxTableSize.
    {
        var dec = Decoder.initConn(testing.allocator, 0);
        defer dec.deinit();
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();

        var enc = EncoderContext.initWithMaxSize(4096);
        defer enc.deinit(testing.allocator);
        var b1: std.ArrayList(u8) = .empty;
        defer b1.deinit(testing.allocator);
        try enc.encodeRequest(testing.allocator, &b1, "GET", "https", "/p1", "a.test", &.{});
        _ = try dec.decode(arena.allocator(), b1.items);
        try testing.expect(dec.dyn.len() > 0);

        // Second pre-ACK pipelined request referencing index 62 succeeds.
        var b2: std.ArrayList(u8) = .empty;
        defer b2.deinit(testing.allocator);
        try enc.encodeRequest(testing.allocator, &b2, "GET", "https", "/p2", "a.test", &.{});
        const hs2 = try dec.decode(arena.allocator(), b2.items);
        try testing.expectEqualStrings("a.test", hs2[3].value);

        // After SETTINGS(ACK), dyn shrinks to 0 and stale dynamic index 62 fails.
        dec.applyAckedMaxTableSize(0);
        try testing.expectEqual(@as(usize, 0), dec.dyn.max_size);
        try testing.expectEqual(@as(usize, 0), dec.dyn.len());
        const idx62 = [_]u8{0xbe};
        try testing.expectError(Error.InvalidIndex, dec.decode(arena.allocator(), &idx62));
    }
}
