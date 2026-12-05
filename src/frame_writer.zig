//! Shared serialized HTTP/2 outbound frame writer (`FrameWriter`), unifying
//! connection-stateful HPACK encoding, vectored frame emission, outbound write
//! deadlines (`write_timeout_ms`), and the non-blocking high-priority control
//! piggyback queue (`ctrl_buf`) across both `Server` and `Client`.
//!
//! Lock hierarchy: `mu -> ctrl_mu` (or `ctrl_mu` standalone when `mu.tryLock()`
//! misses). `finishAndUnlock` performs hand-over-hand unlocking of `mu` while
//! holding `ctrl_mu` so no queued control frame is ever stranded idle.

const std = @import("std");
const Io = std.Io;
const proto = @import("proto.zig");
const hpack = @import("hpack.zig");

pub const HtsUpdate = struct {
    min: u32,
    last: u32,
    /// True when an intermediate reduction occurred (e.g. peer raised then lowered
    /// `SETTINGS_HEADER_TABLE_SIZE` within one SETTINGS frame) so RFC 7541 §4.2
    /// emits a Dynamic Table Size Update even if `min == prev_peer`.
    reduced: bool = false,
};

pub const FrameWriter = struct {
    io: Io,
    w: *Io.Writer,
    gpa: ?std.mem.Allocator = null,
    write_timeout_ms: u64 = 0,
    on_broken_ctx: ?*anyopaque = null,
    on_broken_fn: ?*const fn (ctx: *anyopaque) void = null,

    mu: Io.Mutex = .init,
    batch_waiters: std.atomic.Value(u32) = .init(0),
    reader_batch: std.atomic.Value(bool) = .init(false),
    has_unflushed: std.atomic.Value(bool) = .init(false),
    /// Caller's `Io.CancelProtection` saved while `mu` is held so external task
    /// cancellation (`Io.Select.cancel` / `Io.Group.cancel`) never aborts an
    /// in-flight frame write or poisons `broken = true` on a shared connection.
    /// Actual socket stalls remain bounded by `write_timeout_ms` (`runTimed`).
    saved_cancel_prot: Io.CancelProtection = .unblocked,
    /// Poisoned on any write/flush failure or timeout so concurrent writers
    /// never emit misaligned frames after a partial frame landed on the wire.
    broken: bool = false,
    /// Set when `drainCtrlToBufferLocked` moves queued control frames into `w`
    /// that have not yet been flushed via `flushLocked`, ensuring early stream
    /// bailouts (`StreamReset` / `InvalidHeader`) never strand `GOAWAY` or `PING`.
    ctrl_unflushed: bool = false,
    /// Outbound connection-stateful HPACK encoder & reusable scratch buffer,
    /// mutated strictly under `mu` in exact on-wire `HEADERS` emission order.
    enc: hpack.EncoderContext = .{},
    hpack_buf: std.ArrayList(u8) = .empty,

    /// High-priority non-blocking control-frame queue (`PING ACK`, `SETTINGS ACK`,
    /// `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`, `PRIORITY_UPDATE`).
    /// Hard-capped by `max_ctrl_buf_bytes` so a slow/zero-window peer cannot
    /// exhaust memory while `mu` is held in `w.flush()`.
    max_ctrl_buf_bytes: usize = 256 * 1024,
    ctrl_mu: Io.Mutex = .init,
    ctrl_buf: std.ArrayList(u8) = .empty,
    ctrl_drain: std.ArrayList(u8) = .empty,
    ctrl_hts_min: ?u32 = null,
    ctrl_hts_last: ?u32 = null,
    ctrl_hts_reduced: bool = false,
    ctrl_broken: bool = false,
    /// Guarantees `on_broken_fn` fires at most once across `markBrokenAndUnlock`
    /// and `failCtrlAllocAndUnlock`.
    broken_notified: std.atomic.Value(bool) = .init(false),

    const ctrl_drain_retain_cap: usize = 16 * 1024;
    pub const hpack_buf_retain_cap: usize = 16 * 1024;

    pub fn deinitWithAllocator(self: *FrameWriter, fallback_gpa: std.mem.Allocator) void {
        const alloc = self.gpa orelse fallback_gpa;
        self.ctrl_buf.deinit(alloc);
        self.ctrl_drain.deinit(alloc);
        self.hpack_buf.deinit(alloc);
        self.enc.deinit(alloc);
    }

    pub fn deinit(self: *FrameWriter) void {
        if (self.gpa) |gpa| {
            self.deinitWithAllocator(gpa);
        }
    }

    pub fn lock(self: *FrameWriter) void {
        self.mu.lockUncancelable(self.io);
        self.saved_cancel_prot = self.io.swapCancelProtection(.blocked);
    }

    pub fn lockForBatch(self: *FrameWriter) void {
        if (!self.mu.tryLock()) {
            _ = self.batch_waiters.fetchAdd(1, .acq_rel);
            self.mu.lockUncancelable(self.io);
            _ = self.batch_waiters.fetchSub(1, .acq_rel);
        }
        self.saved_cancel_prot = self.io.swapCancelProtection(.blocked);
    }

    pub fn canDeferBatchFlush(self: *FrameWriter, wire_bytes: usize) bool {
        if (self.batch_waiters.load(.acquire) == 0 and !self.reader_batch.load(.acquire)) return false;
        const cap = self.w.buffer.len;
        if (cap < 4096) return false;
        const limit = (cap * 3) / 4;
        if (self.w.end > limit or wire_bytes > limit - self.w.end) return false;
        self.ctrl_mu.lockUncancelable(self.io);
        const ok = !self.ctrl_broken and self.ctrl_buf.items.len == 0;
        self.ctrl_mu.unlock(self.io);
        return ok;
    }

    pub inline fn noteDeferredFlushLocked(self: *FrameWriter) void {
        self.ctrl_unflushed = true;
        self.has_unflushed.store(true, .seq_cst);
    }

    fn tryLock(self: *FrameWriter) bool {
        if (!self.mu.tryLock()) return false;
        self.saved_cancel_prot = self.io.swapCancelProtection(.blocked);
        return true;
    }

    pub fn unlock(self: *FrameWriter) void {
        const prev_prot = self.saved_cancel_prot;
        self.saved_cancel_prot = .unblocked;
        self.mu.unlock(self.io);
        _ = self.io.swapCancelProtection(prev_prot);
    }

    inline fn notifyBroken(self: *FrameWriter, fire_callback: bool) void {
        if (fire_callback and !self.broken_notified.swap(true, .acq_rel)) {
            if (self.on_broken_fn) |cb| cb(self.on_broken_ctx.?);
        }
    }

    fn markBrokenLocked(self: *FrameWriter) void {
        self.broken = true;
        self.ctrl_unflushed = false;
        self.has_unflushed.store(false, .seq_cst);
        self.ctrl_mu.lockUncancelable(self.io);
        self.ctrl_broken = true;
        self.ctrl_buf.clearRetainingCapacity();
        self.ctrl_hts_min = null;
        self.ctrl_hts_last = null;
        self.ctrl_hts_reduced = false;
        self.ctrl_mu.unlock(self.io);
    }

    /// Marks the writer broken, releases `mu` (restoring `CancelProtection`),
    /// and ONLY THEN invokes `on_broken_fn` so callbacks never run under `mu`
    /// or with cancellation blocked.
    pub fn markBrokenAndUnlock(self: *FrameWriter, fire_callback: bool) void {
        self.markBrokenLocked();
        self.unlock();
        self.notifyBroken(fire_callback);
    }

    fn resetCtrlDrain(self: *FrameWriter) void {
        if (self.ctrl_drain.capacity > ctrl_drain_retain_cap) {
            if (self.gpa) |gpa| {
                self.ctrl_drain.clearAndFree(gpa);
                return;
            }
        }
        self.ctrl_drain.clearRetainingCapacity();
    }

    /// Releases oversized transient `hpack_buf` capacity (`> hpack_buf_retain_cap`)
    /// back to the allocator so a single huge header block never stays pinned on
    /// long-lived idle connections. Caller holds `mu`.
    pub fn resetHpackBuf(self: *FrameWriter, fallback_gpa: ?std.mem.Allocator) void {
        if (self.hpack_buf.capacity > hpack_buf_retain_cap) {
            if (self.gpa orelse fallback_gpa) |alloc| {
                self.hpack_buf.clearAndFree(alloc);
                return;
            }
        }
        self.hpack_buf.clearRetainingCapacity();
    }

    /// Flushes `self.w` and clears `ctrl_unflushed`. Caller holds `mu`.
    pub fn flushLocked(self: *FrameWriter) !void {
        try self.w.flush();
        self.ctrl_unflushed = false;
        self.has_unflushed.store(false, .seq_cst);
    }

    /// Marks the control queue broken on an OOM/cap overflow while `ctrl_mu` is
    /// held (without `mu`), syncs `self.broken = true` if `mu` is already free,
    /// and ONLY THEN invokes `on_broken_fn` (at most once) so `self` is never
    /// touched after the callback fires.
    pub fn failCtrlAllocAndUnlock(self: *FrameWriter, fire_callback: bool) void {
        self.ctrl_broken = true;
        self.ctrl_buf.clearRetainingCapacity();
        self.ctrl_hts_min = null;
        self.ctrl_hts_last = null;
        self.ctrl_hts_reduced = false;
        self.ctrl_mu.unlock(self.io);
        if (self.tryLock()) {
            self.broken = true;
            self.unlock();
        }
        self.notifyBroken(fire_callback);
    }

    /// Writes one frame; assumes `mu` is held. Uses `writeVecAll` to submit the
    /// 9-byte header and payload together without splitting `drain` calls.
    pub fn frameLocked(
        self: *FrameWriter,
        ftype: proto.FrameType,
        flags: u8,
        sid: u31,
        payload: []const u8,
    ) !void {
        std.debug.assert(payload.len <= 0xff_ffff);
        var hdr: [9]u8 = undefined;
        proto.putHeader(&hdr, payload.len, ftype, flags, sid);
        if (payload.len > 0) {
            var vecs = [_][]const u8{ &hdr, payload };
            try self.w.writeVecAll(&vecs);
        } else {
            try self.w.writeAll(&hdr);
        }
    }

    /// Writes `data` as one or more `DATA` frames (`<= max_frame`) without flushing.
    /// Caller holds `mu`.
    pub fn writeDataFramesLocked(
        self: *FrameWriter,
        sid: u31,
        data: []const u8,
        end_stream: bool,
        max_frame: usize,
    ) !void {
        std.debug.assert(max_frame > 0);
        if (data.len == 0) {
            if (end_stream) try self.frameLocked(.data, proto.flag_end_stream, sid, "");
            return;
        }
        if (data.len <= max_frame) {
            const flags: u8 = if (end_stream) proto.flag_end_stream else 0;
            return self.frameLocked(.data, flags, sid, data);
        }
        var off: usize = 0;
        var hdrs: [8][9]u8 = undefined;
        var vecs: [16][]const u8 = undefined;
        while (off < data.len) {
            var fcount: usize = 0;
            while (off < data.len and fcount < hdrs.len) : (fcount += 1) {
                const chunk_len = @min(data.len - off, max_frame);
                const is_last = off + chunk_len == data.len;
                const flags: u8 = if (end_stream and is_last) proto.flag_end_stream else 0;
                proto.putHeader(&hdrs[fcount], chunk_len, .data, flags, sid);
                vecs[fcount * 2] = &hdrs[fcount];
                vecs[fcount * 2 + 1] = data[off .. off + chunk_len];
                off += chunk_len;
            }
            try self.w.writeVecAll(vecs[0 .. fcount * 2]);
        }
    }

    /// Writes `byte_count` bytes starting at `slices[start_idx.*][start_off.*]` as
    /// `DATA` frames (`<= max_frame`) without copying into an intermediate buffer,
    /// advancing `start_idx` and `start_off`. Caller holds `mu`.
    pub fn writeDataVecWindowLocked(
        self: *FrameWriter,
        sid: u31,
        slices: []const []const u8,
        start_idx: *usize,
        start_off: *usize,
        byte_count: usize,
        end_stream: bool,
        max_frame: usize,
    ) !void {
        std.debug.assert(max_frame > 0);
        if (byte_count == 0) {
            if (end_stream) try self.frameLocked(.data, proto.flag_end_stream, sid, "");
            return;
        }

        var rem_total = byte_count;
        var s_idx = start_idx.*;
        var s_off = start_off.*;
        while (rem_total > 0) {
            while (s_idx < slices.len and s_off == slices[s_idx].len) {
                s_idx += 1;
                s_off = 0;
            }
            const frame_len = @min(rem_total, max_frame);
            const is_last = frame_len == rem_total;
            const flags: u8 = if (end_stream and is_last) proto.flag_end_stream else 0;
            const cur = slices[s_idx][s_off..];
            if (cur.len >= frame_len) {
                try self.frameLocked(.data, flags, sid, cur[0..frame_len]);
                s_off += frame_len;
            } else {
                var hdr: [9]u8 = undefined;
                proto.putHeader(&hdr, frame_len, .data, flags, sid);
                var vecs: [16][]const u8 = undefined;
                vecs[0] = &hdr;
                var vlen: usize = 1;
                var need = frame_len;
                while (need > 0) {
                    while (s_off == slices[s_idx].len) {
                        s_idx += 1;
                        s_off = 0;
                    }
                    const avail = slices[s_idx][s_off..];
                    const take = @min(need, avail.len);
                    vecs[vlen] = avail[0..take];
                    vlen += 1;
                    s_off += take;
                    need -= take;
                    if (vlen == vecs.len or need == 0) {
                        try self.w.writeVecAll(vecs[0..vlen]);
                        vlen = 0;
                    }
                }
            }
            rem_total -= frame_len;
        }
        start_idx.* = s_idx;
        start_off.* = s_off;
    }

    /// Writes scatter-gather `slices` as `DATA` frames (`<= max_frame`) without
    /// allocating or copying into an intermediate contiguous buffer. Caller holds `mu`.
    pub fn writeDataVecLocked(
        self: *FrameWriter,
        sid: u31,
        slices: []const []const u8,
        end_stream: bool,
        max_frame: usize,
    ) !void {
        var total: usize = 0;
        for (slices) |s| {
            total = std.math.add(usize, total, s.len) catch return error.WriteFailed;
        }
        var idx: usize = 0;
        var off: usize = 0;
        return self.writeDataVecWindowLocked(sid, slices, &idx, &off, total, end_stream, max_frame);
    }

    pub fn writeHeaderBlockLocked(
        self: *FrameWriter,
        sid: u31,
        end_stream: bool,
        max_frame: usize,
        block: []const u8,
    ) !void {
        std.debug.assert(max_frame > 0);
        const es: u8 = if (end_stream) proto.flag_end_stream else 0;
        if (block.len <= max_frame) {
            try self.frameLocked(.headers, proto.flag_end_headers | es, sid, block);
        } else {
            try self.frameLocked(.headers, es, sid, block[0..max_frame]);
            var off: usize = max_frame;
            while (off < block.len) {
                const end = off + @min(block.len - off, max_frame);
                const last = end == block.len;
                try self.frameLocked(.continuation, if (last) proto.flag_end_headers else 0, sid, block[off..end]);
                off = end;
            }
        }
    }

    /// Moves any queued control frames into `self.w` without flushing yet.
    /// Caller holds `mu`.
    pub fn drainCtrlToBufferLocked(self: *FrameWriter) !void {
        while (true) {
            self.ctrl_mu.lockUncancelable(self.io);
            if (self.ctrl_broken) {
                self.ctrl_mu.unlock(self.io);
                return error.WriteFailed;
            }
            if (self.ctrl_buf.items.len == 0) {
                self.ctrl_mu.unlock(self.io);
                return;
            }
            std.mem.swap(std.ArrayList(u8), &self.ctrl_buf, &self.ctrl_drain);
            if (self.ctrl_hts_last) |last_hts| {
                self.enc.notePeerHeaderTableSizeEx(self.ctrl_hts_min orelse last_hts, last_hts, self.ctrl_hts_reduced);
                self.ctrl_hts_min = null;
                self.ctrl_hts_last = null;
                self.ctrl_hts_reduced = false;
            }
            self.ctrl_mu.unlock(self.io);
            defer self.resetCtrlDrain();
            try self.w.writeAll(self.ctrl_drain.items);
            self.noteDeferredFlushLocked();
        }
    }

    /// Timed variant of `drainCtrlToBufferLocked` bounded by `write_timeout_ms`
    /// for callers that must sync queued control frames (e.g. `SETTINGS(ACK)` /
    /// HPACK table size updates) before encoding `HEADERS` outside a write thunk.
    /// Caller holds `mu`.
    pub fn drainCtrlTimedLocked(self: *FrameWriter) !void {
        self.ctrl_mu.lockUncancelable(self.io);
        const broken = self.ctrl_broken;
        const empty = self.ctrl_buf.items.len == 0;
        self.ctrl_mu.unlock(self.io);
        if (broken) return error.WriteFailed;
        if (empty) return;
        return proto.runTimed(self.io, self.write_timeout_ms, drainCtrlToBufferLocked, .{self});
    }

    fn writeAndFlushCtrlSliceThunk(self: *FrameWriter, bytes: []const u8) anyerror!void {
        if (bytes.len > 0) try self.w.writeAll(bytes);
        try self.flushLocked();
    }

    /// Drains any control frames queued while `mu` was held, flushes them (and
    /// any bytes previously moved into `w` via `drainCtrlToBufferLocked`) under
    /// `write_timeout_ms`, and releases `mu` under `ctrl_mu` (hand-over-hand unlock).
    pub fn finishAndUnlockEx(self: *FrameWriter, write_err: ?anyerror, fire_callback: bool) !void {
        if (write_err) |err| {
            self.markBrokenAndUnlock(fire_callback);
            return err;
        }
        while (true) {
            self.ctrl_mu.lockUncancelable(self.io);
            if (self.ctrl_broken) {
                self.ctrl_mu.unlock(self.io);
                self.markBrokenAndUnlock(fire_callback);
                return error.WriteFailed;
            }
            if (self.ctrl_buf.items.len == 0) {
                const defer_reader = self.reader_batch.load(.seq_cst) and
                    self.w.buffer.len >= 4096 and
                    self.w.end <= (self.w.buffer.len * 3) / 4;
                if (!self.ctrl_unflushed or self.batch_waiters.load(.acquire) > 0 or defer_reader) {
                    self.unlock();
                    self.ctrl_mu.unlock(self.io);
                    return;
                }
                self.ctrl_mu.unlock(self.io);
                const flush_err: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeAndFlushCtrlSliceThunk, .{ self, "" })) |_|
                    null
                else |e|
                    e;
                if (flush_err) |err| {
                    self.markBrokenAndUnlock(fire_callback);
                    return err;
                }
                continue;
            }
            std.mem.swap(std.ArrayList(u8), &self.ctrl_buf, &self.ctrl_drain);
            if (self.ctrl_hts_last) |last_hts| {
                self.enc.notePeerHeaderTableSizeEx(self.ctrl_hts_min orelse last_hts, last_hts, self.ctrl_hts_reduced);
                self.ctrl_hts_min = null;
                self.ctrl_hts_last = null;
                self.ctrl_hts_reduced = false;
            }
            self.ctrl_mu.unlock(self.io);
            const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeAndFlushCtrlSliceThunk, .{ self, self.ctrl_drain.items })) |_|
                null
            else |e|
                e;
            self.resetCtrlDrain();
            if (err_opt) |err| {
                self.markBrokenAndUnlock(fire_callback);
                return err;
            }
        }
    }

    pub fn finishAndUnlock(self: *FrameWriter, write_err: ?anyerror) !void {
        return self.finishAndUnlockEx(write_err, true);
    }

    fn flushOnlyThunk(self: *FrameWriter) anyerror!void {
        try self.drainCtrlToBufferLocked();
        try self.flushLocked();
    }

    pub fn flush(self: *FrameWriter, fire_callback: bool) !void {
        self.lock();
        if (self.broken) {
            self.unlock();
            return error.WriteFailed;
        }
        const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, flushOnlyThunk, .{self})) |_|
            null
        else |e|
            e;
        return self.finishAndUnlockEx(err_opt, fire_callback);
    }

    /// Clears `reader_batch` and flushes any deferred bytes buffered in `w`.
    pub fn flushIfPending(self: *FrameWriter, fire_callback: bool) !void {
        if (self.reader_batch.load(.monotonic)) {
            self.reader_batch.store(false, .seq_cst);
        }
        if (!self.has_unflushed.load(.seq_cst)) return;
        return self.flush(fire_callback);
    }

    pub fn writeSingleFrameThunk(
        self: *FrameWriter,
        ftype: proto.FrameType,
        flags: u8,
        sid: u31,
        payload: []const u8,
    ) anyerror!void {
        try self.drainCtrlToBufferLocked();
        try self.frameLocked(ftype, flags, sid, payload);
        try self.drainCtrlToBufferLocked();
        try self.flushLocked();
    }

    fn writeControlFrameThunk(
        self: *FrameWriter,
        ftype: proto.FrameType,
        flags: u8,
        sid: u31,
        payload: []const u8,
        hts_update: ?HtsUpdate,
    ) anyerror!void {
        try self.drainCtrlToBufferLocked();
        try self.frameLocked(ftype, flags, sid, payload);
        // Apply `hts_update` immediately after `frameLocked` and BEFORE the
        // second `drainCtrlToBufferLocked()` so concurrent `SETTINGS(ACK)` frames
        // update `self.enc` in exact on-wire order (RFC 7541 §4.2).
        if (hts_update) |u| self.enc.notePeerHeaderTableSizeEx(u.min, u.last, u.reduced);
        try self.drainCtrlToBufferLocked();
        try self.flushLocked();
    }

    /// Non-blocking control-frame emission when `mu` is contended and `gpa` is
    /// configured; synchronous write + flush when `mu` is free.
    pub fn writeControlFrame(
        self: *FrameWriter,
        ftype: proto.FrameType,
        flags: u8,
        sid: u31,
        payload: []const u8,
        hts_update: ?HtsUpdate,
        fire_callback: bool,
    ) !void {
        if (payload.len > 0xff_ffff) return error.WriteFailed;
        if (self.tryLock()) {
            if (self.broken) {
                self.unlock();
                return error.WriteFailed;
            }
            const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeControlFrameThunk, .{ self, ftype, flags, sid, payload, hts_update })) |_|
                null
            else |e|
                e;
            return self.finishAndUnlockEx(err_opt, fire_callback);
        }
        if (self.gpa) |gpa| {
            self.ctrl_mu.lockUncancelable(self.io);
            if (self.ctrl_broken) {
                self.ctrl_mu.unlock(self.io);
                return error.WriteFailed;
            }
            const needed = 9 + payload.len;
            if (self.max_ctrl_buf_bytes > 0 and (needed > self.max_ctrl_buf_bytes or self.ctrl_buf.items.len > self.max_ctrl_buf_bytes - needed)) {
                self.failCtrlAllocAndUnlock(fire_callback);
                return error.WriteFailed;
            }
            var hdr: [9]u8 = undefined;
            proto.putHeader(&hdr, payload.len, ftype, flags, sid);
            self.ctrl_buf.ensureUnusedCapacity(gpa, needed) catch |err| {
                self.failCtrlAllocAndUnlock(fire_callback);
                return err;
            };
            self.ctrl_buf.appendSliceAssumeCapacity(&hdr);
            if (payload.len > 0) self.ctrl_buf.appendSliceAssumeCapacity(payload);
            if (hts_update) |u| {
                if (u.reduced or (self.ctrl_hts_last != null and u.min < self.ctrl_hts_last.?)) {
                    self.ctrl_hts_reduced = true;
                }
                self.ctrl_hts_min = if (self.ctrl_hts_min) |prev| @min(prev, u.min) else u.min;
                self.ctrl_hts_last = u.last;
            }
            self.ctrl_mu.unlock(self.io);

            if (self.tryLock()) {
                if (self.broken) {
                    self.unlock();
                    return error.WriteFailed;
                }
                return self.finishAndUnlockEx(null, fire_callback);
            }
            return;
        }
        self.lock();
        if (self.broken) {
            self.unlock();
            return error.WriteFailed;
        }
        const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeControlFrameThunk, .{ self, ftype, flags, sid, payload, hts_update })) |_|
            null
        else |e|
            e;
        return self.finishAndUnlockEx(err_opt, fire_callback);
    }

    pub fn ackSettings(self: *FrameWriter, hts_update: ?HtsUpdate) !void {
        return self.writeControlFrame(.settings, proto.flag_ack, 0, "", hts_update, true);
    }

    pub fn frame(self: *FrameWriter, ftype: proto.FrameType, flags: u8, sid: u31, payload: []const u8) !void {
        return self.writeControlFrame(ftype, flags, sid, payload, null, true);
    }

    fn writeWindowUpdatesThunk(
        self: *FrameWriter,
        first_sid: u31,
        first_incr: u32,
        second_sid: u31,
        second_incr: u32,
    ) anyerror!void {
        try self.drainCtrlToBufferLocked();
        if (first_incr > 0) {
            var wu: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu, first_incr & 0x7fff_ffff, .big);
            try self.frameLocked(.window_update, 0, first_sid, &wu);
        }
        if (second_incr > 0) {
            var wu: [4]u8 = undefined;
            std.mem.writeInt(u32, &wu, second_incr & 0x7fff_ffff, .big);
            try self.frameLocked(.window_update, 0, second_sid, &wu);
        }
        try self.drainCtrlToBufferLocked();
        try self.flushLocked();
    }

    /// Coalesces up to two `WINDOW_UPDATE` frames (`(first_sid, first_incr)` then
    /// `(second_sid, second_incr)`) into one lock/flush or non-blocking `ctrl_buf` entry.
    pub fn writeWindowUpdatesOrdered(
        self: *FrameWriter,
        first_sid: u31,
        first_incr: u32,
        second_sid: u31,
        second_incr: u32,
        fire_callback: bool,
    ) void {
        std.debug.assert(first_incr <= 0x7fff_ffff and second_incr <= 0x7fff_ffff);
        if (first_incr == 0 and second_incr == 0) return;
        if (self.tryLock()) {
            if (self.broken) {
                self.unlock();
                return;
            }
            const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeWindowUpdatesThunk, .{ self, first_sid, first_incr, second_sid, second_incr })) |_|
                null
            else |e|
                e;
            self.finishAndUnlockEx(err_opt, fire_callback) catch {};
            return;
        }
        if (self.gpa) |gpa| {
            self.ctrl_mu.lockUncancelable(self.io);
            if (self.ctrl_broken) {
                self.ctrl_mu.unlock(self.io);
                return;
            }
            const count: usize = @as(usize, if (first_incr > 0) 13 else 0) + @as(usize, if (second_incr > 0) 13 else 0);
            if (self.max_ctrl_buf_bytes > 0 and (count > self.max_ctrl_buf_bytes or self.ctrl_buf.items.len > self.max_ctrl_buf_bytes - count)) {
                self.failCtrlAllocAndUnlock(fire_callback);
                return;
            }
            self.ctrl_buf.ensureUnusedCapacity(gpa, count) catch {
                self.failCtrlAllocAndUnlock(fire_callback);
                return;
            };
            if (first_incr > 0) {
                var hdr: [9]u8 = undefined;
                var wu: [4]u8 = undefined;
                proto.putHeader(&hdr, 4, .window_update, 0, first_sid);
                std.mem.writeInt(u32, &wu, first_incr & 0x7fff_ffff, .big);
                self.ctrl_buf.appendSliceAssumeCapacity(&hdr);
                self.ctrl_buf.appendSliceAssumeCapacity(&wu);
            }
            if (second_incr > 0) {
                var hdr: [9]u8 = undefined;
                var wu: [4]u8 = undefined;
                proto.putHeader(&hdr, 4, .window_update, 0, second_sid);
                std.mem.writeInt(u32, &wu, second_incr & 0x7fff_ffff, .big);
                self.ctrl_buf.appendSliceAssumeCapacity(&hdr);
                self.ctrl_buf.appendSliceAssumeCapacity(&wu);
            }
            self.ctrl_mu.unlock(self.io);
            if (self.tryLock()) {
                if (self.broken) {
                    self.unlock();
                    return;
                }
                self.finishAndUnlockEx(null, fire_callback) catch {};
            }
            return;
        }
        self.lock();
        if (self.broken) {
            self.unlock();
            return;
        }
        const err_opt: ?anyerror = if (proto.runTimed(self.io, self.write_timeout_ms, writeWindowUpdatesThunk, .{ self, first_sid, first_incr, second_sid, second_incr })) |_|
            null
        else |e|
            e;
        self.finishAndUnlockEx(err_opt, fire_callback) catch {};
    }

    /// Convenience wrapper emitting `(sid, stream_incr)` then `(0, conn_incr)`.
    pub fn writeWindowUpdates(self: *FrameWriter, sid: u31, stream_incr: i64, conn_incr: i64) void {
        const s_inc: u32 = if (stream_incr > 0) @intCast(@min(stream_incr, 0x7fff_ffff)) else 0;
        const c_inc: u32 = if (conn_incr > 0) @intCast(@min(conn_incr, 0x7fff_ffff)) else 0;
        self.writeWindowUpdatesOrdered(sid, s_inc, 0, c_inc, true);
    }
};

test "FrameWriter.writeDataVecLocked packs irregular scatter-gather slices into exact max_frame DATA frames" {
    const testing = std.testing;
    const WireSink = struct {
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            return total;
        }
    };
    var sink_buf: [256]u8 = undefined;
    var sink: WireSink = .{ .writer = .{ .buffer = &sink_buf, .vtable = &.{ .drain = WireSink.drain } } };
    defer sink.bytes.deinit(testing.allocator);

    var fw: FrameWriter = .{
        .io = testing.io,
        .w = &sink.writer,
        .gpa = testing.allocator,
    };
    defer fw.deinitWithAllocator(testing.allocator);

    const s1 = "abc"; // 3B
    const s2 = ""; // 0B
    const s3 = "0123456789ABCDEF"; // 16B
    const s4 = "xy"; // 2B -> total = 21B, max_frame = 8 -> frames of 8B, 8B, 5B(END_STREAM)
    const slices = [_][]const u8{ s1, s2, s3, s4 };

    fw.lock();
    try fw.writeDataVecLocked(7, &slices, true, 8);
    try fw.w.flush();
    fw.unlock();

    var pos: usize = 0;
    var assembled: std.ArrayList(u8) = .empty;
    defer assembled.deinit(testing.allocator);
    var frame_lengths: [3]u32 = @splat(0);
    var fidx: usize = 0;
    while (pos < sink.bytes.items.len) : (fidx += 1) {
        const fh = proto.parseHeader(sink.bytes.items[pos..][0..9]);
        pos += 9;
        try testing.expectEqual(proto.FrameType.data, fh.ftype);
        try testing.expectEqual(@as(u31, 7), fh.sid);
        frame_lengths[fidx] = fh.length;
        const is_last = (fidx == 2);
        try testing.expectEqual(is_last, (fh.flags & proto.flag_end_stream) != 0);
        try assembled.appendSlice(testing.allocator, sink.bytes.items[pos .. pos + fh.length]);
        pos += fh.length;
    }
    try testing.expectEqual(@as(usize, 3), fidx);
    try testing.expectEqual([3]u32{ 8, 8, 5 }, frame_lengths);
    try testing.expectEqualStrings("abc0123456789ABCDEFxy", assembled.items);
}

test "FrameWriter defers external task cancellation across mu so in-flight writes never poison broken" {
    const testing = std.testing;
    const SlowCancelSink = struct {
        io: Io,
        entered: Io.Event = .unset,
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            self.entered.set(self.io);
            // cancellable sleep inside drain: would return `error.Canceled` if
            // `FrameWriter` did not guard `mu` with `CancelProtection.blocked`!
            Io.sleep(self.io, .{ .nanoseconds = 15 * std.time.ns_per_ms }, .awake) catch return error.WriteFailed;
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            return total;
        }
    };

    for ([_]u64{ 0, 500 }) |wto_ms| {
        var sink_buf: [128]u8 = undefined;
        var sink: SlowCancelSink = .{
            .io = testing.io,
            .writer = .{ .buffer = &sink_buf, .vtable = &.{ .drain = SlowCancelSink.drain } },
        };
        defer sink.bytes.deinit(testing.allocator);

        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &sink.writer,
            .gpa = testing.allocator,
            .write_timeout_ms = wto_ms,
        };
        defer fw.deinitWithAllocator(testing.allocator);

        const Runner = struct {
            fn run(io: Io, writer: *FrameWriter) struct { write_ok: bool, saw_cancel_after: bool } {
                const payload = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
                const write_ok = if (writer.frame(.ping, 0, 0, &payload)) |_| true else |_| false;
                const saw_cancel_after = if (io.checkCancel()) |_| false else |_| true;
                return .{ .write_ok = write_ok, .saw_cancel_after = saw_cancel_after };
            }
        };

        var fut = try testing.io.concurrent(Runner.run, .{ testing.io, &fw });
        try sink.entered.wait(testing.io);
        const res = fut.cancel(testing.io);
        try testing.expect(res.write_ok);
        try testing.expect(res.saw_cancel_after);
        try testing.expect(!fw.broken);
        try testing.expectEqual(@as(usize, 17), sink.bytes.items.len);
    }
}

test "FrameWriter.finishAndUnlock flushes control frames drained into w before early StreamReset bailout" {
    const testing = std.testing;
    const WireSink = struct {
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,
        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            var total: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    total += last.len;
                }
            }
            return total;
        }
    };
    var sink_buf: [256]u8 = undefined;
    var sink: WireSink = .{ .writer = .{ .buffer = &sink_buf, .vtable = &.{ .drain = WireSink.drain } } };
    defer sink.bytes.deinit(testing.allocator);

    var fw: FrameWriter = .{
        .io = testing.io,
        .w = &sink.writer,
        .gpa = testing.allocator,
        .write_timeout_ms = 500,
    };
    defer fw.deinitWithAllocator(testing.allocator);

    // 1. Worker holds `mu`; reader thread queues GOAWAY into `ctrl_buf`; worker calls
    //    `drainCtrlToBufferLocked()` (moving 17 bytes into `w` buffer without flushing)
    //    and then bails out via `finishAndUnlock(null)`. GOAWAY MUST be flushed to `sink`!
    fw.lock();
    const QueueCtrl = struct {
        fn sendGoaway(writer: *FrameWriter) !void {
            var p: [8]u8 = undefined;
            std.mem.writeInt(u32, p[0..4], 0, .big);
            std.mem.writeInt(u32, p[4..8], @backingInt(proto.ErrorCode.enhance_your_calm), .big);
            try writer.frame(.goaway, 0, 0, &p);
        }
    };
    const th = try std.Thread.spawn(.{}, QueueCtrl.sendGoaway, .{&fw});
    th.join();
    try testing.expectEqual(@as(usize, 0), sink.bytes.items.len);

    try fw.drainCtrlToBufferLocked();
    try testing.expect(fw.ctrl_unflushed);
    try testing.expectEqual(@as(usize, 0), sink.bytes.items.len); // still buffered in `w`

    try fw.finishAndUnlock(null);
    try testing.expect(!fw.ctrl_unflushed);
    try testing.expectEqual(@as(usize, 17), sink.bytes.items.len);
    const fh = proto.parseHeader(sink.bytes.items[0..9]);
    try testing.expectEqual(proto.FrameType.goaway, fh.ftype);

    // 2. Also verify `Io.Writer.fixed` (`noopFlush`) never infinite-loops on `ctrl_unflushed`.
    var fixed_buf: [64]u8 = undefined;
    var fixed_w = Io.Writer.fixed(&fixed_buf);
    var fw_fixed: FrameWriter = .{
        .io = testing.io,
        .w = &fixed_w,
        .gpa = testing.allocator,
    };
    defer fw_fixed.deinitWithAllocator(testing.allocator);
    fw_fixed.lock();
    const th2 = try std.Thread.spawn(.{}, QueueCtrl.sendGoaway, .{&fw_fixed});
    th2.join();
    try fw_fixed.drainCtrlToBufferLocked();
    try fw_fixed.finishAndUnlock(null);
    try testing.expectEqual(@as(usize, 17), fixed_w.buffered().len);
}

test "FrameWriter enforces max_ctrl_buf_bytes cap and invokes on_broken_fn after unlocking mu" {
    const testing = std.testing;
    const Hook = struct {
        fw: *FrameWriter,
        fired: std.atomic.Value(bool) = .init(false),
        mu_was_free: std.atomic.Value(bool) = .init(false),
        fn onBroken(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.fired.store(true, .release);
            if (self.fw.mu.tryLock()) {
                self.mu_was_free.store(true, .release);
                self.fw.mu.unlock(self.fw.io);
            }
        }
    };

    // 1. `finishAndUnlockEx` invokes `on_broken_fn` AFTER `unlock()` (so `mu` is free).
    {
        var failing_w: Io.Writer = .failing;
        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &failing_w,
            .gpa = testing.allocator,
        };
        defer fw.deinitWithAllocator(testing.allocator);
        var hook: Hook = .{ .fw = &fw };
        fw.on_broken_ctx = &hook;
        fw.on_broken_fn = Hook.onBroken;

        fw.lock();
        try testing.expectError(error.WriteFailed, fw.finishAndUnlock(error.WriteFailed));
        try testing.expect(hook.fired.load(.acquire));
        try testing.expect(hook.mu_was_free.load(.acquire));
    }

    // 2. `max_ctrl_buf_bytes` caps queued control frames under `mu` contention.
    {
        var fixed_buf: [128]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&fixed_buf);
        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &fixed_w,
            .gpa = testing.allocator,
            .max_ctrl_buf_bytes = 32,
        };
        defer fw.deinitWithAllocator(testing.allocator);

        fw.lock();
        const Pusher = struct {
            fn push(writer: *FrameWriter) struct { first_ok: bool, second_err: bool } {
                const payload = [8]u8{ 0, 1, 2, 3, 4, 5, 6, 7 };
                const first_ok = if (writer.frame(.ping, 0, 0, &payload)) |_| true else |_| false; // 17B <= 32B
                const second_err = if (writer.frame(.ping, 0, 0, &payload)) |_| false else |_| true; // 34B > 32B -> fails
                return .{ .first_ok = first_ok, .second_err = second_err };
            }
        };
        const fut_res = blk: {
            var fut = try testing.io.concurrent(Pusher.push, .{&fw});
            break :blk fut.await(testing.io);
        };
        try testing.expect(fut_res.first_ok);
        try testing.expect(fut_res.second_err);
        try testing.expectError(error.WriteFailed, fw.finishAndUnlock(null));
        try testing.expect(fw.broken);
    }
}

test "R2 Batch 2: FrameWriter oversized control payload rejection and hts_update wire ordering" {
    const testing = std.testing;

    // 1. Oversized (> 24-bit) control frame payload is rejected before writing without poisoning `broken`.
    {
        var fixed_buf: [64]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&fixed_buf);
        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &fixed_w,
            .gpa = testing.allocator,
        };
        defer fw.deinitWithAllocator(testing.allocator);

        const oversized = try testing.allocator.alloc(u8, 0x100_0000);
        defer testing.allocator.free(oversized);
        try testing.expectError(error.WriteFailed, fw.frame(.ping, 0, 0, oversized));
        try testing.expect(!fw.broken);
        try testing.expectEqual(@as(usize, 0), fixed_w.buffered().len);
    }

    // 2. `writeControlFrame` with `hts_update` writes the SETTINGS(ACK) ahead of
    //    any subsequently queued ctrl_buf frame and records the encoder table resize.
    {
        var fixed_buf: [128]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&fixed_buf);
        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &fixed_w,
            .gpa = testing.allocator,
        };
        defer fw.deinitWithAllocator(testing.allocator);

        // Pre-seed ctrl_buf with a PING frame to verify first-drain + frame + hts_update order.
        var ping_wire: [17]u8 = undefined;
        proto.putHeader(ping_wire[0..9], 8, .ping, proto.flag_ack, 0);
        @memset(ping_wire[9..17], 0x55);
        try fw.ctrl_buf.appendSlice(testing.allocator, &ping_wire);

        try fw.writeControlFrame(.settings, proto.flag_ack, 0, "", .{ .min = 64, .last = 128 }, true);
        try testing.expectEqual(@as(?usize, 64), fw.enc.pending_min_size);
        try testing.expectEqual(@as(?usize, 128), fw.enc.pending_target_size);

        const written = fixed_w.buffered();
        try testing.expectEqual(@as(usize, 17 + 9), written.len);
        const f1 = proto.parseHeader(written[0..9]);
        const f2 = proto.parseHeader(written[17..26]);
        try testing.expectEqual(proto.FrameType.ping, f1.ftype);
        try testing.expectEqual(proto.FrameType.settings, f2.ftype);
        try testing.expectEqual(proto.flag_ack, f2.flags);
    }
}

test "R3 Batch 2: failCtrlAllocAndUnlock single callback after broken sync, and contended hts raise-then-lower TSU" {
    const testing = std.testing;

    // 1. `failCtrlAllocAndUnlock` fires `on_broken_fn` strictly once (even when `finishAndUnlockEx`
    //    later sees `ctrl_broken`), and sets `fw.broken = true` BEFORE firing when `mu` is free.
    {
        const CounterHook = struct {
            fw: *FrameWriter,
            calls: std.atomic.Value(usize) = .init(0),
            saw_broken: std.atomic.Value(bool) = .init(false),
            fn onBroken(ctx: *anyopaque) void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                _ = self.calls.fetchAdd(1, .acq_rel);
                if (self.fw.mu.tryLock()) {
                    self.saw_broken.store(self.fw.broken, .release);
                    self.fw.mu.unlock(self.fw.io);
                }
            }
        };

        // 1a. Under contention: `failCtrlAllocAndUnlock` + `finishAndUnlockEx` must fire callback only once.
        {
            var fixed_buf: [64]u8 = undefined;
            var fixed_w = Io.Writer.fixed(&fixed_buf);
            var fw: FrameWriter = .{
                .io = testing.io,
                .w = &fixed_w,
                .gpa = testing.allocator,
                .max_ctrl_buf_bytes = 8,
            };
            defer fw.deinitWithAllocator(testing.allocator);
            var hook: CounterHook = .{ .fw = &fw };
            fw.on_broken_ctx = &hook;
            fw.on_broken_fn = CounterHook.onBroken;

            fw.lock();
            const Pusher = struct {
                fn run(writer: *FrameWriter) bool {
                    const p = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
                    return if (writer.frame(.ping, 0, 0, &p)) |_| false else |_| true;
                }
            };
            var fut = try testing.io.concurrent(Pusher.run, .{&fw});
            try testing.expect(fut.await(testing.io));
            try testing.expectError(error.WriteFailed, fw.finishAndUnlock(null));
            try testing.expectEqual(@as(usize, 1), hook.calls.load(.acquire));
        }

        // 1b. When `mu` is free during `failCtrlAllocAndUnlock`, `fw.broken` is already true inside callback.
        {
            var fixed_buf: [64]u8 = undefined;
            var fixed_w = Io.Writer.fixed(&fixed_buf);
            var fw: FrameWriter = .{
                .io = testing.io,
                .w = &fixed_w,
                .gpa = testing.allocator,
            };
            defer fw.deinitWithAllocator(testing.allocator);
            var hook: CounterHook = .{ .fw = &fw };
            fw.on_broken_ctx = &hook;
            fw.on_broken_fn = CounterHook.onBroken;

            fw.ctrl_mu.lockUncancelable(testing.io);
            fw.failCtrlAllocAndUnlock(true);
            try testing.expectEqual(@as(usize, 1), hook.calls.load(.acquire));
            try testing.expect(hook.saw_broken.load(.acquire));
        }
    }

    // 2. Contended `ctrl_buf` coalescing of SETTINGS_HEADER_TABLE_SIZE raise (8192) then lower (4096)
    //    preserves `ctrl_hts_reduced` and triggers RFC 7541 §4.2 Dynamic Table Size Update.
    {
        var fixed_buf: [128]u8 = undefined;
        var fixed_w = Io.Writer.fixed(&fixed_buf);
        var fw: FrameWriter = .{
            .io = testing.io,
            .w = &fixed_w,
            .gpa = testing.allocator,
        };
        defer fw.deinitWithAllocator(testing.allocator);

        fw.lock();
        const Queuer = struct {
            fn run(writer: *FrameWriter) anyerror!void {
                try writer.ackSettings(.{ .min = 8192, .last = 8192 });
                try writer.ackSettings(.{ .min = 4096, .last = 4096 });
            }
        };
        var fut = try testing.io.concurrent(Queuer.run, .{&fw});
        try fut.await(testing.io);
        try fw.finishAndUnlock(null);

        try testing.expectEqual(@as(?usize, 4096), fw.enc.pending_target_size);
        var hbuf: std.ArrayList(u8) = .empty;
        defer hbuf.deinit(testing.allocator);
        try fw.enc.encodeResponse(testing.allocator, &hbuf, 200, &.{}, null);
        try testing.expect((hbuf.items[0] & 0xe0) == 0x20); // TSU emitted
    }
}

test "R4: FrameWriter.writeDataVecWindowLocked submits multi-slice frame header + payload via writeVecAll" {
    const testing = std.testing;
    const CountingSink = struct {
        drain_calls: usize = 0,
        bytes: std.ArrayList(u8) = .empty,
        writer: Io.Writer,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @fieldParentPtr("writer", w);
            self.drain_calls += 1;
            var written: usize = 0;
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    written += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    written += last.len;
                }
            }
            return written;
        }
    };

    // Unbuffered writer (`buffer = &.{}`) forces every `writeVecAll` / `writeAll` into `drain`.
    var sink: CountingSink = .{
        .writer = .{
            .vtable = &.{ .drain = CountingSink.drain },
            .buffer = &.{},
        },
    };
    defer sink.bytes.deinit(testing.allocator);

    var fw: FrameWriter = .{ .io = testing.io, .w = &sink.writer, .gpa = testing.allocator };
    defer fw.deinitWithAllocator(testing.allocator);

    fw.lock();
    defer fw.unlock();
    const parts = [_][]const u8{ "aa", "bbb", "cccc", "d" };
    try fw.writeDataVecLocked(1, &parts, true, 64);

    // Entire 9-byte header + 4 payload slices must arrive in ONE `drain` call (not 5).
    try testing.expectEqual(@as(usize, 1), sink.drain_calls);
    const hdr = proto.parseHeader(sink.bytes.items[0..9]);
    try testing.expectEqual(proto.FrameType.data, hdr.ftype);
    try testing.expectEqual(@as(u32, 10), hdr.length);
    try testing.expect((hdr.flags & proto.flag_end_stream) != 0);
    try testing.expectEqualStrings("aabbbccccd", sink.bytes.items[9..19]);
}

test "R5: FrameWriter.resetHpackBuf shrinks oversized buffers while retaining small steady-state capacity" {
    const testing = std.testing;
    var wbuf: [64]u8 = undefined;
    var fixed = Io.Writer.fixed(&wbuf);
    var fw: FrameWriter = .{ .io = testing.io, .w = &fixed, .gpa = testing.allocator };
    defer fw.deinit();

    fw.lock();
    defer fw.unlock();

    // Small buffer (<= hpack_buf_retain_cap): cleared while keeping warm capacity.
    try fw.hpack_buf.appendNTimes(testing.allocator, 'a', 1024);
    fw.resetHpackBuf(null);
    try testing.expectEqual(@as(usize, 0), fw.hpack_buf.items.len);
    try testing.expect(fw.hpack_buf.capacity >= 1024);

    // Oversized buffer (> hpack_buf_retain_cap): freed back to allocator.
    try fw.hpack_buf.appendNTimes(testing.allocator, 'b', FrameWriter.hpack_buf_retain_cap + 4096);
    try testing.expect(fw.hpack_buf.capacity > FrameWriter.hpack_buf_retain_cap);
    fw.resetHpackBuf(null);
    try testing.expectEqual(@as(usize, 0), fw.hpack_buf.items.len);
    try testing.expectEqual(@as(usize, 0), fw.hpack_buf.capacity);
}

test "Issue #70: drainCtrlTimedLocked empty fast path and lockForBatch flush coalescing" {
    const testing = std.testing;
    const CountingSink = struct {
        writer: Io.Writer,
        drain_calls: std.atomic.Value(usize) = .init(0),
        bytes: std.ArrayList(u8) = .empty,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            _ = self.drain_calls.fetchAdd(1, .acq_rel);
            if (w.end > 0) {
                self.bytes.appendSlice(testing.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
                w.end = 0;
            }
            var written: usize = 0;
            if (data.len > 0) {
                for (data[0 .. data.len - 1]) |s| {
                    self.bytes.appendSlice(testing.allocator, s) catch return error.WriteFailed;
                    written += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    self.bytes.appendSlice(testing.allocator, last) catch return error.WriteFailed;
                    written += last.len;
                }
            }
            return written;
        }
    };

    var no_conc: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing, .environ = .empty });
    defer no_conc.deinit();

    var wbuf: [8192]u8 = undefined;
    var sink: CountingSink = .{
        .writer = .{
            .vtable = &.{ .drain = CountingSink.drain },
            .buffer = &wbuf,
        },
    };
    defer sink.bytes.deinit(testing.allocator);

    var fw: FrameWriter = .{
        .io = no_conc.io(),
        .w = &sink.writer,
        .gpa = testing.allocator,
        .write_timeout_ms = 5_000,
    };
    defer fw.deinit();

    fw.lockForBatch();
    try fw.drainCtrlTimedLocked();
    try testing.expectEqual(@as(usize, 0), sink.drain_calls.load(.acquire));

    const Waiter = struct {
        fw_ptr: *FrameWriter,
        entered: std.atomic.Value(bool) = .init(false),
        bail_only: bool = false,
        fn run(self: *@This()) void {
            self.entered.store(true, .release);
            self.fw_ptr.lockForBatch();
            if (!self.bail_only) {
                const hdr_blk = [_]u8{0x88};
                self.fw_ptr.writeHeaderBlockLocked(3, true, 16384, &hdr_blk) catch {};
                self.fw_ptr.flushLocked() catch {};
            }
            self.fw_ptr.finishAndUnlockEx(null, false) catch {};
        }
    };

    var w2: Waiter = .{ .fw_ptr = &fw };
    const th = try std.Thread.spawn(.{}, Waiter.run, .{&w2});
    while (fw.batch_waiters.load(.acquire) == 0) {
        Io.sleep(testing.io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
    }

    try testing.expect(fw.canDeferBatchFlush(10));
    try fw.writeHeaderBlockLocked(1, true, 16384, &[_]u8{0x88});
    fw.ctrl_unflushed = true;
    try fw.finishAndUnlockEx(null, false);
    th.join();

    try testing.expectEqual(@as(usize, 1), sink.drain_calls.load(.acquire));
    try testing.expectEqual(@as(usize, 20), sink.bytes.items.len);

    // Bailout safety: if the last batch waiter exits without explicit flushLocked(),
    // finishAndUnlockEx flushes the deferred bytes before releasing mu.
    // Disable write_timeout_ms here because `no_conc` has `.concurrent_limit = .nothing`
    // and timed flushes now fail fast with `error.ConcurrencyUnavailable` (#73).
    fw.write_timeout_ms = 0;
    fw.lockForBatch();
    var w3: Waiter = .{ .fw_ptr = &fw, .bail_only = true };
    const th2 = try std.Thread.spawn(.{}, Waiter.run, .{&w3});
    while (fw.batch_waiters.load(.acquire) == 0) {
        Io.sleep(testing.io, .{ .nanoseconds = std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expect(fw.canDeferBatchFlush(10));
    try fw.writeHeaderBlockLocked(5, true, 16384, &[_]u8{0x88});
    fw.ctrl_unflushed = true;
    try fw.finishAndUnlockEx(null, false);
    th2.join();

    try testing.expectEqual(@as(usize, 2), sink.drain_calls.load(.acquire));
    try testing.expectEqual(@as(usize, 30), sink.bytes.items.len);
}
