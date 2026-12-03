//! Device registrations, stored and listed only (L3d): no phone push is sent from here.
//!
//! The Go MessageBox server's meaning (go-message-box-server pkg/handlers/devices.go): a registration
//! belongs to an identity AND a token together — several identities may register one token (a wallet's
//! profiles on one install); registering again is idempotent and keeps the id; `unregisterDevice`
//! removes the caller's own registration only.
//!
//! The fact: `messagebox/device/<key hex>/<token hex>` (the token's UTF-8 as hex), one per register and
//! per unregister, {recipient, token, device | null, platform | null, active, id?, created, at, request};
//! the registration now is the name's latest. Its id (a positive integer, what the stock client wants)
//! is the place's step number `s` of the registration's first fact, carried as `id` by the later ones.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const mb = @import("main.zig");
const query = @import("query.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const MAX_TOKEN_BYTES = 500;
pub const MAX_DEVICE_ID_BYTES = 255;
/// The standard's device list limits (its `standard` profile).
pub const LIST_DEFAULT: i128 = 100;
pub const LIST_MAX: i128 = 100;
pub const LIST_MAX_OFFSET: i128 = 100_000;

pub const REGISTERED = "Device registered successfully for push notifications";
pub const UNREGISTERED = "Device unregistered from push notifications";

/// `messagebox/device/<key hex>/<token hex>`.
pub fn devName(a: Allocator, key: []const u8, token: []const u8) ![]u8 {
    return mb.factName(a, "device", key, try sk.hex(a, token));
}

/// `messagebox/device/<key hex>/`: the prefix of a key's registrations.
pub fn devPrefix(a: Allocator, key: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/device/{s}/", .{ mb.NAME, try sk.hex(a, key) });
}

pub const Register = struct { token: []const u8, device: ?[]const u8, platform: ?[]const u8 };

pub const RegisterRead = union(enum) {
    ok: Register,
    refused: struct { code: []const u8, description: []const u8 },
};

fn given(v: ?Value) ?Value {
    const x = v orelse return null;
    return if (x == .null) null else x;
}

/// A register request read as the standard reads it (message-box-server routes/registerDevice.ts).
pub fn readRegister(body: Value) RegisterRead {
    const token = Value.str(body.get("fcmToken")) orelse "";
    if (!mb.isExactText(token, MAX_TOKEN_BYTES)) return .{ .refused = .{ .code = "ERR_INVALID_FCM_TOKEN", .description = "fcmToken must be an exact, control-free string of at most 500 bytes." } };
    var device: ?[]const u8 = null;
    if (given(body.get("deviceId"))) |d| {
        device = Value.str(d) orelse "";
        if (!mb.isExactText(device.?, MAX_DEVICE_ID_BYTES)) return .{ .refused = .{ .code = "ERR_INVALID_DEVICE_ID", .description = "deviceId must be an exact, control-free string of at most 255 bytes." } };
    }
    var platform: ?[]const u8 = null;
    if (given(body.get("platform"))) |p| {
        const t = Value.str(p) orelse "";
        if (!eql(u8, t, "ios") and !eql(u8, t, "android") and !eql(u8, t, "web")) return .{ .refused = .{ .code = "ERR_INVALID_PLATFORM", .description = "platform must be one of: ios, android, web" } };
        platform = t;
    }
    return .{ .ok = .{ .token = token, .device = device, .platform = platform } };
}

/// The fact a register or an unregister emits (the kernel adds `kind` and `app`). `id` null on a
/// registration's first fact (its id is then that fact's place's `s`).
pub fn devEmit(a: Allocator, key: []const u8, r: Register, active: bool, id: ?i128, created: i128, at: i128, request: ?[]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try devName(a, key, r.token)));
    try m.put("recipient", .{ .bytes = key });
    try m.put("token", cbor.string(r.token));
    try m.put("device", if (r.device) |d| cbor.string(d) else .null);
    try m.put("platform", if (r.platform) |p| cbor.string(p) else .null);
    try m.put("active", .{ .bool = active });
    if (id) |x| try m.put("id", cbor.int(x));
    try m.put("created", cbor.int(created));
    try m.put("at", cbor.int(at));
    try m.put("request", cbor.optCid(request));
    return m.value();
}

/// A registration's id from one of its facts: the `id` it carries, else its own place's `s`.
pub fn idOf(p: mb.Placed) ?i128 {
    if (Value.intOf(p.record.get("id"))) |x| return x;
    return Value.intOf(p.place.get("s"));
}

/// Whether a registration's latest fact is a live registration (not an unregistration).
pub fn isActive(p: ?mb.Placed) bool {
    const x = p orelse return false;
    const v = x.record.get("active") orelse return false;
    return v == .bool and v.bool;
}

/// What a register step does given the name's latest fact: keep the registration's id and first time
/// (a re-registration), or start a new one (none yet, or the last was an unregistration).
pub const Plan = struct { id: ?i128, created: i128 };

pub fn planRegister(prev: ?mb.Placed, at: i128) Plan {
    if (isActive(prev)) return .{ .id = idOf(prev.?), .created = Value.intOf(prev.?.record.get("created")) orelse at };
    return .{ .id = null, .created = at };
}

fn caller(args: Value) ?[]const u8 {
    return Value.bytesOf(args.get("caller"));
}

pub fn register(a: Allocator, in: Value, args: Value) !mb.Resp {
    const rb = try mb.requestBody(a, args);
    const body = rb.v orelse return mb.failure(a, rb.cbor, 400, "ERR_INVALID_JSON", "Invalid JSON body");
    const key = caller(args) orelse return mb.failure(a, rb.cbor, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const r = switch (readRegister(body)) {
        .ok => |x| x,
        .refused => |x| return mb.failure(a, rb.cbor, 400, x.code, x.description),
    };
    const at = Value.intOf(in.get("at")) orelse 0;
    const name = try devName(a, key, r.token);
    const plan = planRegister(try mb.latest(a, name), at);
    _ = try sk.emitEvent(a, try devEmit(a, key, r, true, plan.id, plan.created, at, Value.cidOf(args.get("request"))));
    // A new registration's id: its fact's place, read back in this step (the step's own facts are in
    // its reads, at the place its update gives them).
    const id = plan.id orelse idOf((try mb.latest(a, name)).?).?;
    var ok = cbor.MapBuilder.init(a);
    try ok.put("status", cbor.string("success"));
    try ok.put("message", cbor.string(REGISTERED));
    try ok.put("deviceId", cbor.int(id));
    return .{ .status = 200, .cbor = rb.cbor, .body = ok.value() };
}

pub fn unregister(a: Allocator, in: Value, args: Value) !mb.Resp {
    const rb = try mb.requestBody(a, args);
    const body = rb.v orelse return mb.failure(a, rb.cbor, 400, "ERR_INVALID_JSON", "Invalid JSON body");
    const key = caller(args) orelse return mb.failure(a, rb.cbor, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const token = Value.str(body.get("fcmToken")) orelse "";
    if (token.len == 0) return mb.failure(a, rb.cbor, 400, "ERR_INVALID_FCM_TOKEN", "fcmToken is required and must be a non-empty string.");
    const prev = try mb.latest(a, try devName(a, key, token));
    // Idempotent: nothing to remove, nothing emitted, the same answer.
    if (isActive(prev)) {
        const p = prev.?;
        const r = Register{ .token = token, .device = Value.str(p.record.get("device")), .platform = Value.str(p.record.get("platform")) };
        const at = Value.intOf(in.get("at")) orelse 0;
        _ = try sk.emitEvent(a, try devEmit(a, key, r, false, idOf(p), Value.intOf(p.record.get("created")) orelse at, at, Value.cidOf(args.get("request"))));
    }
    var ok = cbor.MapBuilder.init(a);
    try ok.put("status", cbor.string("success"));
    try ok.put("message", cbor.string(UNREGISTERED));
    return .{ .status = 200, .cbor = rb.cbor, .body = ok.value() };
}

/// A token as the standard lists it: "..." and its last 10 characters (whole UTF-8 sequences).
pub fn mask(a: Allocator, token: []const u8) ![]u8 {
    var start = token.len;
    var n: usize = 0;
    while (start > 0 and n < 10) {
        start -= 1;
        if (token[start] & 0xC0 != 0x80) n += 1;
    }
    return std.fmt.allocPrint(a, "...{s}", .{token[start..]});
}

pub const ListQuery = struct { limit: usize, offset: usize };

pub fn readList(ps: []const query.Pair) union(enum) { ok: ListQuery, refused: struct { code: []const u8, description: []const u8 } } {
    const limit: ?i128 = if (query.first(ps, "limit")) |s| query.wholeNumber(s) else LIST_DEFAULT;
    const offset: ?i128 = if (query.first(ps, "offset")) |s| query.wholeNumber(s) else 0;
    if (limit == null or limit.? < 1 or limit.? > LIST_MAX) return .{ .refused = .{ .code = "ERR_INVALID_LIMIT", .description = "limit must be an integer between 1 and 100." } };
    if (offset == null or offset.? < 0 or offset.? > LIST_MAX_OFFSET) return .{ .refused = .{ .code = "ERR_INVALID_OFFSET", .description = "offset must be an integer between 0 and 100000." } };
    return .{ .ok = .{ .limit = @intCast(limit.?), .offset = @intCast(offset.?) } };
}

fn placeS(p: mb.Placed) i128 {
    return Value.intOf(p.place.get("s")) orelse 0;
}

/// The list's answer from the latest fact of each of a key's registrations: the live ones, the most
/// recently updated first, paged (the standard's shape).
pub fn listBody(a: Allocator, rows: []const mb.Placed, lq: ListQuery) !Value {
    var live: std.ArrayList(mb.Placed) = .empty;
    for (rows) |r| if (isActive(r)) try live.append(a, r);
    std.mem.sort(mb.Placed, live.items, {}, struct {
        fn lt(_: void, x: mb.Placed, y: mb.Placed) bool {
            const xa = Value.intOf(x.record.get("at")) orelse 0;
            const ya = Value.intOf(y.record.get("at")) orelse 0;
            if (xa != ya) return xa > ya;
            return placeS(x) > placeS(y);
        }
    }.lt);
    const start = @min(live.items.len, lq.offset);
    const end = @min(live.items.len, start + lq.limit);
    var items: std.ArrayList(Value) = .empty;
    for (live.items[start..end]) |r| {
        const at = Value.intOf(r.record.get("at")) orelse 0;
        var m = cbor.MapBuilder.init(a);
        try m.put("id", cbor.int(idOf(r) orelse 0));
        try m.put("deviceId", if (Value.str(r.record.get("device"))) |d| cbor.string(d) else .null);
        try m.put("platform", if (Value.str(r.record.get("platform"))) |p| cbor.string(p) else .null);
        try m.put("fcmToken", cbor.string(try mask(a, Value.str(r.record.get("token")) orelse "")));
        try m.put("active", .{ .bool = true });
        try m.put("createdAt", cbor.string(try mb.isoTime(a, Value.intOf(r.record.get("created")) orelse at)));
        try m.put("updatedAt", cbor.string(try mb.isoTime(a, at)));
        try m.put("lastUsed", cbor.string(try mb.isoTime(a, at)));
        try items.append(a, m.value());
    }
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("success"));
    try m.put("limit", cbor.int(lq.limit));
    try m.put("offset", cbor.int(lq.offset));
    try m.put("devices", .{ .array = items.items });
    return m.value();
}

pub fn list(a: Allocator, arg: Value) !mb.Resp {
    const c = std.ascii.eqlIgnoreCase(mb.contentType(arg), "application/cbor");
    const key = Value.bytesOf(arg.get("caller")) orelse return mb.failure(a, c, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const ps = (try query.parse(a, Value.str(arg.get("query")) orelse "")) orelse return mb.failure(a, c, 400, "ERR_BAD_REQUEST", "The query is not form-encoded UTF-8 text.");
    const lq = switch (readList(ps)) {
        .ok => |x| x,
        .refused => |r| return mb.failure(a, c, 400, r.code, r.description),
    };
    // Every device fact the caller ever emitted (the kernel reads a prefix whole): only its own
    // register and unregister requests write there.
    const rows = try mb.latestUnder(a, try devPrefix(a, key));
    return .{ .status = 200, .cbor = c, .body = try listBody(a, rows, lq) };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const alice_hex = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn jsonBody(a: Allocator, text: []const u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    try hs.put("content-type", cbor.string("application/json"));
    var m = cbor.MapBuilder.init(a);
    try m.put("headers", hs.value());
    try m.put("body", .{ .bytes = text });
    return (try mb.requestBody(a, m.value())).v.?;
}

fn placed(a: Allocator, rec: Value, s: i128) !mb.Placed {
    var p = cbor.MapBuilder.init(a);
    try p.put("s", cbor.int(s));
    try p.put("i", cbor.int(0));
    return .{ .place = p.value(), .cid = try cbor.cidOfValue(a, rec), .record = rec };
}

test "devName: the key and the token's UTF-8 as hex" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, alice_hex).?;
    try testing.expectEqualStrings("messagebox/device/" ++ alice_hex ++ "/612f62", try devName(a, k, "a/b"));
    try testing.expectEqualStrings("messagebox/device/" ++ alice_hex ++ "/", try devPrefix(a, k));
}

test "readRegister: the standard's checks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const code = struct {
        fn of(al: Allocator, t: []const u8) ![]const u8 {
            return switch (readRegister(try jsonBody(al, t))) {
                .ok => "ok",
                .refused => |r| r.code,
            };
        }
    }.of;
    try testing.expectEqualStrings("ERR_INVALID_FCM_TOKEN", try code(a, "{}"));
    try testing.expectEqualStrings("ERR_INVALID_FCM_TOKEN", try code(a, "{\"fcmToken\":\" t\"}"));
    try testing.expectEqualStrings("ERR_INVALID_FCM_TOKEN", try code(a, "{\"fcmToken\":\"" ++ "t" ** 501 ++ "\"}"));
    try testing.expectEqualStrings("ok", try code(a, "{\"fcmToken\":\"" ++ "t" ** 500 ++ "\"}"));
    try testing.expectEqualStrings("ERR_INVALID_DEVICE_ID", try code(a, "{\"fcmToken\":\"t\",\"deviceId\":\"" ++ "d" ** 256 ++ "\"}"));
    try testing.expectEqualStrings("ERR_INVALID_DEVICE_ID", try code(a, "{\"fcmToken\":\"t\",\"deviceId\":3}"));
    try testing.expectEqualStrings("ERR_INVALID_PLATFORM", try code(a, "{\"fcmToken\":\"t\",\"platform\":\"symbian\"}"));
    const r = readRegister(try jsonBody(a, "{\"fcmToken\":\"tok\",\"deviceId\":\"phone\",\"platform\":\"ios\"}")).ok;
    try testing.expectEqualStrings("phone", r.device.?);
    try testing.expectEqualStrings("ios", r.platform.?);
    const bare = readRegister(try jsonBody(a, "{\"fcmToken\":\"tok\",\"deviceId\":null}")).ok;
    try testing.expect(bare.device == null and bare.platform == null);
}

test "the id: a first registration's own place, carried by a re-registration; new after an unregistration" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, alice_hex).?;
    const r = Register{ .token = "tok", .device = null, .platform = "web" };
    try testing.expect(planRegister(null, 5).id == null);
    const first = try placed(a, try devEmit(a, k, r, true, null, 5, 5, null), 41);
    try testing.expect(first.record.get("id") == null);
    try testing.expectEqual(@as(?i128, 41), idOf(first));
    const again = planRegister(first, 9);
    try testing.expectEqual(@as(?i128, 41), again.id);
    try testing.expectEqual(@as(i128, 5), again.created);
    const second = try placed(a, try devEmit(a, k, r, true, again.id, again.created, 9, null), 50);
    try testing.expectEqual(@as(?i128, 41), idOf(second));
    const gone = try placed(a, try devEmit(a, k, r, false, 41, 5, 12, null), 60);
    try testing.expect(!isActive(gone));
    const fresh = planRegister(gone, 20);
    try testing.expect(fresh.id == null);
    try testing.expectEqual(@as(i128, 20), fresh.created);
}

test "the list: live ones only, the most recently updated first, masked, paged" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, alice_hex).?;
    const rows = [_]mb.Placed{
        try placed(a, try devEmit(a, k, .{ .token = "token-number-one", .device = "phone", .platform = "ios" }, true, null, 1_790_000_000_000, 1_790_000_000_000, null), 3),
        try placed(a, try devEmit(a, k, .{ .token = "short", .device = null, .platform = null }, true, 4, 2, 1_790_000_009_000, null), 9),
        try placed(a, try devEmit(a, k, .{ .token = "gone", .device = null, .platform = null }, false, 5, 2, 1_790_000_010_000, null), 10),
    };
    const lq = readList((try query.parse(a, "")).?).ok;
    try testing.expectEqual(@as(usize, 100), lq.limit);
    const body = try listBody(a, &rows, lq);
    const ds = body.get("devices").?.array;
    try testing.expectEqual(@as(usize, 2), ds.len);
    try testing.expectEqual(@as(i128, 4), Value.intOf(ds[0].get("id")).?);
    try testing.expectEqualStrings("...short", Value.str(ds[0].get("fcmToken")).?);
    try testing.expect(ds[0].get("deviceId").? == .null and ds[0].get("platform").? == .null);
    try testing.expectEqual(@as(i128, 3), Value.intOf(ds[1].get("id")).?);
    try testing.expectEqualStrings("...number-one", Value.str(ds[1].get("fcmToken")).?);
    try testing.expectEqualStrings("phone", Value.str(ds[1].get("deviceId")).?);
    try testing.expectEqualStrings("2026-09-21T14:13:20.000Z", Value.str(ds[1].get("lastUsed")).?);
    try testing.expect(ds[1].get("active").?.bool);
    const page = try listBody(a, &rows, readList((try query.parse(a, "limit=1&offset=1")).?).ok);
    try testing.expectEqual(@as(usize, 1), page.get("devices").?.array.len);
    try testing.expectEqual(@as(i128, 1), Value.intOf(page.get("offset")).?);
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", readList((try query.parse(a, "limit=101")).?).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_OFFSET", readList((try query.parse(a, "offset=-1")).?).refused.code);
}

test "mask: the last 10 characters, whole UTF-8 sequences" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("...0123456789", try mask(a, "abc0123456789"));
    try testing.expectEqualStrings("...abc", try mask(a, "abc"));
    try testing.expectEqualStrings("...\u{e9}123456789", try mask(a, "xx\u{e9}123456789"));
}
