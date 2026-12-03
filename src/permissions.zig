//! Permissions and quotes, as the standard MessageBox server has them, WITHOUT payment (L3b).
//!
//! A permission is (recipient, box, sender | box-wide) → recipientFee: -1 blocked, 0 always allowed.
//! This host takes no payments yet: a positive fee is refused when it is set, and a box with no
//! permission costs 0 — `notifications` too, where the standard charges 10 satoshis by default.
//!
//! The fact: `messagebox/perm/<recipient hex>/<box hex>/<sender hex | all>`, one per set, {recipient,
//! box, sender | null, fee, created, at, request}; the permission now is the name's latest fact. A
//! send's fee is the sender's own permission, else the box-wide one, else 0.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const check = @import("check");
const mb = @import("main.zig");
const query = @import("query.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// The largest fee the standard takes (and the client sends).
pub const MAX_FEE: i128 = 2_147_483_647;
/// The standard's limits for a quote and a permission list (its `standard` profile).
pub const MAX_QUOTE_RECIPIENTS = 100;
pub const LIST_DEFAULT: i128 = 100;
pub const LIST_MAX: i128 = 100;
pub const LIST_MAX_OFFSET: i128 = 100_000;

/// The scope segment of a box-wide permission (a sender's is its key's hex).
pub const ALL = "all";

/// `messagebox/perm/<recipient hex>/<box hex>/<sender hex | all>`.
pub fn permName(a: Allocator, recipient: []const u8, box: []const u8, sender: ?[]const u8) ![]u8 {
    const scope = if (sender) |s| try sk.hex(a, s) else ALL;
    return mb.factName(a, "perm", recipient, try std.fmt.allocPrint(a, "{s}/{s}", .{ try mb.boxSegment(a, box), scope }));
}

/// `messagebox/perm/<recipient hex>/` (and `<box hex>/` with a box): the prefix of a key's permissions.
pub fn permPrefix(a: Allocator, recipient: []const u8, box: ?[]const u8) ![]u8 {
    const head = try std.fmt.allocPrint(a, "{s}/perm/{s}/", .{ mb.NAME, try sk.hex(a, recipient) });
    const b = box orelse return head;
    return std.fmt.allocPrint(a, "{s}{s}/", .{ head, try mb.boxSegment(a, b) });
}

/// The fact a set emits (the kernel adds `kind` and `app`).
pub fn permEmit(a: Allocator, recipient: []const u8, box: []const u8, sender: ?[]const u8, fee: i128, created: i128, at: i128, request: ?[]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try permName(a, recipient, box, sender)));
    try m.put("recipient", .{ .bytes = recipient });
    try m.put("box", cbor.string(box));
    try m.put("sender", if (sender) |s| Value{ .bytes = s } else .null);
    try m.put("fee", cbor.int(fee));
    try m.put("created", cbor.int(created));
    try m.put("at", cbor.int(at));
    try m.put("request", cbor.optCid(request));
    return m.value();
}

/// A send's fee from the two permissions that could apply (their latest records): the sender's own,
/// else the box-wide one, else 0 (this host's default for every box).
pub fn feeFrom(specific: ?Value, box_wide: ?Value) i128 {
    if (specific) |r| if (Value.intOf(r.get("fee"))) |f| return f;
    if (box_wide) |r| if (Value.intOf(r.get("fee"))) |f| return f;
    return 0;
}

fn recordOf(p: ?mb.Placed) ?Value {
    return if (p) |x| x.record else null;
}

/// The fee `sender` pays `recipient` for `box`: at most two backward steps in the event index.
pub fn feeOf(a: Allocator, recipient: []const u8, box: []const u8, sender: []const u8) !i128 {
    const own = try mb.latest(a, try permName(a, recipient, box, sender));
    if (own != null) return feeFrom(own.?.record, null);
    return feeFrom(null, recordOf(try mb.latest(a, try permName(a, recipient, box, null))));
}

pub fn statusOf(fee: i128) []const u8 {
    if (fee == -1) return "blocked";
    if (fee == 0) return "always_allow";
    return "payment_required";
}

/// The text the standard answers a set with (message-box-server routes/permissions/setPermission.ts).
pub fn setDescription(a: Allocator, sender_hex: ?[]const u8, box: []const u8, fee: i128) ![]u8 {
    const wide = sender_hex == null;
    const who = sender_hex orelse "all senders";
    const action = if (wide) "Box-wide default for" else "Messages from";
    if (fee == -1) return std.fmt.allocPrint(a, "{s} {s} to {s} {s} now blocked.", .{ action, who, box, if (wide) "is" else "are" });
    if (fee == 0) return std.fmt.allocPrint(a, "{s} {s} to {s} {s} now always allowed.", .{ action, who, box, if (wide) "is" else "are" });
    return std.fmt.allocPrint(a, "{s} {s} to {s} now require{s} {d} satoshis.", .{ action, who, box, if (wide) "s" else "", fee });
}

// ---------------------------------------------------------------- POST /permissions/set (a step)

pub const NO_PAYMENTS = "This host does not take payments yet: recipientFee must be -1 (blocked) or 0 (always allowed).";

/// A set request read: what the fact keeps, or the refusal (the standard's checks, in its order).
pub const SetRead = union(enum) {
    ok: struct { box: []const u8, sender: ?[]const u8, fee: i128 },
    refused: struct { status: u16, code: []const u8, description: []const u8 },
};

pub fn readSet(a: Allocator, body: Value) SetRead {
    const R = struct {
        fn no(code: []const u8, d: []const u8) SetRead {
            return .{ .refused = .{ .status = 400, .code = code, .description = d } };
        }
    };
    const box_v = body.get("messageBox");
    const fee_v = body.get("recipientFee");
    if (box_v == null or box_v.? == .null or !Value.isNumber(fee_v))
        return R.no("ERR_INVALID_REQUEST", "messageBox (string) and recipientFee (number) are required. sender (string) is optional for box-wide settings.");
    var sender: ?[]const u8 = null;
    if (body.get("sender")) |s| if (s != .null) {
        sender = mb.keyOf(a, s) orelse return R.no("ERR_INVALID_PUBLIC_KEY", "Invalid sender public key format.");
    };
    const fee = Value.intOf(fee_v) orelse -2;
    if (fee < -1 or fee > MAX_FEE) return R.no("ERR_INVALID_FEE_VALUE", "recipientFee must be -1, 0, or a positive integer no greater than 2147483647.");
    const box = Value.str(box_v) orelse "";
    if (!mb.isExactText(box, mb.MAX_BOX_BYTES)) return R.no("ERR_INVALID_MESSAGE_BOX", "messageBox must be an exact, control-free string of at most 128 bytes.");
    // This host takes no payments yet: a positive fee would make the stock client pay, at once, for a
    // send it could only refuse.
    if (fee > 0) return R.no("ERR_INVALID_FEE_VALUE", NO_PAYMENTS);
    return .{ .ok = .{ .box = box, .sender = sender, .fee = fee } };
}

pub fn set(a: Allocator, in: Value, args: Value) !mb.Resp {
    const rb = try mb.requestBody(a, args);
    const body = rb.v orelse return mb.failure(a, rb.cbor, 400, "ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    const caller = Value.bytesOf(args.get("caller")) orelse return mb.failure(a, rb.cbor, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const s = switch (readSet(a, body)) {
        .ok => |x| x,
        .refused => |r| return mb.failure(a, rb.cbor, r.status, r.code, r.description),
    };
    const at = Value.intOf(in.get("at")) orelse 0;
    // The first set's time, carried: one backward step.
    const prev = try mb.latest(a, try permName(a, caller, s.box, s.sender));
    const created = if (prev) |p| (Value.intOf(p.record.get("created")) orelse Value.intOf(p.record.get("at")) orelse at) else at;
    _ = try sk.emitEvent(a, try permEmit(a, caller, s.box, s.sender, s.fee, created, at, Value.cidOf(args.get("request"))));
    var ok = cbor.MapBuilder.init(a);
    try ok.put("status", cbor.string("success"));
    try ok.put("description", cbor.string(try setDescription(a, if (s.sender) |x| try sk.hex(a, x) else null, s.box, s.fee)));
    return .{ .status = 200, .cbor = rb.cbor, .body = ok.value() };
}

// ---------------------------------------------------------------- the reads' common parts

fn isCbor(arg: Value) bool {
    return std.ascii.eqlIgnoreCase(mb.contentType(arg), "application/cbor");
}

fn queryOf(a: Allocator, arg: Value) !?[]query.Pair {
    return query.parse(a, Value.str(arg.get("query")) orelse "");
}

/// A permission as the standard answers it: {sender: <hex> | null, messageBox, recipientFee, status?,
/// createdAt, updatedAt}.
pub fn permItem(a: Allocator, rec: Value, with_status: bool) !Value {
    const fee = Value.intOf(rec.get("fee")) orelse 0;
    const at = Value.intOf(rec.get("at")) orelse 0;
    var m = cbor.MapBuilder.init(a);
    try m.put("sender", if (Value.bytesOf(rec.get("sender"))) |s| cbor.string(try sk.hex(a, s)) else .null);
    try m.put("messageBox", cbor.string(Value.str(rec.get("box")) orelse ""));
    try m.put("recipientFee", cbor.int(fee));
    if (with_status) try m.put("status", cbor.string(statusOf(fee)));
    try m.put("createdAt", cbor.string(try mb.isoTime(a, Value.intOf(rec.get("created")) orelse at)));
    try m.put("updatedAt", cbor.string(try mb.isoTime(a, at)));
    return m.value();
}

const BAD_QUERY = "The query is not form-encoded UTF-8 text.";

// ---------------------------------------------------------------- GET /permissions/get (a read)

pub fn get(a: Allocator, arg: Value) !mb.Resp {
    const c = isCbor(arg);
    const caller = Value.bytesOf(arg.get("caller")) orelse return mb.failure(a, c, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const ps = (try queryOf(a, arg)) orelse return mb.failure(a, c, 400, "ERR_BAD_REQUEST", BAD_QUERY);
    const box = query.first(ps, "messageBox") orelse "";
    if (!mb.isExactText(box, mb.MAX_BOX_BYTES)) return mb.failure(a, c, 400, "ERR_INVALID_MESSAGE_BOX", "messageBox must be an exact, control-free string of at most 128 bytes.");
    var sender: ?[]const u8 = null;
    if (query.first(ps, "sender")) |s| sender = mb.keyOf(a, cbor.string(s)) orelse return mb.failure(a, c, 400, "ERR_INVALID_PUBLIC_KEY", "Invalid sender public key format.");
    const p = try mb.latest(a, try permName(a, caller, box, sender));
    return .{ .status = 200, .cbor = c, .body = try getBody(a, box, if (sender) |s| try sk.hex(a, s) else null, recordOf(p)) };
}

/// The standard's answer to a get (routes/permissions/getPermission.ts): the permission or null.
pub fn getBody(a: Allocator, box: []const u8, sender_hex: ?[]const u8, rec: ?Value) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("success"));
    const d = if (rec != null)
        (if (sender_hex) |s| try std.fmt.allocPrint(a, "Permission setting found for sender {s} to {s}.", .{ s, box }) else try std.fmt.allocPrint(a, "Box-wide permission setting found for {s}.", .{box}))
    else
        (if (sender_hex) |s| try std.fmt.allocPrint(a, "No permission setting found for sender {s} to {s}.", .{ s, box }) else try std.fmt.allocPrint(a, "No box-wide permission setting found for {s}.", .{box}));
    try m.put("description", cbor.string(d));
    try m.put("permission", if (rec) |r| try permItem(a, r, true) else .null);
    return m.value();
}

// ---------------------------------------------------------------- GET /permissions/list (a read)

/// The standard's order: box ascending, the box-wide permission before any sender's, the sender
/// ascending, then the creation time in the order asked.
pub fn order(rows: []mb.Placed, asc: bool) void {
    std.mem.sort(mb.Placed, rows, asc, struct {
        fn lt(up: bool, x: mb.Placed, y: mb.Placed) bool {
            switch (std.mem.order(u8, Value.str(x.record.get("box")) orelse "", Value.str(y.record.get("box")) orelse "")) {
                .lt => return true,
                .gt => return false,
                .eq => {},
            }
            const xs = Value.bytesOf(x.record.get("sender")) orelse "";
            const ys = Value.bytesOf(y.record.get("sender")) orelse "";
            switch (std.mem.order(u8, xs, ys)) {
                .lt => return true,
                .gt => return false,
                .eq => {},
            }
            const xc = Value.intOf(x.record.get("created")) orelse 0;
            const yc = Value.intOf(y.record.get("created")) orelse 0;
            return if (up) xc < yc else xc > yc;
        }
    }.lt);
}

pub const ListQuery = struct { box: ?[]const u8, limit: usize, offset: usize, asc: bool };

/// The list's query read as the standard reads it (routes/permissions/listPermissions.ts), or the refusal.
pub fn readList(ps: []const query.Pair) union(enum) { ok: ListQuery, refused: struct { code: []const u8, description: []const u8 } } {
    const limit: ?i128 = if (query.first(ps, "limit")) |s| query.wholeNumber(s) else LIST_DEFAULT;
    const offset: ?i128 = if (query.first(ps, "offset")) |s| query.wholeNumber(s) else 0;
    const sort = query.first(ps, "createdAtOrder") orelse "desc";
    if (limit == null or limit.? < 1 or limit.? > LIST_MAX) return .{ .refused = .{ .code = "ERR_INVALID_LIMIT", .description = "limit must be an integer between 1 and 100." } };
    if (offset == null or offset.? < 0 or offset.? > LIST_MAX_OFFSET) return .{ .refused = .{ .code = "ERR_INVALID_OFFSET", .description = "offset must be an integer between 0 and 100000." } };
    if (!eql(u8, sort, "asc") and !eql(u8, sort, "desc")) return .{ .refused = .{ .code = "ERR_INVALID_SORT_ORDER", .description = "createdAtOrder must be asc or desc." } };
    const box = query.first(ps, "messageBox");
    if (box) |b| if (!mb.isExactText(b, mb.MAX_BOX_BYTES)) return .{ .refused = .{ .code = "ERR_INVALID_MESSAGE_BOX", .description = "messageBox must be a non-empty string of at most 128 bytes." } };
    return .{ .ok = .{ .box = box, .limit = @intCast(limit.?), .offset = @intCast(offset.?), .asc = eql(u8, sort, "asc") } };
}

/// The list's answer from the latest permission facts of the caller's names: ordered, paged, counted.
pub fn listBody(a: Allocator, rows: []mb.Placed, lq: ListQuery) !Value {
    order(rows, lq.asc);
    const start = @min(rows.len, lq.offset);
    const end = @min(rows.len, start + lq.limit);
    var items: std.ArrayList(Value) = .empty;
    for (rows[start..end]) |r| try items.append(a, try permItem(a, r.record, false));
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("success"));
    try m.put("permissions", .{ .array = items.items });
    try m.put("totalCount", cbor.int(rows.len));
    return m.value();
}

pub fn list(a: Allocator, arg: Value) !mb.Resp {
    const c = isCbor(arg);
    const caller = Value.bytesOf(arg.get("caller")) orelse return mb.failure(a, c, 401, "ERR_UNAUTHORIZED", "Authentication required");
    const ps = (try queryOf(a, arg)) orelse return mb.failure(a, c, 400, "ERR_BAD_REQUEST", BAD_QUERY);
    const lq = switch (readList(ps)) {
        .ok => |x| x,
        .refused => |r| return mb.failure(a, c, 400, r.code, r.description),
    };
    // The latest fact of each of the caller's permission names. This reads every permission fact the
    // caller ever made (the kernel reads a prefix whole): only the caller's own sets write there.
    const rows = try mb.latestUnder(a, try permPrefix(a, caller, lq.box));
    return .{ .status = 200, .cbor = c, .body = try listBody(a, rows, lq) };
}

// ---------------------------------------------------------------- GET /permissions/quote (a read)

pub const QuoteRead = union(enum) {
    ok: struct { box: []const u8, recipients: []const []const u8 },
    refused: struct { code: []const u8, description: []const u8 },
};

/// The quote's query read as the standard reads it (routes/permissions/getQuote.ts validateQuoteInput).
pub fn readQuote(a: Allocator, ps: []const query.Pair) !QuoteRead {
    const raw = try query.all(a, ps, "recipient");
    const box = query.first(ps, "messageBox");
    if (raw.len == 0 or box == null) return .{ .refused = .{ .code = "ERR_MISSING_PARAMETERS", .description = "recipient and messageBox parameters are required." } };
    if (!mb.isExactText(box.?, mb.MAX_BOX_BYTES)) return .{ .refused = .{ .code = "ERR_INVALID_MESSAGE_BOX", .description = "messageBox must be an exact, control-free string of at most 128 bytes." } };
    if (raw.len > MAX_QUOTE_RECIPIENTS) return .{ .refused = .{ .code = "ERR_TOO_MANY_RECIPIENTS", .description = "A quote may include at most 100 recipients." } };
    var keys: std.ArrayList([]const u8) = .empty;
    var bad: std.ArrayList(u8) = .empty;
    for (raw, 0..) |r, i| {
        if (mb.keyOf(a, cbor.string(r))) |k| {
            try keys.append(a, k);
        } else {
            if (bad.items.len > 0) try bad.appendSlice(a, ", ");
            try bad.print(a, "{d}", .{i});
        }
    }
    if (bad.items.len > 0) return .{ .refused = .{ .code = "ERR_INVALID_PUBLIC_KEY", .description = try std.fmt.allocPrint(a, "Invalid recipient public key at index(es): {s}.", .{bad.items}) } };
    for (keys.items, 0..) |k, i| for (keys.items[0..i]) |j| if (eql(u8, k, j))
        return .{ .refused = .{ .code = "ERR_DUPLICATE_RECIPIENT", .description = "Each recipient may appear only once in a quote." } };
    return .{ .ok = .{ .box = box.?, .recipients = keys.items } };
}

/// The standard's quote answer: one recipient, the single shape; several, one row each, the blocked
/// ones listed, the totals. This host's delivery fee is 0.
pub fn quoteBody(a: Allocator, box: []const u8, recipients: []const []const u8, fees: []const i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("success"));
    if (recipients.len == 1) {
        try m.put("description", cbor.string("Message delivery quote generated."));
        var q = cbor.MapBuilder.init(a);
        try q.put("deliveryFee", cbor.int(0));
        try q.put("recipientFee", cbor.int(fees[0]));
        try m.put("quote", q.value());
        return m.value();
    }
    try m.put("description", cbor.string(try std.fmt.allocPrint(a, "Message delivery quotes generated for {d} recipients.", .{recipients.len})));
    var rows: std.ArrayList(Value) = .empty;
    var blocked: std.ArrayList(Value) = .empty;
    var total: i128 = 0;
    for (recipients, fees) |r, f| {
        const hx = try sk.hex(a, r);
        var q = cbor.MapBuilder.init(a);
        try q.put("recipient", cbor.string(hx));
        try q.put("messageBox", cbor.string(box));
        try q.put("deliveryFee", cbor.int(0));
        try q.put("recipientFee", cbor.int(f));
        try q.put("status", cbor.string(statusOf(f)));
        try rows.append(a, q.value());
        if (f == -1) try blocked.append(a, cbor.string(hx)) else total += f;
    }
    try m.put("quotesByRecipient", .{ .array = rows.items });
    try m.put("blockedRecipients", .{ .array = blocked.items });
    var t = cbor.MapBuilder.init(a);
    try t.put("deliveryFees", cbor.int(0));
    try t.put("recipientFees", cbor.int(total));
    try t.put("totalForPayableRecipients", cbor.int(total));
    try m.put("totals", t.value());
    return m.value();
}

pub fn quote(a: Allocator, arg: Value) !mb.Resp {
    const c = isCbor(arg);
    const caller = Value.bytesOf(arg.get("caller")) orelse return mb.failure(a, c, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    const ps = (try queryOf(a, arg)) orelse return mb.failure(a, c, 400, "ERR_BAD_REQUEST", BAD_QUERY);
    const qr = switch (try readQuote(a, ps)) {
        .ok => |x| x,
        .refused => |r| return mb.failure(a, c, 400, r.code, r.description),
    };
    const fees = try a.alloc(i128, qr.recipients.len);
    for (qr.recipients, fees) |r, *f| f.* = try feeOf(a, r, qr.box, caller);
    return .{ .status = 200, .cbor = c, .body = try quoteBody(a, qr.box, qr.recipients, fees) };
}

// ---------------------------------------------------------------- the send's check `allowed`

/// The check's answer for a send from `sender` to `recipients` in `box`, given each one's fee: any
/// blocked → 403 ERR_DELIVERY_BLOCKED naming them (the standard's text; a check's refusal carries no
/// `blockedRecipients` array); a positive fee → 400 ERR_MISSING_PAYMENT_TX (the standard's answer to a
/// payable send without a payment — it cannot happen here: a positive fee is never set); else pass.
pub fn allowedAnswer(a: Allocator, recipients: []const []const u8, fees: []const i128) !Value {
    var blocked: std.ArrayList(u8) = .empty;
    var payable = false;
    for (recipients, fees) |r, f| {
        if (f == -1) {
            if (blocked.items.len > 0) try blocked.appendSlice(a, ", ");
            try blocked.appendSlice(a, try sk.hex(a, r));
        } else if (f > 0) payable = true;
    }
    if (blocked.items.len > 0) return check.reject(a, 403, "ERR_DELIVERY_BLOCKED", try std.fmt.allocPrint(a, "Blocked recipients: {s}", .{blocked.items}));
    if (payable) return check.reject(a, 400, "ERR_MISSING_PAYMENT_TX", "Payment transaction data is required for payable delivery.");
    return check.pass(a, .{});
}

pub fn allowed(a: Allocator, recipients: []const []const u8, box: []const u8, sender: []const u8) !Value {
    const fees = try a.alloc(i128, recipients.len);
    for (recipients, fees) |r, *f| f.* = try feeOf(a, r, box, sender);
    return allowedAnswer(a, recipients, fees);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const alice_hex = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
const bob_hex = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn jsonBody(a: Allocator, text: []const u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    try hs.put("content-type", cbor.string("application/json"));
    var m = cbor.MapBuilder.init(a);
    try m.put("headers", hs.value());
    try m.put("body", .{ .bytes = text });
    return (try mb.requestBody(a, m.value())).v.?;
}

test "permName: the sender's and the box-wide name, the box as hex" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const al = sk.unhex(a, alice_hex).?;
    const bo = sk.unhex(a, bob_hex).?;
    try testing.expectEqualStrings("messagebox/perm/" ++ alice_hex ++ "/696e626f78/" ++ bob_hex, try permName(a, al, "inbox", bo));
    try testing.expectEqualStrings("messagebox/perm/" ++ alice_hex ++ "/612f6220/all", try permName(a, al, "a/b ", null));
    try testing.expectEqualStrings("messagebox/perm/" ++ alice_hex ++ "/", try permPrefix(a, al, null));
    try testing.expectEqualStrings("messagebox/perm/" ++ alice_hex ++ "/696e626f78/", try permPrefix(a, al, "inbox"));
}

test "feeFrom: the sender's own over the box-wide one; none is 0, notifications too" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const blocked = try permEmit(a, sk.unhex(a, alice_hex).?, "inbox", null, -1, 1, 1, null);
    const free = try permEmit(a, sk.unhex(a, alice_hex).?, "inbox", sk.unhex(a, bob_hex).?, 0, 1, 1, null);
    try testing.expectEqual(@as(i128, 0), feeFrom(free, blocked));
    try testing.expectEqual(@as(i128, -1), feeFrom(null, blocked));
    try testing.expectEqual(@as(i128, -1), feeFrom(blocked, null));
    try testing.expectEqual(@as(i128, 0), feeFrom(null, null));
    try testing.expectEqualStrings("blocked", statusOf(-1));
    try testing.expectEqualStrings("always_allow", statusOf(0));
    try testing.expectEqualStrings("payment_required", statusOf(5));
}

test "readSet: the standard's checks in its order; a positive fee refused (no payments yet)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const code = struct {
        fn of(al: Allocator, t: []const u8) ![]const u8 {
            return switch (readSet(al, try jsonBody(al, t))) {
                .ok => "ok",
                .refused => |r| r.code,
            };
        }
    }.of;
    try testing.expectEqualStrings("ERR_INVALID_REQUEST", try code(a, "{\"recipientFee\":0}"));
    try testing.expectEqualStrings("ERR_INVALID_REQUEST", try code(a, "{\"messageBox\":null,\"recipientFee\":0}"));
    try testing.expectEqualStrings("ERR_INVALID_REQUEST", try code(a, "{\"messageBox\":\"inbox\",\"recipientFee\":\"0\"}"));
    try testing.expectEqualStrings("ERR_INVALID_PUBLIC_KEY", try code(a, "{\"messageBox\":\"inbox\",\"recipientFee\":0,\"sender\":\"04ab\"}"));
    try testing.expectEqualStrings("ERR_INVALID_FEE_VALUE", try code(a, "{\"messageBox\":\"inbox\",\"recipientFee\":-2}"));
    try testing.expectEqualStrings("ERR_INVALID_FEE_VALUE", try code(a, "{\"messageBox\":\"inbox\",\"recipientFee\":1.5}"));
    try testing.expectEqualStrings("ERR_INVALID_FEE_VALUE", try code(a, "{\"messageBox\":\"inbox\",\"recipientFee\":2147483648}"));
    try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BOX", try code(a, "{\"messageBox\":\" inbox\",\"recipientFee\":0}"));
    try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BOX", try code(a, "{\"messageBox\":7,\"recipientFee\":0}"));
    const pay = readSet(a, try jsonBody(a, "{\"messageBox\":\"inbox\",\"recipientFee\":5}")).refused;
    try testing.expectEqualStrings("ERR_INVALID_FEE_VALUE", pay.code);
    try testing.expectEqualStrings(NO_PAYMENTS, pay.description);
    const ok = readSet(a, try jsonBody(a, "{\"messageBox\":\"inbox\",\"recipientFee\":-1,\"sender\":\"" ++ bob_hex ++ "\"}")).ok;
    try testing.expectEqual(@as(i128, -1), ok.fee);
    try testing.expectEqualSlices(u8, sk.unhex(a, bob_hex).?, ok.sender.?);
    try testing.expect(readSet(a, try jsonBody(a, "{\"messageBox\":\"inbox\",\"recipientFee\":0,\"sender\":null}")).ok.sender == null);
}

test "setDescription: the standard's texts" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("Box-wide default for all senders to inbox is now blocked.", try setDescription(a, null, "inbox", -1));
    try testing.expectEqualStrings("Box-wide default for all senders to inbox is now always allowed.", try setDescription(a, null, "inbox", 0));
    try testing.expectEqualStrings("Messages from 02ab to inbox are now blocked.", try setDescription(a, "02ab", "inbox", -1));
    try testing.expectEqualStrings("Messages from 02ab to inbox are now always allowed.", try setDescription(a, "02ab", "inbox", 0));
    try testing.expectEqualStrings("Box-wide default for all senders to inbox now requires 7 satoshis.", try setDescription(a, null, "inbox", 7));
    try testing.expectEqualStrings("Messages from 02ab to inbox now require 7 satoshis.", try setDescription(a, "02ab", "inbox", 7));
}

test "permEmit and the get answer: the record, the item, found and not found" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const al = sk.unhex(a, alice_hex).?;
    const bo = sk.unhex(a, bob_hex).?;
    const f = try permEmit(a, al, "inbox", bo, -1, 1_790_000_000_000, 1_790_000_000_250, null);
    try testing.expectEqualStrings(try permName(a, al, "inbox", bo), Value.str(f.get("event")).?);
    try testing.expectEqualSlices(u8, bo, Value.bytesOf(f.get("sender")).?);
    try testing.expect(f.get("kind") == null and f.get("app") == null);
    const wide = try cbor.decode(a, try cbor.encode(a, try permEmit(a, al, "inbox", null, 0, 5, 5, null)));
    try testing.expect(wide.get("sender").? == .null);
    const found = try getBody(a, "inbox", bob_hex, f);
    try testing.expectEqualStrings("Permission setting found for sender " ++ bob_hex ++ " to inbox.", Value.str(found.get("description")).?);
    const p = found.get("permission").?;
    try testing.expectEqualStrings(bob_hex, Value.str(p.get("sender")).?);
    try testing.expectEqualStrings("blocked", Value.str(p.get("status")).?);
    try testing.expectEqual(@as(i128, -1), Value.intOf(p.get("recipientFee")).?);
    try testing.expectEqualStrings("2026-09-21T14:13:20.000Z", Value.str(p.get("createdAt")).?);
    try testing.expectEqualStrings("2026-09-21T14:13:20.250Z", Value.str(p.get("updatedAt")).?);
    try testing.expect((try permItem(a, wide, true)).get("sender").? == .null);
    const none = try getBody(a, "inbox", null, null);
    try testing.expectEqualStrings("No box-wide permission setting found for inbox.", Value.str(none.get("description")).?);
    try testing.expect(none.get("permission").? == .null);
    try testing.expectEqualStrings("No permission setting found for sender 02ab to x.", Value.str((try getBody(a, "x", "02ab", null)).get("description")).?);
    try testing.expectEqualStrings("Box-wide permission setting found for x.", Value.str((try getBody(a, "x", null, wide)).get("description")).?);
}

test "the list: read, ordered as the standard, paged, counted" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const al = sk.unhex(a, alice_hex).?;
    const bo = sk.unhex(a, bob_hex).?;
    const P = struct {
        fn row(al2: Allocator, r: Value) !mb.Placed {
            return .{ .place = .null, .cid = try cbor.cidOfValue(al2, r), .record = r };
        }
    };
    var rows = [_]mb.Placed{
        try P.row(a, try permEmit(a, al, "news", bo, 0, 1, 1, null)),
        try P.row(a, try permEmit(a, al, "inbox", bo, -1, 2, 2, null)),
        try P.row(a, try permEmit(a, al, "inbox", null, -1, 3, 3, null)),
    };
    const lq = readList((try query.parse(a, "")).?).ok;
    try testing.expectEqual(@as(usize, 100), lq.limit);
    try testing.expect(!lq.asc and lq.box == null);
    const body = try listBody(a, &rows, lq);
    const ps = body.get("permissions").?.array;
    try testing.expectEqual(@as(usize, 3), ps.len);
    try testing.expectEqual(@as(i128, 3), Value.intOf(body.get("totalCount")).?);
    try testing.expectEqualStrings("inbox", Value.str(ps[0].get("messageBox")).?);
    try testing.expect(ps[0].get("sender").? == .null); // box-wide first
    try testing.expectEqualStrings(bob_hex, Value.str(ps[1].get("sender")).?);
    try testing.expectEqualStrings("news", Value.str(ps[2].get("messageBox")).?);
    try testing.expect(ps[0].get("status") == null);
    const page = try listBody(a, &rows, readList((try query.parse(a, "limit=1&offset=1&createdAtOrder=asc")).?).ok);
    try testing.expectEqual(@as(usize, 1), page.get("permissions").?.array.len);
    try testing.expectEqual(@as(i128, 3), Value.intOf(page.get("totalCount")).?);
    try testing.expectEqualStrings(bob_hex, Value.str(page.get("permissions").?.array[0].get("sender")).?);
    const empty = try listBody(a, &rows, readList((try query.parse(a, "offset=9")).?).ok);
    try testing.expectEqual(@as(usize, 0), empty.get("permissions").?.array.len);
    const code = struct {
        fn of(al2: Allocator, q: []const u8) ![]const u8 {
            return switch (readList((try query.parse(al2, q)).?)) {
                .ok => "ok",
                .refused => |r| r.code,
            };
        }
    }.of;
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", try code(a, "limit=0"));
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", try code(a, "limit=101"));
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", try code(a, "limit=x"));
    try testing.expectEqualStrings("ERR_INVALID_OFFSET", try code(a, "offset=100001"));
    try testing.expectEqualStrings("ERR_INVALID_SORT_ORDER", try code(a, "createdAtOrder=up"));
    try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BOX", try code(a, "messageBox=+inbox"));
    try testing.expectEqualStrings("inbox", readList((try query.parse(a, "messageBox=inbox")).?).ok.box.?);
}

test "the quote: the checks, the single shape and the multi shape" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const code = struct {
        fn of(al2: Allocator, q: []const u8) ![]const u8 {
            return switch (try readQuote(al2, (try query.parse(al2, q)).?)) {
                .ok => "ok",
                .refused => |r| r.code,
            };
        }
    }.of;
    try testing.expectEqualStrings("ERR_MISSING_PARAMETERS", try code(a, "messageBox=inbox"));
    try testing.expectEqualStrings("ERR_MISSING_PARAMETERS", try code(a, "recipient=" ++ alice_hex));
    try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BOX", try code(a, "recipient=" ++ alice_hex ++ "&messageBox=%01"));
    try testing.expectEqualStrings("ERR_DUPLICATE_RECIPIENT", try code(a, "recipient=" ++ alice_hex ++ "&recipient=" ++ alice_hex ++ "&messageBox=inbox"));
    const bad = (try readQuote(a, (try query.parse(a, "recipient=" ++ alice_hex ++ "&recipient=xx&recipient=04&messageBox=inbox")).?)).refused;
    try testing.expectEqualStrings("ERR_INVALID_PUBLIC_KEY", bad.code);
    try testing.expectEqualStrings("Invalid recipient public key at index(es): 1, 2.", bad.description);
    var many: std.ArrayList(u8) = .empty;
    for (0..101) |_| try many.appendSlice(a, "recipient=" ++ alice_hex ++ "&");
    try many.appendSlice(a, "messageBox=inbox");
    try testing.expectEqualStrings("ERR_TOO_MANY_RECIPIENTS", try code(a, many.items));

    const al = sk.unhex(a, alice_hex).?;
    const bo = sk.unhex(a, bob_hex).?;
    const one = try quoteBody(a, "inbox", &.{al}, &.{-1});
    try testing.expectEqualStrings("Message delivery quote generated.", Value.str(one.get("description")).?);
    try testing.expectEqual(@as(i128, -1), Value.intOf(one.get("quote").?.get("recipientFee")).?);
    try testing.expectEqual(@as(i128, 0), Value.intOf(one.get("quote").?.get("deliveryFee")).?);
    try testing.expect(one.get("quotesByRecipient") == null);
    const two = try quoteBody(a, "inbox", &.{ al, bo }, &.{ -1, 0 });
    try testing.expectEqualStrings("Message delivery quotes generated for 2 recipients.", Value.str(two.get("description")).?);
    const qs = two.get("quotesByRecipient").?.array;
    try testing.expectEqualStrings(alice_hex, Value.str(qs[0].get("recipient")).?);
    try testing.expectEqualStrings("blocked", Value.str(qs[0].get("status")).?);
    try testing.expectEqualStrings("always_allow", Value.str(qs[1].get("status")).?);
    try testing.expectEqualStrings("inbox", Value.str(qs[1].get("messageBox")).?);
    const bl = two.get("blockedRecipients").?.array;
    try testing.expectEqual(@as(usize, 1), bl.len);
    try testing.expectEqualStrings(alice_hex, Value.str(bl[0]).?);
    try testing.expectEqual(@as(i128, 0), Value.intOf(two.get("totals").?.get("totalForPayableRecipients")).?);
}

test "allowedAnswer: blocked names them; a positive fee wants a payment; else pass" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const al = sk.unhex(a, alice_hex).?;
    const bo = sk.unhex(a, bob_hex).?;
    const r = (try allowedAnswer(a, &.{ al, bo }, &.{ -1, -1 })).get("reject").?;
    try testing.expectEqual(@as(i128, 403), Value.intOf(r.get("status")).?);
    try testing.expectEqualStrings("ERR_DELIVERY_BLOCKED", Value.str(r.get("code")).?);
    try testing.expectEqualStrings("Blocked recipients: " ++ alice_hex ++ ", " ++ bob_hex, Value.str(r.get("reason")).?);
    try testing.expectEqualStrings("ERR_MISSING_PAYMENT_TX", Value.str((try allowedAnswer(a, &.{al}, &.{3})).get("reject").?.get("code")).?);
    try testing.expect((try allowedAnswer(a, &.{ al, bo }, &.{ 0, 0 })).get("pass") != null);
}
