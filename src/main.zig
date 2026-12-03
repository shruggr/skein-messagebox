//! messagebox: the hosted BRC-33 / BRC-231 messagebox, a skein app (skein next, event-first). One
//! instance keeps a messagebox for every key it hosts. Its storage is facts and nothing else: a
//! message is a fact, an acknowledgment is another fact, a box's list is what the facts say. No head.
//! A key is hosted here when the registration app installed beside it has a fact for it:
//! `<config.messagebox.hosted>/<key hex>` (default `onboard/key/…`, skein-onboard's one fact per
//! registered key, emitted in the registration's first step); one row means hosted.
//!
//! The rows (etc/app.json; every request signed, the kernel checks the signature, `caller` the key):
//!
//!   POST /messagebox/sendMessage         request, role user, checks messagebox.hosted, messagebox.allowed → step send
//!   POST /messagebox/acknowledgeMessage  request, role user → step acknowledge
//!   POST /messagebox/listMessages        read, role user → list (a page)
//!   POST /messagebox/permissions/set     request, role user, check messagebox.member → step setPermission
//!   GET  /messagebox/permissions/get     read, role user → getPermission       (permissions.zig)
//!   GET  /messagebox/permissions/list    read, role user → listPermissions
//!   GET  /messagebox/permissions/quote   read, role user → quote
//!   POST /messagebox/registerDevice      request, role user, check messagebox.member → step registerDevice (devices.zig)
//!   POST /messagebox/unregisterDevice    request, role user, check messagebox.member → step unregisterDevice
//!   GET  /messagebox/devices             read, role user → devices
//!
//! The facts (`<box hex>` = the box's UTF-8 bytes in lower-case hex, so any box text makes one
//! segment of a name):
//!
//!   messagebox/in/<recipient hex>/<box hex>   one per recipient of an accepted send: {recipient, box, sender, body:
//!                                             <CID of the body's dag-cbor block>, json?, nonce?,
//!                                             subject?, at, request: <CID of the signed request>};
//!                                             its CID is the message id
//!   messagebox/ack/<recipient hex>/<box hex>  one per box an acknowledgment acknowledged something
//!                                             in: {recipient, box, floor, above, acked, at, request}
//!   messagebox/perm/<recipient hex>/<box hex>/<sender hex | all>
//!                                             one per permission set (permissions.zig)
//!   messagebox/device/<key hex>/<token hex>   one per device register / unregister (devices.zig)
//!
//! `floor` is the place ({s, i, thread}, as the kernel's `events` answers one) of the NEWEST message
//! such that it and every message before it in the box are acknowledged, null when there is none;
//! `above` the acknowledged ids after the floor; `acked` the ids that acknowledgment acknowledged. A
//! box's list is exactly `events {name: <in name>, after: floor}` less `above`, with the floor and
//! `above` of the box's latest ack fact: one backward step and the unacknowledged backlog.
//!
//! Who runs what (the input's `kind`): `send` and `acknowledge` are steps (the request's thread,
//! `args` the request's fields); `hosted` is a check (a call, `check: true`); `list` is a read row's
//! handler (a call, `read: true`). The answers are BRC-33's (JSON) or BRC-231's (dag-cbor, for an
//! `application/cbor` request).
const std = @import("std");
const cbor = @import("cbor");
const cid = cbor.cidm;
const sk = @import("sk");
const app = @import("app");
const check = @import("check");
const dagjson = @import("dagjson");
const permissions = @import("permissions.zig");
const devices = @import("devices.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const NAME = "messagebox";
/// The fact-name base of the hosted keys (`config.messagebox.hosted`'s default in etc/app.json): the
/// registration app's one fact per registered key, skein-onboard's `onboard/key/<key hex>`.
pub const DEFAULT_HOSTED = "onboard/key";

pub fn main() u8 {
    return sk.main(NAME, run);
}

fn run(a: Allocator) !void {
    const in = try sk.input(a);
    const f = route(in) orelse return sk.report("the messagebox app runs send, acknowledge, setPermission, registerDevice and unregisterDevice as request steps; hosted, allowed and member as checks; list, getPermission, listPermissions, quote and devices as read rows' handlers");
    switch (f) {
        .send => return sk.answer(a, try (try send(a, in, in.get("args").?)).value(a)),
        .acknowledge => return sk.answer(a, try (try acknowledge(a, in, in.get("args").?)).value(a)),
        .setPermission => return sk.answer(a, try (try permissions.set(a, in, in.get("args").?)).value(a)),
        .registerDevice => return sk.answer(a, try (try devices.register(a, in, in.get("args").?)).value(a)),
        .unregisterDevice => return sk.answer(a, try (try devices.unregister(a, in, in.get("args").?)).value(a)),
        .hosted => return sk.answer(a, try hosted(a, in, try callArg(a, in))),
        .allowed => return sk.answer(a, try allowed(a, try callArg(a, in))),
        .member => return sk.answer(a, try member(a, in, try callArg(a, in))),
        .list => return sk.answer(a, try (try list(a, try callArg(a, in))).value(a)),
        .getPermission => return sk.answer(a, try (try permissions.get(a, try callArg(a, in))).value(a)),
        .listPermissions => return sk.answer(a, try (try permissions.list(a, try callArg(a, in))).value(a)),
        .quote => return sk.answer(a, try (try permissions.quote(a, try callArg(a, in))).value(a)),
        .devices => return sk.answer(a, try (try devices.list(a, try callArg(a, in))).value(a)),
    }
}

/// A call's argument (dag-cbor bytes in the input's `arg`).
fn callArg(a: Allocator, in: Value) !Value {
    return cbor.decode(a, Value.bytesOf(in.get("arg")) orelse "") catch sk.report("the argument is not dag-cbor");
}

pub const Fn = enum { send, acknowledge, setPermission, registerDevice, unregisterDevice, hosted, allowed, member, list, getPermission, listPermissions, quote, devices };

const steps = [_]Fn{ .send, .acknowledge, .setPermission, .registerDevice, .unregisterDevice };
const checks = [_]Fn{ .hosted, .allowed, .member };
const reads = [_]Fn{ .list, .getPermission, .listPermissions, .quote, .devices };

fn named(comptime set: []const Fn, f: []const u8) ?Fn {
    inline for (set) |x| if (eql(u8, f, @tagName(x))) return x;
    return null;
}

/// Which function an input is, and only the way the kernel runs it: a step of a request row, a check,
/// a read row's handler. Null: anything else.
pub fn route(in: Value) ?Fn {
    const kind = Value.str(in.get("kind")) orelse return null;
    if (eql(u8, kind, "step")) {
        const args = in.get("args") orelse return null;
        return named(&steps, Value.str(args.get("fn")) orelse return null);
    }
    if (eql(u8, kind, "call")) {
        const f = Value.str(in.get("fn")) orelse return null;
        if (check.isCheck(in)) return named(&checks, f);
        if (flag(in, "read")) return named(&reads, f);
    }
    return null;
}

fn flag(v: Value, key: []const u8) bool {
    const x = v.get(key) orelse return false;
    return x == .bool and x.bool;
}

// ---------------------------------------------------------------- names

/// A box's name segment: the lower-case hex of its UTF-8 bytes.
pub fn boxSegment(a: Allocator, box: []const u8) ![]u8 {
    return sk.hex(a, box);
}

/// `messagebox/<kind>/<key hex>/<segment>`.
pub fn factName(a: Allocator, kind: []const u8, key: []const u8, segment: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/{s}/{s}/{s}", .{ NAME, kind, try sk.hex(a, key), segment });
}

pub fn inName(a: Allocator, key: []const u8, box: []const u8) ![]u8 {
    return factName(a, "in", key, try boxSegment(a, box));
}

pub fn ackName(a: Allocator, key: []const u8, box: []const u8) ![]u8 {
    return factName(a, "ack", key, try boxSegment(a, box));
}

// ---------------------------------------------------------------- configuration

/// `config.messagebox.hosted` of an app record: the fact-name base of the hosted keys (absent or
/// empty: DEFAULT_HOSTED). The old `index` (a head) is not read.
pub fn hostedBase(manifest: Value) []const u8 {
    const all: Value = manifest.get("config") orelse .null;
    const c: Value = all.get(NAME) orelse .null;
    const h = Value.str(c.get("hosted")) orelse return DEFAULT_HOSTED;
    return if (h.len == 0) DEFAULT_HOSTED else h;
}

/// `<base>/<key hex>`: the fact whose existence makes `key` hosted here.
pub fn hostedName(a: Allocator, base: []const u8, key: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/{s}", .{ base, try sk.hex(a, key) });
}

/// Whether `key` is hosted, given the latest fact of its hosted name (`row`): one row means hosted (the
/// registration app emits it in the registration's first step, and nothing removes it); this
/// instance's own key never is.
pub fn isHostedRow(row: ?Placed, key: []const u8, self: []const u8) bool {
    if (eql(u8, key, self)) return false;
    return row != null;
}

fn selfKey(in: Value) []const u8 {
    const s = in.get("self") orelse return "";
    return Value.bytesOf(s.get("identity")) orelse "";
}

// ---------------------------------------------------------------- answers (JSON or BRC-231 dag-cbor, as asked)

pub const Resp = struct {
    status: u64,
    cbor: bool,
    body: Value,

    pub fn value(r: Resp, a: Allocator) !Value {
        var m = cbor.MapBuilder.init(a);
        try m.put("status", cbor.int(r.status));
        try m.put("type", cbor.string(if (r.cbor) "application/cbor" else "application/json"));
        try m.put("body", .{ .bytes = if (r.cbor) try cbor.encode(a, r.body) else try dagjson.encode(a, r.body) });
        return m.value();
    }
};

/// A refusal: as a check's reject, or as an answer in the request's encoding.
pub const Refusal = struct {
    status: u16,
    cbor: bool,
    code: []const u8,
    description: []const u8,

    pub fn resp(r: Refusal, a: Allocator) !Resp {
        return failure(a, r.cbor, r.status, r.code, r.description);
    }
};

pub fn failure(a: Allocator, is_cbor: bool, status: u64, code: []const u8, description: []const u8) !Resp {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("error"));
    try m.put("code", cbor.string(code));
    try m.put("description", cbor.string(description));
    return .{ .status = status, .cbor = is_cbor, .body = m.value() };
}

fn success(a: Allocator, is_cbor: bool) !Resp {
    var ok = cbor.MapBuilder.init(a);
    try ok.put("status", cbor.string("success"));
    return .{ .status = 200, .cbor = is_cbor, .body = ok.value() };
}

// ---------------------------------------------------------------- the request

/// The media type of the request's `content-type` header (headers lower-cased by the host), parameters dropped.
pub fn contentType(x: Value) []const u8 {
    const hs = x.get("headers") orelse return "";
    if (hs != .map) return "";
    for (hs.map) |e| if (std.ascii.eqlIgnoreCase(e.key, "content-type")) {
        const ct = Value.str(e.value) orelse return "";
        return std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " ");
    };
    return "";
}

/// The request body (`x` a step's args, a check's or a read's arg: each has `headers` and `body`):
/// dag-cbor for application/cbor (BRC-231), else JSON (kept as JSON values: strings stay strings).
pub fn requestBody(a: Allocator, x: Value) !struct { cbor: bool, v: ?Value } {
    const raw = Value.bytesOf(x.get("body")) orelse "";
    if (std.ascii.eqlIgnoreCase(contentType(x), "application/cbor")) return .{ .cbor = true, .v = cbor.decode(a, raw) catch null };
    if (raw.len == 0) return .{ .cbor = false, .v = .{ .map = &.{} } };
    const j = std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{}) catch return .{ .cbor = false, .v = null };
    return .{ .cbor = false, .v = try plainJson(a, j) };
}

/// JSON as values, no DAG-JSON reading (a request's own fields).
fn plainJson(a: Allocator, j: std.json.Value) !Value {
    return switch (j) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| .{ .int = i },
        .float => |f| .{ .float = f },
        .number_string => |s| .{ .string = s },
        .string => |s| .{ .string = s },
        .array => |arr| blk: {
            const out = try a.alloc(Value, arr.items.len);
            for (arr.items, 0..) |x, i| out[i] = try plainJson(a, x);
            break :blk .{ .array = out };
        },
        .object => |o| blk: {
            var l: std.ArrayList(cbor.Entry) = .empty;
            var it = o.iterator();
            while (it.next()) |e| try l.append(a, .{ .key = e.key_ptr.*, .value = try plainJson(a, e.value_ptr.*) });
            break :blk .{ .map = l.items };
        },
    };
}

pub fn keyOf(a: Allocator, v: ?Value) ?[]const u8 {
    const x = v orelse return null;
    if (Value.bytesOf(x)) |b| return if (sk.isKey(b)) b else null;
    if (Value.str(x)) |s| {
        const b = sk.unhex(a, std.mem.trim(u8, s, " ")) orelse return null;
        return if (sk.isKey(b)) b else null;
    }
    if (x == .array and x.array.len == 1) return keyOf(a, x.array[0]);
    return null;
}

// ---------------------------------------------------------------- a message, read from the request

/// The most recipients one send may name (the standard's `standard` profile; the stock client's own limit).
pub const MAX_RECIPIENTS = 100;

/// A sendMessage request read: what the `in` facts keep, and the body's block.
pub const Message = struct {
    cbor: bool,
    /// One or more (at most MAX_RECIPIENTS), distinct, in the request's order.
    recipients: []const []const u8,
    /// The client's messageId per recipient (the same order), when it sent them; echoed, not kept.
    message_ids: ?[]const Value = null,
    box: []const u8,
    sender: []const u8,
    body: cbor.Block,
    /// The message came as JSON (BRC-33).
    json: bool,
    /// A BRC-231 message's `nonce` and `subject`, kept as today.
    nonce: ?Value = null,
    subject: ?[]const u8 = null,
};

/// The request's message, or the refusal (the check's and the step's, for the same request).
pub const Read = union(enum) { ok: Message, refused: Refusal };

pub fn readMessage(a: Allocator, x: Value) !Read {
    const rb = try requestBody(a, x);
    const R = struct {
        fn no(c: bool, status: u16, code: []const u8, d: []const u8) Read {
            return .{ .refused = .{ .status = status, .cbor = c, .code = code, .description = d } };
        }
    };
    const body = rb.v orelse return R.no(rb.cbor, 400, "ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    const m = body.get("message") orelse return R.no(rb.cbor, 400, "ERR_MESSAGE_REQUIRED", "Please provide a valid message to send!");
    const box = std.mem.trim(u8, Value.str(m.get("messageBox")) orelse "", " ");
    if (box.len == 0 or box[0] == ':') return R.no(rb.cbor, 400, "ERR_INVALID_MESSAGEBOX", "Invalid message box.");

    // The recipients: `recipients`, else `recipient` — a key or a list of keys (the standard's
    // sendMessage.ts normalizeRecipients, canonicalizeRecipients, normalizeMessageIds).
    const given: ?Value = blk: {
        if (m.get("recipients")) |r| if (r != .null) break :blk r;
        if (m.get("recipient")) |r| if (r != .null) break :blk r;
        break :blk null;
    };
    const raw = given orelse return R.no(rb.cbor, 400, "ERR_RECIPIENT_REQUIRED", "Missing recipient(s). Provide \"recipient\" or \"recipients\".");
    const named_keys: []const Value = if (raw == .array) raw.array else &.{raw};
    if (named_keys.len == 0 or named_keys.len > MAX_RECIPIENTS) return R.no(rb.cbor, 400, "ERR_TOO_MANY_RECIPIENTS", "A message may include at most 100 recipients.");
    const recipients = try a.alloc([]const u8, named_keys.len);
    for (named_keys, recipients) |v, *r| r.* = keyOf(a, v) orelse return R.no(rb.cbor, 400, "ERR_INVALID_RECIPIENT_KEY", "Invalid recipient key.");
    for (recipients, 0..) |r, i| for (recipients[0..i]) |o| if (eql(u8, r, o))
        return R.no(rb.cbor, 400, "ERR_DUPLICATE_RECIPIENT", "Each recipient may appear only once in a batch.");
    var message_ids: ?[]const Value = null;
    if (m.get("messageId")) |mid| if (mid != .null) {
        const ids: []const Value = if (mid == .array) mid.array else try a.dupe(Value, &.{mid});
        if (recipients.len > 1 and ids.len == 1)
            return R.no(rb.cbor, 400, "ERR_MESSAGEID_COUNT_MISMATCH", try std.fmt.allocPrint(a, "Provided 1 messageId for {d} recipients. Provide one messageId per recipient (same order).", .{recipients.len}));
        if (ids.len != recipients.len)
            return R.no(rb.cbor, 400, "ERR_MESSAGEID_COUNT_MISMATCH", try std.fmt.allocPrint(a, "Recipients ({d}) and messageId count ({d}) must match.", .{ recipients.len, ids.len }));
        for (ids) |id| if (!isExactText(Value.str(id) orelse "", MAX_MESSAGE_ID_BYTES))
            return R.no(rb.cbor, 400, "ERR_INVALID_MESSAGEID", "Each messageId must be an exact, control-free string of at most 256 bytes.");
        message_ids = ids;
    };
    const sender = Value.bytesOf(x.get("caller")) orelse return R.no(rb.cbor, 401, "ERR_AUTH_REQUIRED", "sendMessage needs an authenticated sender");

    // The body as dag-cbor: the bytes of a BRC-231 request (canonical), or a JSON body read as DAG-JSON.
    const mb = m.get("body") orelse return R.no(rb.cbor, 400, "ERR_INVALID_MESSAGE_BODY", "Invalid message body.");
    const value: Value = if (rb.cbor) blk: {
        const b = Value.bytesOf(mb) orelse return R.no(true, 400, "ERR_INVALID_MESSAGE_BODY", "A BRC-231 body is dag-cbor bytes.");
        const v = cbor.decode(a, b) catch return R.no(true, 400, "ERR_INVALID_MESSAGE_BODY", "The body is not dag-cbor.");
        const blk2 = try cbor.block(a, v);
        if (!eql(u8, blk2.bytes, b)) return R.no(true, 400, "ERR_INVALID_MESSAGE_BODY", "The body is not canonical dag-cbor.");
        break :blk v;
    } else blk: {
        if (Value.str(mb)) |text| {
            if (text.len == 0) return R.no(false, 400, "ERR_INVALID_MESSAGE_BODY", "Invalid message body.");
            break :blk dagjson.decode(a, text) catch Value{ .string = text };
        }
        // A JSON value sent as it is: read as DAG-JSON through its text.
        break :blk dagjson.decode(a, try dagjson.encode(a, mb)) catch mb;
    };
    if (m.get("signature")) |sig| if (sig != .null) return R.no(rb.cbor, 400, "ERR_SIGNED_MESSAGE", "A message carries no signature: the request's signature proves who sends it.");
    var msg = Message{ .cbor = rb.cbor, .recipients = recipients, .message_ids = message_ids, .box = box, .sender = sender, .body = try cbor.block(a, value), .json = !rb.cbor };
    if (rb.cbor and Value.bytesOf(m.get("nonce")) != null) {
        msg.nonce = m.get("nonce");
        if (m.get("subject")) |sub| if (sub != .null) {
            msg.subject = Value.cidOf(sub) orelse return R.no(true, 400, "ERR_INVALID_SUBJECT", "The subject is not a CID.");
        };
    }
    return .{ .ok = msg };
}

/// The `in` fact a send emits for one recipient (the kernel adds `kind` and `app`): its record's CID
/// is that recipient's message id.
pub fn inEmit(a: Allocator, msg: Message, recipient: []const u8, at: i128, request: ?[]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try inName(a, recipient, msg.box)));
    try m.put("recipient", .{ .bytes = recipient });
    try m.put("box", cbor.string(msg.box));
    try m.put("sender", .{ .bytes = msg.sender });
    try m.put("body", cbor.cidv(msg.body.cid));
    if (msg.json) try m.put("json", .{ .bool = true });
    try m.put("nonce", msg.nonce);
    try m.put("subject", cbor.optCid(msg.subject));
    try m.put("at", cbor.int(at));
    try m.put("request", cbor.optCid(request));
    return m.value();
}

/// send's answer for a kept message (`ids` its `in` facts' CIDs, one per recipient, in order):
/// BRC-33's (JSON: a result per recipient, echoing the client's messageId) or BRC-231's (dag-cbor:
/// one recipient its id; several a result each).
pub fn sentAnswer(a: Allocator, msg: Message, ids: []const []const u8) !Resp {
    const texts = try a.alloc(Value, ids.len);
    for (ids, texts) |id, *t| t.* = cbor.string(try cid.format(a, id));
    var ok = cbor.MapBuilder.init(a);
    try ok.put("status", cbor.string("success"));
    if (msg.cbor and ids.len == 1) {
        try ok.put("messageId", texts[0]);
    } else {
        if (!msg.cbor) try ok.put("message", cbor.string(try std.fmt.allocPrint(a, "Your message has been sent to {d} recipient(s).", .{ids.len})));
        // The stock client checks its own messageId comes back for each recipient.
        const results = try a.alloc(Value, ids.len);
        for (msg.recipients, results, 0..) |r, *res, i| {
            var one = cbor.MapBuilder.init(a);
            try one.put("recipient", if (msg.cbor) Value{ .bytes = r } else cbor.string(try sk.hex(a, r)));
            try one.put("messageId", if (msg.cbor or msg.message_ids == null) texts[i] else msg.message_ids.?[i]);
            res.* = one.value();
        }
        try ok.put("results", .{ .array = results });
    }
    try ok.put("id", texts[0]);
    if (ids.len > 1) try ok.put("ids", .{ .array = texts });
    return .{ .status = 200, .cbor = msg.cbor, .body = ok.value() };
}

// ---------------------------------------------------------------- hosted (the check)

/// What "hosted" is read against: the base (the app's own config) and this instance's own key.
const Hosting = struct { base: []const u8, self: []const u8 };

fn hostingOf(a: Allocator, in: Value) !Hosting {
    return .{ .base = hostedBase(try app.manifestOf(a, NAME)), .self = selfKey(in) };
}

/// Whether `key` is hosted here: `events {name: "<base>/<key hex>", latest: true}` has a row (one
/// backward step in the event index).
fn isHostedKey(a: Allocator, h: Hosting, key: []const u8) !bool {
    if (eql(u8, key, h.self)) return false;
    return isHostedRow(try latest(a, try hostedName(a, h.base, key)), key, h.self);
}

fn hosted(a: Allocator, in: Value, arg: Value) !Value {
    const msg = switch (try readMessage(a, arg)) {
        .ok => |m| m,
        .refused => |r| return check.reject(a, r.status, r.code, r.description),
    };
    const h = try hostingOf(a, in);
    const flags = try a.alloc(bool, msg.recipients.len);
    for (msg.recipients, flags) |r, *f| f.* = try isHostedKey(a, h, r);
    return hostedAnswer(a, msg.recipients, flags);
}

/// The check's answer, given whether each recipient is hosted: all of them, else 403
/// ERR_ACCOUNT_REQUIRED naming those that are not (the whole send refused, nothing logged).
pub fn hostedAnswer(a: Allocator, recipients: []const []const u8, flags: []const bool) !Value {
    var missing: std.ArrayList(u8) = .empty;
    for (recipients, flags) |r, ok| if (!ok) {
        if (missing.items.len > 0) try missing.appendSlice(a, ", ");
        try missing.appendSlice(a, try sk.hex(a, r));
    };
    if (missing.items.len == 0) return check.pass(a, .{});
    if (recipients.len == 1) return check.reject(a, 403, "ERR_ACCOUNT_REQUIRED", "No mailbox for that recipient here.");
    return check.reject(a, 403, "ERR_ACCOUNT_REQUIRED", try std.fmt.allocPrint(a, "No mailbox here for: {s}.", .{missing.items}));
}

/// The check of the rows that manage a hosted key's own mailbox (permissions/set, registerDevice,
/// unregisterDevice): the CALLER is hosted here. A key with no mailbox here has nothing to manage.
fn member(a: Allocator, in: Value, arg: Value) !Value {
    const caller = Value.bytesOf(arg.get("caller")) orelse return check.reject(a, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    if (!try isHostedKey(a, try hostingOf(a, in), caller))
        return check.reject(a, 403, "ERR_ACCOUNT_REQUIRED", MEMBER_REFUSED);
    return check.pass(a, .{});
}

pub const MEMBER_REFUSED = "No mailbox for this key here: only a key hosted here manages its permissions and devices.";

/// The send's second check: no recipient blocked the sender or the box (permissions.zig).
fn allowed(a: Allocator, arg: Value) !Value {
    const msg = switch (try readMessage(a, arg)) {
        .ok => |m| m,
        .refused => |r| return check.reject(a, r.status, r.code, r.description),
    };
    return permissions.allowed(a, msg.recipients, msg.box, msg.sender);
}

// ---------------------------------------------------------------- send (a step)

fn atOf(in: Value) i128 {
    return Value.intOf(in.get("at")) orelse 0;
}

fn send(a: Allocator, in: Value, args: Value) !Resp {
    const msg = switch (try readMessage(a, args)) {
        .ok => |m| m,
        .refused => |r| return r.resp(a),
    };
    // The body's block (once) and one fact per recipient: the message is the fact.
    try sk.putBlock(msg.body.cid, msg.body.bytes);
    const ids = try a.alloc([]const u8, msg.recipients.len);
    for (msg.recipients, ids) |r, *id| id.* = try sk.emitEvent(a, try inEmit(a, msg, r, atOf(in), Value.cidOf(args.get("request"))));
    return sentAnswer(a, msg, ids);
}

// ---------------------------------------------------------------- the event index

/// One fact of a box, as the index answers it: its place ({s, i, thread}), its CID, its record.
pub const Placed = struct { place: Value, cid: []const u8, record: Value };

/// The box's state as its latest ack fact gives it: the floor (a place, or null) and `above`.
pub const BoxState = struct { floor: Value = .null, above: []const []const u8 = &.{} };

/// The state an ack fact record carries.
pub fn stateOf(a: Allocator, rec: ?Value) !BoxState {
    const r = rec orelse return .{};
    var above: std.ArrayList([]const u8) = .empty;
    if (r.get("above")) |xs| if (xs == .array) for (xs.array) |x| if (Value.cidOf(x)) |c| try above.append(a, c);
    return .{ .floor = r.get("floor") orelse .null, .above = above.items };
}

/// The latest fact of a name (one backward step in the index), or null.
pub fn latest(a: Allocator, name: []const u8) !?Placed {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(name));
    try q.put("latest", .{ .bool = true });
    const rows = try placedOf(a, try sk.events(a, q.value()));
    return if (rows.len == 0) null else rows[rows.len - 1];
}

/// The last fact of every name a prefix starts (`events {prefix, latest: true}`), oldest first. It
/// reads every fact under the prefix (the kernel reads a prefix whole), so a caller names a prefix
/// that only one key's own requests write under.
pub fn latestUnder(a: Allocator, prefix: []const u8) ![]Placed {
    var q = cbor.MapBuilder.init(a);
    try q.put("prefix", cbor.string(prefix));
    try q.put("latest", .{ .bool = true });
    return placedOf(a, try sk.events(a, q.value()));
}

/// The latest ack fact of a box (one backward step in the index), as its state.
fn latestState(a: Allocator, name: []const u8) !BoxState {
    const p = (try latest(a, name)) orelse return .{};
    return stateOf(a, p.record);
}

/// The box's `in` facts after `floor` (all of them when it is null), oldest first; the first `limit`
/// only when one is given (one forward range of that many keys in the index).
fn inRows(a: Allocator, name: []const u8, floor: Value, limit: ?usize) ![]Placed {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(name));
    if (floor != .null) try q.put("after", floor);
    if (limit) |l| try q.put("limit", cbor.int(l));
    return placedOf(a, try sk.events(a, q.value()));
}

/// The rows of an `events` answer.
pub fn placedOf(a: Allocator, rows: Value) ![]Placed {
    var out: std.ArrayList(Placed) = .empty;
    if (rows == .array) for (rows.array) |r| try out.append(a, .{
        .place = r.get("place") orelse continue,
        .cid = Value.cidOf(r.get("cid")) orelse continue,
        .record = r.get("record") orelse .null,
    });
    return out.items;
}

/// An acknowledgment's effect on one box. `rows`: the box's `in` facts after the previous floor,
/// oldest first; `above0`: the previous ack's `above`; `wanted`: the ids the request names. `acked`:
/// the ids newly acknowledged (empty: nothing to emit); `floor`: the place of the newest message such
/// that it and every message before it are acknowledged (the previous floor when none moves it);
/// `above`: the acknowledged ids after the floor, in place order.
pub const AckState = struct { floor: Value, above: []const []const u8, acked: []const []const u8 };

pub fn ackState(a: Allocator, floor0: Value, rows: []const Placed, above0: []const []const u8, wanted: []const []const u8) !AckState {
    var want = std.StringHashMap(void).init(a);
    for (wanted) |w| try want.put(w, {});
    var done = std.StringHashMap(void).init(a);
    for (above0) |c| try done.put(c, {});
    var acked: std.ArrayList([]const u8) = .empty;
    for (rows) |r| if (want.contains(r.cid) and !done.contains(r.cid)) {
        try done.put(r.cid, {});
        try acked.append(a, r.cid);
    };
    var floor = floor0;
    var i: usize = 0;
    while (i < rows.len and done.contains(rows[i].cid)) : (i += 1) floor = rows[i].place;
    var above: std.ArrayList([]const u8) = .empty;
    for (rows[i..]) |r| if (done.contains(r.cid)) try above.append(a, r.cid);
    return .{ .floor = floor, .above = above.items, .acked = acked.items };
}

/// A box's list: its `in` facts after the floor less `above`, oldest first.
pub fn backlog(a: Allocator, rows: []const Placed, above: []const []const u8) ![]Placed {
    var skip = std.StringHashMap(void).init(a);
    for (above) |c| try skip.put(c, {});
    var out: std.ArrayList(Placed) = .empty;
    for (rows) |r| if (!skip.contains(r.cid)) try out.append(a, r);
    return out.items;
}

fn cidList(a: Allocator, cs: []const []const u8) !Value {
    const xs = try a.alloc(Value, cs.len);
    for (cs, xs) |c, *x| x.* = cbor.cidv(c);
    return .{ .array = xs };
}

/// The `ack` fact an acknowledgment emits for one box (the kernel adds `kind` and `app`).
pub fn ackEmit(a: Allocator, key: []const u8, box: []const u8, st: AckState, at: i128, request: ?[]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try ackName(a, key, box)));
    try m.put("recipient", .{ .bytes = key });
    try m.put("box", cbor.string(box));
    try m.put("floor", st.floor);
    try m.put("above", try cidList(a, st.above));
    try m.put("acked", try cidList(a, st.acked));
    try m.put("at", cbor.int(at));
    try m.put("request", cbor.optCid(request));
    return m.value();
}

/// The box of an `in` fact record of `key`'s (its name `messagebox/in/<key hex>/<segment>`, written by
/// this app), or null. Whether it is one of the box's facts is the index's to say (acknowledge reads it).
pub fn inBoxOf(a: Allocator, rec: Value, key: []const u8) !?[]const u8 {
    if (!eql(u8, Value.str(rec.get("kind")) orelse "", "event")) return null;
    if (!eql(u8, Value.str(rec.get("app")) orelse "", NAME)) return null;
    const name = Value.str(rec.get("event")) orelse return null;
    const prefix = try std.fmt.allocPrint(a, "{s}/in/{s}/", .{ NAME, try sk.hex(a, key) });
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    const box = Value.str(rec.get("box")) orelse return null;
    if (box.len == 0 or !eql(u8, name[prefix.len..], try boxSegment(a, box))) return null;
    return box;
}

// ---------------------------------------------------------------- acknowledge (a step)

fn acknowledge(a: Allocator, in: Value, args: Value) !Resp {
    const rb = try requestBody(a, args);
    const body = rb.v orelse return failure(a, rb.cbor, 400, "ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    const caller = Value.bytesOf(args.get("caller")) orelse return failure(a, rb.cbor, 401, "ERR_AUTH_REQUIRED", "acknowledgeMessage needs an authenticated caller");
    const bad = "Message IDs must be formatted as an array of strings!";
    const ids = body.get("messageIds") orelse return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGE_ID", bad);
    if (ids != .array or ids.array.len == 0) return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGE_ID", bad);

    // Each id looked up: those that are `in` facts of the caller's, grouped by box.
    const Group = struct { box: []const u8, ids: std.ArrayList([]const u8) };
    var groups: std.ArrayList(Group) = .empty;
    var seen = std.StringHashMap(void).init(a);
    for (ids.array) |x| {
        const s = Value.str(x) orelse return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGE_ID", bad);
        const c = cid.parse(a, s) catch continue;
        if ((try seen.getOrPut(c)).found_existing) continue;
        const rec = (try sk.getOpt(a, c)) orelse continue;
        const box = (try inBoxOf(a, rec, caller)) orelse continue;
        const g = for (groups.items) |*g| {
            if (eql(u8, g.box, box)) break g;
        } else blk: {
            try groups.append(a, .{ .box = box, .ids = .empty });
            break :blk &groups.items[groups.items.len - 1];
        };
        try g.ids.append(a, c);
    }
    // In the order of the boxes' name segments (hex of the text: the text's byte order).
    std.mem.sort(Group, groups.items, {}, struct {
        fn lt(_: void, x: Group, y: Group) bool {
            return std.mem.order(u8, x.box, y.box) == .lt;
        }
    }.lt);

    // Per box: the previous state, the facts after its floor, the new state; one ack fact.
    var any = false;
    for (groups.items) |g| {
        const prev = try latestState(a, try ackName(a, caller, g.box));
        const rows = try inRows(a, try inName(a, caller, g.box), prev.floor, null);
        const st = try ackState(a, prev.floor, rows, prev.above, g.ids.items);
        if (st.acked.len == 0) continue;
        _ = try sk.emitEvent(a, try ackEmit(a, caller, g.box, st, atOf(in), Value.cidOf(args.get("request"))));
        any = true;
    }
    if (!any) return failure(a, rb.cbor, 400, "ERR_INVALID_ACKNOWLEDGMENT", "Message not found!");
    return success(a, rb.cbor);
}

// ---------------------------------------------------------------- list (a read: nothing written)

/// The standard server's list limits (its `standard` profile: default and largest page, largest
/// offset, the answer's byte budget; message-box-server config/resources.ts).
pub const LIST_DEFAULT_LIMIT: i128 = 1000;
pub const LIST_MAX_LIMIT: i128 = 1000;
pub const LIST_MAX_OFFSET: i128 = 100_000;
pub const LIST_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_BOX_BYTES = 128;
pub const MAX_MESSAGE_ID_BYTES = 256;

/// ECMAScript WhiteSpace + LineTerminator (what JavaScript's trim() removes).
fn isJsSpace(c: u21) bool {
    return switch (c) {
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        0x2000...0x200a => true,
        else => false,
    };
}

/// The standard's "exact, control-free" text (message-box-server security/messageFields.ts
/// isExactBoundedText): not empty, at most `max` UTF-8 bytes, no white space at either end, no C0/C1
/// control character.
pub fn isExactText(s: []const u8, max: usize) bool {
    if (s.len == 0 or s.len > max) return false;
    const view = std.unicode.Utf8View.init(s) catch return false;
    var it = view.iterator();
    var first = true;
    var last: u21 = 0;
    while (it.nextCodepoint()) |c| {
        if (c <= 0x1f or (c >= 0x7f and c <= 0x9f)) return false;
        if (first and isJsSpace(c)) return false;
        first = false;
        last = c;
    }
    return !isJsSpace(last);
}

/// Whether a JSON value counts as null or blank text (the standard's `value == null || value.trim() === ''`).
fn isBlank(v: ?Value) bool {
    const x = v orelse return true;
    if (x == .null) return true;
    const s = Value.str(x) orelse return false;
    var it = (std.unicode.Utf8View.init(s) catch return false).iterator();
    while (it.nextCodepoint()) |c| if (!isJsSpace(c)) return false;
    return true;
}

/// A request's paging: `limit` (default LIST_DEFAULT_LIMIT), `offset` (or its alias `skip`).
pub const Paging = struct { limit: usize, offset: usize };

/// The listMessages paging fields read as the standard reads them (listMessages.ts parseListPagination),
/// or the refusal.
pub fn pagingOf(body: Value) union(enum) { ok: Paging, refused: struct { code: []const u8, description: []const u8 } } {
    const o = body.get("offset");
    const s = body.get("skip");
    const given = struct {
        fn f(v: ?Value) ?Value {
            const x = v orelse return null;
            return if (x == .null) null else x;
        }
    }.f;
    if (given(o) != null and given(s) != null and !cbor.eql(given(o).?, given(s).?))
        return .{ .refused = .{ .code = "ERR_INVALID_OFFSET", .description = "offset and skip must match when both are provided." } };
    const limit: i128 = if (given(body.get("limit"))) |l| (Value.intOf(l) orelse -1) else LIST_DEFAULT_LIMIT;
    const offset: i128 = if (given(o) orelse given(s)) |x| (Value.intOf(x) orelse -1) else 0;
    if (limit < 1 or limit > LIST_MAX_LIMIT) return .{ .refused = .{ .code = "ERR_INVALID_LIMIT", .description = "limit must be an integer between 1 and 1000." } };
    if (offset < 0 or offset > LIST_MAX_OFFSET) return .{ .refused = .{ .code = "ERR_INVALID_OFFSET", .description = "offset must be an integer between 0 and 100000." } };
    return .{ .ok = .{ .limit = @intCast(limit), .offset = @intCast(offset) } };
}

/// A page of a box's list: the rows after the floor less `above`, from `offset`, at most `limit`.
/// `more`: a listed row remains after them.
pub const Window = struct { rows: []const Placed, more: bool };

pub fn window(a: Allocator, rows: []const Placed, above: []const []const u8, p: Paging) !Window {
    const listed_rows = try backlog(a, rows, above);
    if (p.offset >= listed_rows.len) return .{ .rows = &.{}, .more = false };
    const end = @min(listed_rows.len, p.offset + p.limit);
    return .{ .rows = listed_rows[p.offset..end], .more = end < listed_rows.len };
}

/// How many of the items (their encoded sizes, oldest first) fit the answer's byte budget, counted as
/// the standard counts it (256 to start, each item's encoding plus one); null when the first alone
/// does not fit.
pub fn fit(sizes: []const usize, budget: usize) ?usize {
    var used: usize = 256;
    for (sizes, 0..) |n, i| {
        if (used + n + 1 > budget) return if (i == 0) null else i;
        used += n + 1;
    }
    return sizes.len;
}

/// How many index rows a page needs read: offset + limit + 1 + |above| (at most |above| of them are
/// acknowledged, so the read holds the page and tells whether one more listed row exists).
pub fn readSize(p: Paging, above: usize) usize {
    return p.offset + p.limit + 1 + above;
}

fn list(a: Allocator, arg: Value) !Resp {
    const rb = try requestBody(a, arg);
    const body = rb.v orelse return failure(a, rb.cbor, 400, "ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    // A caller lists only what is addressed to its own key.
    const caller = Value.bytesOf(arg.get("caller")) orelse return failure(a, rb.cbor, 401, "ERR_AUTHENTICATION_REQUIRED", "Authentication required.");
    // The standard's checks, in its order (listMessages.ts:363-398).
    const mb = body.get("messageBox");
    if (isBlank(mb)) return failure(a, rb.cbor, 400, "ERR_MESSAGEBOX_REQUIRED", "Please provide the name of a valid MessageBox!");
    const box = Value.str(mb) orelse return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGEBOX", "MessageBox name must be a string!");
    if (!isExactText(box, MAX_BOX_BYTES)) return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGEBOX", "MessageBox names must be exact, control-free strings of at most 128 bytes.");
    const mid: ?Value = if (body.get("messageId")) |x| (if (x == .null) null else x) else null;
    if (mid) |x| if (!isExactText(Value.str(x) orelse "", MAX_MESSAGE_ID_BYTES))
        return failure(a, rb.cbor, 400, "ERR_INVALID_MESSAGE_ID", "messageId must be an exact bounded control-free string.");
    const p = switch (pagingOf(body)) {
        .ok => |x| x,
        .refused => |r| return failure(a, rb.cbor, 400, r.code, r.description),
    };

    const st = try latestState(a, try ackName(a, caller, box));
    const name = try inName(a, caller, box);
    const rows: []const Placed = if (mid) |x| blk: {
        // One message: its row among the box's rows after the floor (none when it is not a CID).
        const want = cid.parse(a, Value.str(x).?) catch break :blk &.{};
        var one: std.ArrayList(Placed) = .empty;
        for (try inRows(a, name, st.floor, null)) |r| if (eql(u8, r.cid, want)) try one.append(a, r);
        break :blk one.items;
    } else try inRows(a, name, st.floor, readSize(p, st.above.len));
    const w = try window(a, rows, st.above, p);

    var items: std.ArrayList(Value) = .empty;
    var sizes: std.ArrayList(usize) = .empty;
    for (w.rows) |r| {
        const bc = Value.cidOf(r.record.get("body")) orelse continue;
        const sender = Value.bytesOf(r.record.get("sender")) orelse continue;
        const item = try listed(a, rb.cbor, r.cid, r.record, try sk.getBytes(a, bc), sender, Value.intOf(r.record.get("at")) orelse 0);
        try items.append(a, item);
        try sizes.append(a, (if (rb.cbor) try cbor.encode(a, item) else try dagjson.encode(a, item)).len);
        // Past the budget: no need to read further.
        const f = fit(sizes.items, LIST_MAX_BYTES);
        if (f == null or f.? < sizes.items.len) break;
    }
    const n = fit(sizes.items, LIST_MAX_BYTES) orelse
        return failure(a, rb.cbor, 413, "ERR_MESSAGE_RESPONSE_TOO_LARGE", "The oldest message exceeds the configured listing response budget.");
    const more = w.more or n < items.items.len;
    var res = cbor.MapBuilder.init(a);
    try res.put("status", cbor.string("success"));
    try res.put("messages", .{ .array = items.items[0..n] });
    try res.put("limit", cbor.int(p.limit));
    try res.put("offset", cbor.int(p.offset));
    try res.put("nextOffset", cbor.int(p.offset + n));
    try res.put("hasMore", .{ .bool = more });
    return .{ .status = 200, .cbor = rb.cbor, .body = res.value() };
}

/// One listed message, as BRC-33 (JSON) or BRC-231 (dag-cbor) has it.
pub fn listed(a: Allocator, is_cbor: bool, id: []const u8, rec: Value, bytes: []const u8, sender: []const u8, at: i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("messageId", cbor.string(try cid.format(a, id)));
    if (is_cbor) {
        try m.put("body", .{ .bytes = bytes });
        try m.put("sender", .{ .bytes = sender });
        // The message itself: its `in` fact record (the id is that record's CID).
        try m.put("message", rec);
    } else {
        // {message: <the body as DAG-JSON>}, as text: the stock client unwraps `message`.
        var w = cbor.MapBuilder.init(a);
        try w.put("message", try cbor.decode(a, bytes));
        try m.put("body", cbor.string(try dagjson.encode(a, w.value())));
        try m.put("sender", cbor.string(try sk.hex(a, sender)));
        const t = try isoTime(a, at);
        try m.put("createdAt", cbor.string(t));
        try m.put("updatedAt", cbor.string(t));
    }
    return m.value();
}

pub fn isoTime(a: Allocator, ms: i128) ![]const u8 {
    const secs: u64 = @intCast(@max(0, @divFloor(ms, 1000)));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const day = es.getEpochDay().calculateYearDay();
    const md = day.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.allocPrint(a, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{ day.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(), @as(u64, @intCast(@mod(ms, 1000))) });
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const alice_hex = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
const bob_hex = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const self_hex = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// A request's fields as a step's args, a check's or a read's arg has them.
fn testArg(a: Allocator, ct: ?[]const u8, body: []const u8, caller: ?[]const u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    if (ct) |c| try hs.put("content-type", cbor.string(c));
    var m = cbor.MapBuilder.init(a);
    try m.put("headers", hs.value());
    try m.put("body", .{ .bytes = body });
    if (caller) |c| try m.put("caller", .{ .bytes = c });
    return m.value();
}

fn kv(a: Allocator, entries: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, entries) };
}

test "names: the box as the hex of its UTF-8, one segment whatever the text" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("696e626f78", try boxSegment(a, "inbox"));
    try testing.expectEqualStrings("626f782074776f", try boxSegment(a, "box two"));
    try testing.expectEqualStrings("612f62", try boxSegment(a, "a/b"));
    try testing.expectEqualStrings("c3a9", try boxSegment(a, "\u{e9}"));
    const k = sk.unhex(a, alice_hex).?;
    try testing.expectEqualStrings("messagebox/in/" ++ alice_hex ++ "/696e626f78", try inName(a, k, "inbox"));
    try testing.expectEqualStrings("messagebox/ack/" ++ alice_hex ++ "/626f782074776f", try ackName(a, k, "box two"));
}

test "route: each function only the way the kernel runs it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const step = struct {
        fn of(al: Allocator, f: []const u8) !Value {
            return kv(al, &.{ .{ .key = "kind", .value = cbor.string("step") }, .{ .key = "args", .value = try kv(al, &.{.{ .key = "fn", .value = cbor.string(f) }}) } });
        }
    }.of;
    const call = struct {
        fn of(al: Allocator, f: []const u8, mode: ?[]const u8) !Value {
            var m = cbor.MapBuilder.init(al);
            try m.put("kind", cbor.string("call"));
            try m.put("fn", cbor.string(f));
            if (mode) |x| try m.put(x, .{ .bool = true });
            return m.value();
        }
    }.of;
    try testing.expectEqual(Fn.send, route(try step(a, "send")).?);
    try testing.expectEqual(Fn.acknowledge, route(try step(a, "acknowledge")).?);
    try testing.expectEqual(Fn.hosted, route(try call(a, "hosted", "check")).?);
    try testing.expectEqual(Fn.list, route(try call(a, "list", "read")).?);
    try testing.expectEqual(Fn.setPermission, route(try step(a, "setPermission")).?);
    try testing.expectEqual(Fn.allowed, route(try call(a, "allowed", "check")).?);
    try testing.expectEqual(Fn.member, route(try call(a, "member", "check")).?);
    try testing.expectEqual(Fn.getPermission, route(try call(a, "getPermission", "read")).?);
    try testing.expectEqual(Fn.listPermissions, route(try call(a, "listPermissions", "read")).?);
    try testing.expectEqual(Fn.quote, route(try call(a, "quote", "read")).?);
    try testing.expectEqual(Fn.registerDevice, route(try step(a, "registerDevice")).?);
    try testing.expectEqual(Fn.unregisterDevice, route(try step(a, "unregisterDevice")).?);
    try testing.expectEqual(Fn.devices, route(try call(a, "devices", "read")).?);
    try testing.expect(route(try step(a, "devices")) == null);
    try testing.expect(route(try call(a, "registerDevice", "read")) == null);
    try testing.expect(route(try step(a, "quote")) == null);
    try testing.expect(route(try call(a, "setPermission", "read")) == null);
    try testing.expect(route(try call(a, "member", "read")) == null);
    try testing.expect(route(try call(a, "quote", "check")) == null);
    try testing.expect(route(try step(a, "list")) == null);
    try testing.expect(route(try step(a, "hosted")) == null);
    try testing.expect(route(try call(a, "hosted", null)) == null);
    try testing.expect(route(try call(a, "list", "check")) == null);
    try testing.expect(route(try call(a, "send", "read")) == null);
    try testing.expect(route(try kv(a, &.{.{ .key = "kind", .value = cbor.string("other") }})) == null);
}

test "requestBody: the content type from the headers, parameters and case aside" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try cbor.encode(a, try kv(a, &.{.{ .key = "messageBox", .value = cbor.string("x") }}));
    try testing.expect((try requestBody(a, try testArg(a, "application/cbor; x=y", c, null))).cbor);
    try testing.expect((try requestBody(a, try testArg(a, "Application/CBOR", c, null))).cbor);
    const j = try requestBody(a, try testArg(a, null, "{\"messageBox\":\"x\"}", null));
    try testing.expect(!j.cbor);
    try testing.expectEqualStrings("x", Value.str(j.v.?.get("messageBox")).?);
    try testing.expectEqual(@as(usize, 0), (try requestBody(a, try testArg(a, "application/json", "", null))).v.?.map.len);
}

test "hosted: the base from the config, the fact's name, one row means hosted, never this instance's own" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const alice = sk.unhex(a, alice_hex).?;
    const self = sk.unhex(a, self_hex).?;
    try testing.expectEqualStrings("onboard/key", hostedBase(try dagjson.decode(a, "{\"kind\":\"app\"}")));
    try testing.expectEqualStrings("x/keys", hostedBase(try dagjson.decode(a, "{\"config\":{\"messagebox\":{\"hosted\":\"x/keys\"}}}")));
    try testing.expectEqualStrings("onboard/key", hostedBase(try dagjson.decode(a, "{\"config\":{\"messagebox\":{\"hosted\":\"\"}}}")));
    // The old head config is not read.
    try testing.expectEqualStrings("onboard/key", hostedBase(try dagjson.decode(a, "{\"config\":{\"messagebox\":{\"index\":\"onboard/index\"}}}")));
    try testing.expectEqualStrings("onboard/key/" ++ alice_hex, try hostedName(a, DEFAULT_HOSTED, alice));
    const row = Placed{ .place = .null, .cid = try cbor.cidOfValue(a, cbor.string("a key fact")), .record = .null };
    try testing.expect(isHostedRow(row, alice, self));
    try testing.expect(!isHostedRow(null, alice, self));
    try testing.expect(!isHostedRow(row, self, self));
}

test "send: a JSON message read; its in fact; its answer echoes the client's messageId" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bob = sk.unhex(a, bob_hex).?;
    const body = "{\"message\":{\"recipient\":\"" ++ alice_hex ++ "\",\"messageBox\":\" inbox \",\"body\":\"{\\\"text\\\":\\\"hi\\\"}\",\"messageId\":\"m1\"}}";
    const arg = try testArg(a, "application/json", body, bob);
    const msg = (try readMessage(a, arg)).ok;
    try testing.expectEqualStrings("inbox", msg.box);
    try testing.expectEqual(@as(usize, 1), msg.recipients.len);
    try testing.expectEqualSlices(u8, sk.unhex(a, alice_hex).?, msg.recipients[0]);
    try testing.expectEqualSlices(u8, bob, msg.sender);
    try testing.expect(msg.json and !msg.cbor);
    try testing.expectEqualStrings("hi", Value.str((try cbor.decode(a, msg.body.bytes)).get("text")).?);

    const req = try cbor.cidOfValue(a, cbor.string("the request"));
    const f = try inEmit(a, msg, msg.recipients[0], 1_790_000_000_250, req);
    try testing.expectEqualStrings("messagebox/in/" ++ alice_hex ++ "/696e626f78", Value.str(f.get("event")).?);
    try testing.expectEqualSlices(u8, msg.recipients[0], Value.bytesOf(f.get("recipient")).?);
    try testing.expectEqualStrings("inbox", Value.str(f.get("box")).?);
    try testing.expectEqualSlices(u8, bob, Value.bytesOf(f.get("sender")).?);
    try testing.expectEqualSlices(u8, msg.body.cid, Value.cidOf(f.get("body")).?);
    try testing.expect(f.get("json").?.bool);
    try testing.expectEqual(@as(i128, 1_790_000_000_250), Value.intOf(f.get("at")).?);
    try testing.expectEqualSlices(u8, req, Value.cidOf(f.get("request")).?);
    for ([_][]const u8{ "kind", "app", "nonce", "subject" }) |k| try testing.expect(f.get(k) == null);

    const id = try cbor.cidOfValue(a, f);
    const r = try (try sentAnswer(a, msg, &.{id})).value(a);
    try testing.expectEqual(@as(i128, 200), Value.intOf(r.get("status")).?);
    try testing.expectEqualStrings("application/json", Value.str(r.get("type")).?);
    const j = try dagjson.decode(a, Value.bytesOf(r.get("body")).?);
    try testing.expectEqualStrings("m1", Value.str(j.get("results").?.array[0].get("messageId")).?);
    try testing.expectEqualStrings(alice_hex, Value.str(j.get("results").?.array[0].get("recipient")).?);
    try testing.expectEqualStrings(try cid.format(a, id), Value.str(j.get("id")).?);
    try testing.expectEqualStrings("Your message has been sent to 1 recipient(s).", Value.str(j.get("message")).?);
    // No messageId sent: the id stands in for it.
    const plain = "{\"message\":{\"recipient\":\"" ++ alice_hex ++ "\",\"messageBox\":\"inbox\",\"body\":\"x\"}}";
    const arg2 = try testArg(a, "application/json", plain, bob);
    const j2 = try dagjson.decode(a, Value.bytesOf((try (try sentAnswer(a, (try readMessage(a, arg2)).ok, &.{id})).value(a)).get("body")).?);
    try testing.expect(j2.get("ids") == null);
    try testing.expectEqualStrings(try cid.format(a, id), Value.str(j2.get("results").?.array[0].get("messageId")).?);
}

test "send: refusals — a signed message, a missing sender, a bad box, a bad recipient, no message, a non-canonical CBOR body" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bob = sk.unhex(a, bob_hex).?;
    const R = struct {
        fn of(al: Allocator, ct: []const u8, b: []const u8, c: ?[]const u8) !Refusal {
            return (try readMessage(al, try testArg(al, ct, b, c))).refused;
        }
    };
    const signed = "{\"message\":{\"recipient\":\"" ++ alice_hex ++ "\",\"messageBox\":\"inbox\",\"body\":\"x\",\"signature\":\"00\"}}";
    try testing.expectEqualStrings("ERR_SIGNED_MESSAGE", (try R.of(a, "application/json", signed, bob)).code);
    const ok = "{\"message\":{\"recipient\":\"" ++ alice_hex ++ "\",\"messageBox\":\"inbox\",\"body\":\"x\"}}";
    try testing.expectEqual(@as(u16, 401), (try R.of(a, "application/json", ok, null)).status);
    const colon = "{\"message\":{\"recipient\":\"" ++ alice_hex ++ "\",\"messageBox\":\":ack\",\"body\":\"x\"}}";
    try testing.expectEqualStrings("ERR_INVALID_MESSAGEBOX", (try R.of(a, "application/json", colon, bob)).code);
    const badkey = "{\"message\":{\"recipient\":\"04ab\",\"messageBox\":\"inbox\",\"body\":\"x\"}}";
    try testing.expectEqualStrings("ERR_INVALID_RECIPIENT_KEY", (try R.of(a, "application/json", badkey, bob)).code);
    try testing.expectEqualStrings("ERR_MESSAGE_REQUIRED", (try R.of(a, "application/json", "{}", bob)).code);
    try testing.expectEqualStrings("ERR_BAD_BODY", (try R.of(a, "application/json", "{", bob)).code);
    // A CBOR body whose bytes are not canonical dag-cbor (a map with its keys out of order).
    var mm = cbor.MapBuilder.init(a);
    try mm.put("recipient", .{ .bytes = sk.unhex(a, alice_hex).? });
    try mm.put("messageBox", cbor.string("chat"));
    try mm.put("body", .{ .bytes = &[_]u8{ 0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02 } });
    const nc = try cbor.encode(a, try kv(a, &.{.{ .key = "message", .value = mm.value() }}));
    const r = try R.of(a, "application/cbor", nc, bob);
    try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BODY", r.code);
    try testing.expect(r.cbor);
    try testing.expect((try r.resp(a)).cbor);
}

test "send: a BRC-231 message — the body's bytes kept; a nonce kept as today; the answer's messageId is the id" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inner = try cbor.encode(a, try kv(a, &.{.{ .key = "amount", .value = cbor.int(1) }}));
    var mm = cbor.MapBuilder.init(a);
    try mm.put("recipient", .{ .bytes = sk.unhex(a, alice_hex).? });
    try mm.put("messageBox", cbor.string("transaction-delivery"));
    try mm.put("body", .{ .bytes = inner });
    const arg = try testArg(a, "application/cbor", try cbor.encode(a, try kv(a, &.{.{ .key = "message", .value = mm.value() }})), sk.unhex(a, bob_hex).?);
    const msg = (try readMessage(a, arg)).ok;
    try testing.expect(msg.cbor and !msg.json);
    try testing.expectEqualSlices(u8, inner, msg.body.bytes);
    const f = try inEmit(a, msg, msg.recipients[0], 0, null);
    try testing.expect(f.get("json") == null and f.get("nonce") == null);
    const id = try cbor.cidOfValue(a, f);
    const r = try (try sentAnswer(a, msg, &.{id})).value(a);
    try testing.expectEqualStrings("application/cbor", Value.str(r.get("type")).?);
    const b = try cbor.decode(a, Value.bytesOf(r.get("body")).?);
    try testing.expectEqualStrings(try cid.format(a, id), Value.str(b.get("messageId")).?);
    try testing.expectEqualStrings(try cid.format(a, id), Value.str(b.get("id")).?);

    try mm.put("nonce", .{ .bytes = &[_]u8{ 1, 2, 3 } });
    const arg2 = try testArg(a, "application/cbor", try cbor.encode(a, try kv(a, &.{.{ .key = "message", .value = mm.value() }})), sk.unhex(a, bob_hex).?);
    const m2 = (try readMessage(a, arg2)).ok;
    const f2 = try inEmit(a, m2, m2.recipients[0], 0, null);
    try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, Value.bytesOf(f2.get("nonce")).?);
    try testing.expect(f2.get("json") == null);
}

/// Five facts m0…m4 of one box at places s = 10…14.
fn testRows(a: Allocator) ![5]Placed {
    var rows: [5]Placed = undefined;
    const thread = try cbor.cidOfValue(a, cbor.string("thread"));
    for (&rows, 0..) |*r, i| {
        r.* = .{
            .place = try kv(a, &.{ .{ .key = "s", .value = cbor.int(10 + i) }, .{ .key = "i", .value = cbor.int(0) }, .{ .key = "thread", .value = cbor.cidv(thread) } }),
            .cid = try cbor.cidOfValue(a, cbor.int(i)),
            .record = .null,
        };
    }
    return rows;
}

fn placeS(p: Value) ?i128 {
    return if (p == .null) null else Value.intOf(p.get("s"));
}

test "ackState: the floor is the newest message such that it and every one before it are acknowledged" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try testRows(a);
    const m = [_][]const u8{ rows[0].cid, rows[1].cid, rows[2].cid, rows[3].cid, rows[4].cid };

    // The oldest: the floor moves onto it.
    const s1 = try ackState(a, .null, &rows, &.{}, &.{m[0]});
    try testing.expectEqual(@as(?i128, 10), placeS(s1.floor));
    try testing.expectEqual(@as(usize, 0), s1.above.len);
    try testing.expectEqual(@as(usize, 1), s1.acked.len);

    // One in the middle: the floor stays, it goes above.
    const s2 = try ackState(a, .null, &rows, &.{}, &.{m[2]});
    try testing.expect(s2.floor == .null);
    try testing.expectEqual(@as(usize, 1), s2.above.len);
    try testing.expectEqualSlices(u8, m[2], s2.above[0]);

    // Then the two below it: the floor jumps past the one above.
    const s3 = try ackState(a, s2.floor, &rows, s2.above, &.{ m[1], m[0] });
    try testing.expectEqual(@as(?i128, 12), placeS(s3.floor));
    try testing.expectEqual(@as(usize, 0), s3.above.len);
    try testing.expectEqual(@as(usize, 2), s3.acked.len);
    try testing.expectEqualSlices(u8, m[0], s3.acked[0]); // place order, not the request's

    // All of them: the floor is the newest.
    try testing.expectEqual(@as(?i128, 14), placeS((try ackState(a, .null, &rows, &.{}, &m)).floor));

    // An id not among the rows, one already above, one named twice: nothing new, or once.
    const other = try cbor.cidOfValue(a, cbor.string("not here"));
    const s4 = try ackState(a, s2.floor, &rows, s2.above, &.{ other, m[2] });
    try testing.expectEqual(@as(usize, 0), s4.acked.len);
    try testing.expect(s4.floor == .null);
    try testing.expectEqual(@as(usize, 1), s4.above.len);
    try testing.expectEqual(@as(usize, 1), (try ackState(a, .null, &rows, &.{}, &.{ m[3], m[3] })).acked.len);

    // Read after a floor: the rows after it only; the floor carried when nothing moves.
    const after = rows[3..];
    const s5 = try ackState(a, rows[2].place, after, &.{}, &.{m[4]});
    try testing.expectEqual(@as(?i128, 12), placeS(s5.floor));
    try testing.expectEqualSlices(u8, m[4], s5.above[0]);
}

test "backlog: the rows less above, in order" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try testRows(a);
    const b = try backlog(a, &rows, &.{ rows[1].cid, rows[3].cid });
    try testing.expectEqual(@as(usize, 3), b.len);
    try testing.expectEqualSlices(u8, rows[0].cid, b[0].cid);
    try testing.expectEqualSlices(u8, rows[2].cid, b[1].cid);
    try testing.expectEqualSlices(u8, rows[4].cid, b[2].cid);
}

test "the ack fact: its name, its state, read back as the next acknowledgment and the list read it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try testRows(a);
    const k = sk.unhex(a, alice_hex).?;
    const st = try ackState(a, .null, &rows, &.{}, &.{ rows[0].cid, rows[2].cid });
    const f = try ackEmit(a, k, "box two", st, 7, null);
    try testing.expectEqualStrings("messagebox/ack/" ++ alice_hex ++ "/626f782074776f", Value.str(f.get("event")).?);
    try testing.expectEqualStrings("box two", Value.str(f.get("box")).?);
    try testing.expectEqualSlices(u8, k, Value.bytesOf(f.get("recipient")).?);
    try testing.expectEqual(@as(usize, 2), f.get("acked").?.array.len);
    // Through dag-cbor, as the index hands the record back.
    const back = try stateOf(a, try cbor.decode(a, try cbor.encode(a, f)));
    try testing.expectEqual(@as(?i128, 10), placeS(back.floor));
    try testing.expectEqual(@as(usize, 1), back.above.len);
    try testing.expectEqualSlices(u8, rows[2].cid, back.above[0]);
    // No ack yet: no floor, nothing above. A null floor survives the round trip.
    const none = try stateOf(a, null);
    try testing.expect(none.floor == .null and none.above.len == 0);
    const nf = try ackEmit(a, k, "x", .{ .floor = .null, .above = &.{rows[1].cid}, .acked = &.{rows[1].cid} }, 0, null);
    try testing.expect((try stateOf(a, try cbor.decode(a, try cbor.encode(a, nf)))).floor == .null);
}

test "inBoxOf: an in fact of the key's, by its record and name; anything else is not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, alice_hex).?;
    const rec = struct {
        fn of(al: Allocator, kind: []const u8, ap: []const u8, name: []const u8, box: []const u8) !Value {
            return kv(al, &.{ .{ .key = "kind", .value = cbor.string(kind) }, .{ .key = "app", .value = cbor.string(ap) }, .{ .key = "event", .value = cbor.string(name) }, .{ .key = "box", .value = cbor.string(box) } });
        }
    }.of;
    const name = try inName(a, k, "box two");
    try testing.expectEqualStrings("box two", (try inBoxOf(a, try rec(a, "event", "messagebox", name, "box two"), k)).?);
    try testing.expect((try inBoxOf(a, try rec(a, "event", "messagebox", name, "inbox"), k)) == null);
    try testing.expect((try inBoxOf(a, try rec(a, "event", "other", name, "box two"), k)) == null);
    try testing.expect((try inBoxOf(a, try rec(a, "mail", "messagebox", name, "box two"), k)) == null);
    try testing.expect((try inBoxOf(a, try rec(a, "event", "messagebox", try inName(a, sk.unhex(a, bob_hex).?, "box two"), "box two"), k)) == null);
    try testing.expect((try inBoxOf(a, try rec(a, "event", "messagebox", try ackName(a, k, "box two"), "box two"), k)) == null);
}

test "listed: a JSON item and a CBOR item, as each client reads them" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try cbor.cidOfValue(a, cbor.string("x"));
    const bytes = try cbor.encode(a, cbor.string("hi"));
    const j = try listed(a, false, c, .null, bytes, sk.unhex(a, bob_hex).?, 1_790_000_000_250);
    try testing.expectEqualStrings("{\"message\":\"hi\"}", Value.str(j.get("body")).?);
    try testing.expectEqualStrings("2026-09-21T14:13:20.250Z", Value.str(j.get("createdAt")).?);
    try testing.expectEqualStrings(bob_hex, Value.str(j.get("sender")).?);
    const rec = try kv(a, &.{.{ .key = "box", .value = cbor.string("inbox") }});
    const cb = try listed(a, true, c, rec, bytes, sk.unhex(a, bob_hex).?, 0);
    try testing.expectEqualSlices(u8, bytes, Value.bytesOf(cb.get("body")).?);
    try testing.expectEqualStrings("inbox", Value.str(cb.get("message").?.get("box")).?);
    try testing.expectEqualStrings(try cid.format(a, c), Value.str(cb.get("messageId")).?);
}

test "send: a batch — recipients and their messageIds, each refusal of the standard, the answers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bob = sk.unhex(a, bob_hex).?;
    const two = "[\"" ++ alice_hex ++ "\",\"" ++ self_hex ++ "\"]";
    const body = "{\"message\":{\"recipients\":" ++ two ++ ",\"messageBox\":\"news\",\"body\":\"hello\",\"messageId\":[\"m1\",\"m2\"]}}";
    const arg = try testArg(a, "application/json", body, bob);
    const msg = (try readMessage(a, arg)).ok;
    try testing.expectEqual(@as(usize, 2), msg.recipients.len);
    try testing.expectEqualSlices(u8, sk.unhex(a, self_hex).?, msg.recipients[1]);
    // One in fact per recipient, each its own name; the same body block.
    const f0 = try inEmit(a, msg, msg.recipients[0], 1, null);
    const f1 = try inEmit(a, msg, msg.recipients[1], 1, null);
    try testing.expectEqualStrings("messagebox/in/" ++ self_hex ++ "/6e657773", Value.str(f1.get("event")).?);
    try testing.expectEqualSlices(u8, Value.cidOf(f0.get("body")).?, Value.cidOf(f1.get("body")).?);
    const ids = [_][]const u8{ try cbor.cidOfValue(a, f0), try cbor.cidOfValue(a, f1) };
    const j = try dagjson.decode(a, Value.bytesOf((try (try sentAnswer(a, msg, &ids)).value(a)).get("body")).?);
    try testing.expectEqualStrings("Your message has been sent to 2 recipient(s).", Value.str(j.get("message")).?);
    const rs = j.get("results").?.array;
    try testing.expectEqual(@as(usize, 2), rs.len);
    try testing.expectEqualStrings(self_hex, Value.str(rs[1].get("recipient")).?);
    try testing.expectEqualStrings("m2", Value.str(rs[1].get("messageId")).?);
    try testing.expectEqualStrings(try cid.format(a, ids[1]), Value.str(j.get("ids").?.array[1]).?);
    // `recipient` as a list takes the same path; no messageIds: the ids stand in.
    const plain = "{\"message\":{\"recipient\":" ++ two ++ ",\"messageBox\":\"news\",\"body\":\"hello\"}}";
    const pm = (try readMessage(a, try testArg(a, "application/json", plain, bob))).ok;
    const jp = try dagjson.decode(a, Value.bytesOf((try (try sentAnswer(a, pm, &ids)).value(a)).get("body")).?);
    try testing.expectEqualStrings(try cid.format(a, ids[0]), Value.str(jp.get("results").?.array[0].get("messageId")).?);
    // A BRC-231 batch: a result per recipient, the key as bytes.
    var mm = cbor.MapBuilder.init(a);
    const keys = [_]Value{ .{ .bytes = sk.unhex(a, alice_hex).? }, .{ .bytes = sk.unhex(a, self_hex).? } };
    try mm.put("recipients", .{ .array = &keys });
    try mm.put("messageBox", cbor.string("news"));
    try mm.put("body", .{ .bytes = try cbor.encode(a, cbor.int(1)) });
    const cm = (try readMessage(a, try testArg(a, "application/cbor", try cbor.encode(a, try kv(a, &.{.{ .key = "message", .value = mm.value() }})), bob))).ok;
    const cb = try cbor.decode(a, Value.bytesOf((try (try sentAnswer(a, cm, &ids)).value(a)).get("body")).?);
    try testing.expect(cb.get("message") == null and cb.get("messageId") == null);
    try testing.expectEqualSlices(u8, sk.unhex(a, self_hex).?, Value.bytesOf(cb.get("results").?.array[1].get("recipient")).?);
    try testing.expectEqualStrings(try cid.format(a, ids[1]), Value.str(cb.get("results").?.array[1].get("messageId")).?);

    const R = struct {
        fn code(al: Allocator, b: []const u8) ![]const u8 {
            return (try readMessage(al, try testArg(al, "application/json", b, sk.unhex(al, bob_hex).?))).refused.code;
        }
    };
    try testing.expectEqualStrings("ERR_RECIPIENT_REQUIRED", try R.code(a, "{\"message\":{\"messageBox\":\"news\",\"body\":\"x\"}}"));
    try testing.expectEqualStrings("ERR_TOO_MANY_RECIPIENTS", try R.code(a, "{\"message\":{\"recipients\":[],\"messageBox\":\"news\",\"body\":\"x\"}}"));
    var many: std.ArrayList(u8) = .empty;
    try many.appendSlice(a, "{\"message\":{\"messageBox\":\"news\",\"body\":\"x\",\"recipients\":[");
    for (0..101) |i| {
        if (i > 0) try many.append(a, ',');
        try many.appendSlice(a, "\"" ++ alice_hex ++ "\"");
    }
    try many.appendSlice(a, "]}}");
    try testing.expectEqualStrings("ERR_TOO_MANY_RECIPIENTS", try R.code(a, many.items));
    try testing.expectEqualStrings("ERR_INVALID_RECIPIENT_KEY", try R.code(a, "{\"message\":{\"recipients\":[\"" ++ alice_hex ++ "\",7],\"messageBox\":\"news\",\"body\":\"x\"}}"));
    try testing.expectEqualStrings("ERR_DUPLICATE_RECIPIENT", try R.code(a, "{\"message\":{\"recipients\":[\"" ++ alice_hex ++ "\",\"" ++ alice_hex ++ "\"],\"messageBox\":\"news\",\"body\":\"x\"}}"));
    const mism = (try readMessage(a, try testArg(a, "application/json", "{\"message\":{\"recipients\":" ++ two ++ ",\"messageBox\":\"news\",\"body\":\"x\",\"messageId\":\"m1\"}}", bob))).refused;
    try testing.expectEqualStrings("ERR_MESSAGEID_COUNT_MISMATCH", mism.code);
    try testing.expectEqualStrings("Provided 1 messageId for 2 recipients. Provide one messageId per recipient (same order).", mism.description);
    try testing.expectEqualStrings("ERR_MESSAGEID_COUNT_MISMATCH", try R.code(a, "{\"message\":{\"recipients\":" ++ two ++ ",\"messageBox\":\"news\",\"body\":\"x\",\"messageId\":[\"a\",\"b\",\"c\"]}}"));
    try testing.expectEqualStrings("ERR_INVALID_MESSAGEID", try R.code(a, "{\"message\":{\"recipients\":" ++ two ++ ",\"messageBox\":\"news\",\"body\":\"x\",\"messageId\":[\"a\",\" b\"]}}"));
}

test "hostedAnswer: every recipient hosted, else the whole send refused naming those that are not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const alice = sk.unhex(a, alice_hex).?;
    const bob = sk.unhex(a, bob_hex).?;
    const self = sk.unhex(a, self_hex).?;
    try testing.expect((try hostedAnswer(a, &.{alice}, &.{true})).get("pass") != null);
    const one = (try hostedAnswer(a, &.{bob}, &.{false})).get("reject").?;
    try testing.expectEqualStrings("ERR_ACCOUNT_REQUIRED", Value.str(one.get("code")).?);
    try testing.expectEqualStrings("No mailbox for that recipient here.", Value.str(one.get("reason")).?);
    const some = (try hostedAnswer(a, &.{ alice, bob, self }, &.{ true, false, false })).get("reject").?;
    try testing.expectEqual(@as(i128, 403), Value.intOf(some.get("status")).?);
    try testing.expectEqualStrings("No mailbox here for: " ++ bob_hex ++ ", " ++ self_hex ++ ".", Value.str(some.get("reason")).?);
}

test "isExactText: the standard's exact, control-free, bounded text" {
    try testing.expect(isExactText("inbox", 128));
    try testing.expect(isExactText("box two", 128));
    try testing.expect(isExactText("\u{e9}t\u{e9}", 128));
    try testing.expect(!isExactText("", 128));
    try testing.expect(!isExactText(" inbox", 128));
    try testing.expect(!isExactText("inbox\t", 128));
    try testing.expect(!isExactText("in\x01box", 128));
    try testing.expect(!isExactText("in\u{85}box", 128)); // a C1 control
    try testing.expect(!isExactText("inbox\u{a0}", 128)); // JS trim() removes U+00A0
    try testing.expect(!isExactText("\xff", 128));
    try testing.expect(isExactText("a" ** 128, 128));
    try testing.expect(!isExactText("a" ** 129, 128));
}

test "pagingOf: the defaults, the alias, the bounds, as the standard" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const P = struct {
        fn of(al: Allocator, json: []const u8) !@TypeOf(pagingOf(.null)) {
            return pagingOf((try requestBody(al, try testArg(al, "application/json", json, null))).v.?);
        }
    };
    const d = (try P.of(a, "{\"messageBox\":\"x\"}")).ok;
    try testing.expectEqual(@as(usize, 1000), d.limit);
    try testing.expectEqual(@as(usize, 0), d.offset);
    try testing.expectEqual(@as(usize, 5), (try P.of(a, "{\"skip\":5,\"limit\":2}")).ok.offset);
    try testing.expectEqual(@as(usize, 5), (try P.of(a, "{\"offset\":5,\"skip\":5}")).ok.offset);
    try testing.expectEqualStrings("ERR_INVALID_OFFSET", (try P.of(a, "{\"offset\":5,\"skip\":4}")).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", (try P.of(a, "{\"limit\":0}")).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", (try P.of(a, "{\"limit\":1001}")).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_LIMIT", (try P.of(a, "{\"limit\":2.5}")).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_OFFSET", (try P.of(a, "{\"offset\":100001}")).refused.code);
    try testing.expectEqualStrings("ERR_INVALID_OFFSET", (try P.of(a, "{\"offset\":-1}")).refused.code);
    try testing.expectEqual(@as(usize, 100000), (try P.of(a, "{\"offset\":100000,\"limit\":1000}")).ok.offset);
}

test "window: the listed rows from the offset, at most the limit, and whether more remain" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try testRows(a); // m0…m4
    const above = [_][]const u8{ rows[1].cid, rows[3].cid }; // listed: m0, m2, m4
    const w0 = try window(a, &rows, &above, .{ .limit = 2, .offset = 0 });
    try testing.expectEqual(@as(usize, 2), w0.rows.len);
    try testing.expectEqualSlices(u8, rows[0].cid, w0.rows[0].cid);
    try testing.expectEqualSlices(u8, rows[2].cid, w0.rows[1].cid);
    try testing.expect(w0.more);
    const w1 = try window(a, &rows, &above, .{ .limit = 2, .offset = 2 });
    try testing.expectEqual(@as(usize, 1), w1.rows.len);
    try testing.expectEqualSlices(u8, rows[4].cid, w1.rows[0].cid);
    try testing.expect(!w1.more);
    const w2 = try window(a, &rows, &above, .{ .limit = 2, .offset = 3 });
    try testing.expectEqual(@as(usize, 0), w2.rows.len);
    try testing.expect(!w2.more);
    try testing.expect(!(try window(a, &rows, &above, .{ .limit = 3, .offset = 0 })).more);
    // The read a page needs: enough rows for the page and one more, past every acknowledged one.
    try testing.expectEqual(@as(usize, 2 + 2 + 1 + 2), readSize(.{ .limit = 2, .offset = 2 }, above.len));
    const short = try window(a, rows[0..readSize(.{ .limit = 1, .offset = 0 }, above.len)], &above, .{ .limit = 1, .offset = 0 });
    try testing.expect(short.more);
}

test "fit: the byte budget counted as the standard counts it" {
    try testing.expectEqual(@as(?usize, 3), fit(&.{ 10, 10, 10 }, 1000));
    try testing.expectEqual(@as(?usize, 1), fit(&.{ 500, 500 }, 256 + 501 + 100));
    try testing.expectEqual(@as(?usize, null), fit(&.{2000}, 1000));
    try testing.expectEqual(@as(?usize, 0), fit(&.{}, 1000));
}

test "the manifest: the rows, nothing the kernel does not take" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try dagjson.decode(a, @import("app_json").text);
    const fields = [_][]const u8{ "kind", "name", "version", "programs", "roles", "routes", "config", "provides", "requires", "calls", "services", "description" };
    for (m.map) |e| {
        const known = for (fields) |f| {
            if (eql(u8, f, e.key)) break true;
        } else false;
        try testing.expect(known);
    }
    try testing.expectEqualStrings("messagebox", Value.str(m.get("name")).?);
    try testing.expectEqualStrings("bin/messagebox.wasm", Value.str(m.get("programs").?.get("messagebox")).?);
    try testing.expectEqualStrings(DEFAULT_HOSTED, hostedBase(m));
    try testing.expect(m.get("config").?.get(NAME).?.get("index") == null);
    const rows = m.get("routes").?.array;
    // kind, path, role, handler, checks (joined by a space).
    const want = [_][5][]const u8{
        .{ "request", "/messagebox/sendMessage", "user", "messagebox.send", "messagebox.hosted messagebox.allowed" },
        .{ "request", "/messagebox/acknowledgeMessage", "user", "messagebox.acknowledge", "" },
        .{ "read", "/messagebox/listMessages", "user", "messagebox.list", "" },
        .{ "request", "/messagebox/permissions/set", "user", "messagebox.setPermission", "messagebox.member" },
        .{ "read", "/messagebox/permissions/get", "user", "messagebox.getPermission", "" },
        .{ "read", "/messagebox/permissions/list", "user", "messagebox.listPermissions", "" },
        .{ "read", "/messagebox/permissions/quote", "user", "messagebox.quote", "" },
        .{ "request", "/messagebox/registerDevice", "user", "messagebox.registerDevice", "messagebox.member" },
        .{ "request", "/messagebox/unregisterDevice", "user", "messagebox.unregisterDevice", "messagebox.member" },
        .{ "read", "/messagebox/devices", "user", "messagebox.devices", "" },
    };
    try testing.expectEqual(want.len, rows.len);
    for (rows, want) |r, w| {
        try testing.expectEqualStrings(w[0], Value.str(r.get("kind")).?);
        try testing.expectEqualStrings(w[1], Value.str(r.get("path")).?);
        try testing.expectEqualStrings(w[2], Value.str(r.get("role")).?);
        try testing.expectEqualStrings(w[3], Value.str(r.get("handler")).?);
        var cs: std.ArrayList(u8) = .empty;
        if (r.get("checks")) |x| for (x.array, 0..) |c, i| {
            if (i > 0) try cs.append(a, ' ');
            try cs.appendSlice(a, Value.str(c).?);
        };
        try testing.expectEqualStrings(w[4], cs.items);
        // Every function a row names is one the program runs that way.
        const h = Value.str(r.get("handler")).?["messagebox.".len..];
        try testing.expect((if (eql(u8, w[0], "read")) named(&reads, h) else named(&steps, h)) != null);
        if (r.get("checks")) |x| for (x.array) |c| try testing.expect(named(&checks, Value.str(c).?["messagebox.".len..]) != null);
    }
    try testing.expect(std.mem.indexOf(u8, Value.str(m.get("description")).?, "NEWEST") != null);
}

test {
    _ = @import("query.zig");
    _ = @import("permissions.zig");
    _ = @import("devices.zig");
}
