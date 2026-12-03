//! A request's query string, as the stock client writes it (URLSearchParams: form encoding, `+` for a
//! space). The host hands it over as it arrived, `?` and all, not decoded (skein gohost
//! front/record.go queryOf); the kernel signs it so.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub const Pair = struct { key: []const u8, value: []const u8 };

/// The pairs of a query (`?a=1&b=x+y`), in order, each name and value decoded (`+` a space, `%XX` a
/// byte; a `%` not followed by two hex digits kept as it is, as the WHATWG form decoder keeps it);
/// empty pieces skipped; a piece with no `=` names an empty value. Null when a decoded name or value is
/// not UTF-8 text.
pub fn parse(a: Allocator, q: []const u8) !?[]Pair {
    const s = if (q.len > 0 and q[0] == '?') q[1..] else q;
    var out: std.ArrayList(Pair) = .empty;
    var it = std.mem.splitScalar(u8, s, '&');
    while (it.next()) |piece| {
        if (piece.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, piece, '=');
        const k = (try decode(a, piece[0 .. eq orelse piece.len])) orelse return null;
        const v = (try decode(a, if (eq) |i| piece[i + 1 ..] else "")) orelse return null;
        try out.append(a, .{ .key = k, .value = v });
    }
    return out.items;
}

fn decode(a: Allocator, s: []const u8) !?[]u8 {
    const out = try a.alloc(u8, s.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '+') {
            out[n] = ' ';
        } else if (c == '%' and i + 2 < s.len and isHex(s[i + 1]) and isHex(s[i + 2])) {
            out[n] = (hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]);
            i += 2;
        } else {
            out[n] = c;
        }
        n += 1;
    }
    if (!std.unicode.utf8ValidateSlice(out[0..n])) return null;
    return out[0..n];
}

fn isHex(c: u8) bool {
    return std.ascii.isHex(c);
}

fn hexVal(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => c - 'A' + 10,
    };
}

/// The first value of `key`, or null.
pub fn first(ps: []const Pair, key: []const u8) ?[]const u8 {
    for (ps) |p| if (std.mem.eql(u8, p.key, key)) return p.value;
    return null;
}

/// Every value of `key`, in order.
pub fn all(a: Allocator, ps: []const Pair, key: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (ps) |p| if (std.mem.eql(u8, p.key, key)) try out.append(a, p.value);
    return out.items;
}

/// A number as JavaScript's Number() reads a query value, when it is a whole number: white space at
/// either end ignored, empty → 0, optional sign, decimal digits. Null for anything else (NaN, a
/// fraction, hex, exponents: the standard then refuses it as not a safe integer).
pub fn wholeNumber(s: []const u8) ?i128 {
    const t = std.mem.trim(u8, s, " \t\n\r\x0b\x0c");
    if (t.len == 0) return 0;
    const n = std.fmt.parseInt(i64, t, 10) catch return null;
    return n;
}

const testing = std.testing;

test "parse: form decoding, repeated names, empty pieces, a bare name" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ps = (try parse(a, "?messageBox=box+two&sender=02ab&&recipient=x&recipient=y&flag")).?;
    try testing.expectEqual(@as(usize, 5), ps.len);
    try testing.expectEqualStrings("box two", first(ps, "messageBox").?);
    try testing.expectEqualStrings("02ab", first(ps, "sender").?);
    try testing.expectEqualStrings("", first(ps, "flag").?);
    try testing.expect(first(ps, "nothing") == null);
    const rs = try all(a, ps, "recipient");
    try testing.expectEqual(@as(usize, 2), rs.len);
    try testing.expectEqualStrings("y", rs[1]);
    // Percent escapes: a slash, a plus, a euro sign; a bad escape kept as it is.
    const p2 = (try parse(a, "b=a%2Fb%2Bc&e=%E2%82%AC&x=100%&y=%zz")).?;
    try testing.expectEqualStrings("a/b+c", first(p2, "b").?);
    try testing.expectEqualStrings("\u{20ac}", first(p2, "e").?);
    try testing.expectEqualStrings("100%", first(p2, "x").?);
    try testing.expectEqualStrings("%zz", first(p2, "y").?);
    // Not UTF-8 once decoded.
    try testing.expect((try parse(a, "b=%FF")) == null);
    try testing.expectEqual(@as(usize, 0), (try parse(a, "")).?.len);
    try testing.expectEqual(@as(usize, 0), (try parse(a, "?")).?.len);
}

test "wholeNumber: Number() for whole numbers" {
    try testing.expectEqual(@as(?i128, 5), wholeNumber("5"));
    try testing.expectEqual(@as(?i128, 5), wholeNumber(" 5 "));
    try testing.expectEqual(@as(?i128, 0), wholeNumber(""));
    try testing.expectEqual(@as(?i128, -1), wholeNumber("-1"));
    try testing.expect(wholeNumber("abc") == null);
    try testing.expect(wholeNumber("2.5") == null);
}
