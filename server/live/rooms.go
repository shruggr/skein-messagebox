package live

import (
	"context"
	"encoding/hex"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bsv-blockchain/go-message-box-server/pkg/livesocket"
)

// replyTimeout bounds one signed reply to the socket that sent an event (go-messagebox-server
// pkg/handlers/live_socket.go:21).
const replyTimeout = 10 * time.Second

// maxRoomBytes: an identity key, a dash and the longest box (the TS bound; go-messagebox-server
// pkg/handlers/live_socket.go:24, message_fields.go:21).
const maxRoomBytes = 66 + 1 + 128

// SendRefusedCode: the code of the error ack a socket sendMessage gets. A message enters only as a
// signed HTTP request; the stock client reads only the ack's status and then sends over HTTP at once.
const SendRefusedCode = "ERR_SEND_REQUIRES_AUTHFETCH"

// conn: one socket's events. The AuthSocket calls its handlers one at a time, in arrival order;
// gone (the disconnect) may run beside them, hence mu.
type conn struct {
	s       *Service
	handle  string
	a       *livesocket.AuthSocket
	reg     *livesocket.Registry
	id      string
	send    *livesocket.MinuteLimiter
	control *livesocket.MinuteLimiter

	authHandled bool

	mu    sync.Mutex
	done  bool
	rooms map[string]key // the rooms this socket follows (B4: the Registry does not expose its own)
}

func (c *conn) reply(event string, data any) {
	ctx, cancel := context.WithTimeout(context.Background(), replyTimeout)
	defer cancel()
	if err := c.a.Emit(ctx, event, data); err != nil {
		c.s.log.Warn("live: a reply not sent", "sid", c.id, "event", event, "error", err)
	}
}

// OwnRoom: THE JOIN RULE. A room may be joined only when it is "<identity>-<box>" for the socket's
// own authenticated identity (lower-case hex), with a box that is not empty, the room at most
// maxRoomBytes of valid UTF-8 and free of C0/C1 control characters. It answers the box. Whether the
// key is hosted here is not asked: sendLiveMessage joins the SENDER's own room first.
func OwnRoom(identity, room string) (box string, ok bool) {
	if identity == "" || len(room) > maxRoomBytes || !utf8.ValidString(room) {
		return "", false
	}
	box, ok = strings.CutPrefix(room, identity+"-")
	if !ok || box == "" {
		return "", false
	}
	for _, r := range room {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
			return "", false
		}
	}
	return box, true
}

// FactName: the `in` fact name a room's messages are emitted under (the app's inName:
// messagebox/in/<recipient hex>/<lower-case hex of the box's UTF-8>).
func FactName(identity, box string) string {
	return "messagebox/in/" + identity + "/" + hex.EncodeToString([]byte(box))
}

// authenticated binds the identity the BRC-103 handshake proved; a claimed identityKey may confirm
// it, never replace it; only the first event counts.
// Mirrors go-messagebox-server pkg/handlers/live_socket.go:96-118 (the TS server's compose.ts:359-397).
func (c *conn) authenticated(data any) {
	if c.authHandled {
		return
	}
	c.authHandled = true
	identity := c.a.IdentityKey().ToDERHex()
	reason := ""
	if m, ok := data.(map[string]any); ok {
		if claim, ok := m["identityKey"].(string); ok && trimmed(claim) != identity {
			reason = "Identity claim does not match authenticated peer"
		}
	}
	if reason == "" && !c.reg.Authenticate(c.id, identity) {
		reason = "WebSocket identity connection limit exceeded"
	}
	if reason != "" {
		c.reply("authenticationFailed", map[string]any{"reason": reason})
		c.a.Socket().Disconnect(false)
		return
	}
	c.reply("authenticationSuccess", map[string]any{"status": "success"})
}

// joinRoom: the join rule, the room limit, then the room is followed (its marker read) before the
// answer, so nothing committed after joinedRoom is missed.
// Mirrors go-messagebox-server pkg/handlers/live_socket.go:120-144 (the TS server's compose.ts:553-610).
func (c *conn) joinRoom(data any) {
	room, _ := data.(string)
	named := map[string]any{}
	if trimmed(room) != "" {
		named["roomId"] = room
	}
	fail := func(reason, code string) {
		named["reason"] = reason
		if code != "" {
			named["code"] = code
		}
		c.reply("joinFailed", named)
	}
	identity := c.reg.Identity(c.id)
	box, owned := OwnRoom(identity, room)
	switch {
	case !c.control.Allow():
		fail("WebSocket control-event rate limit exceeded", "ERR_WEBSOCKET_CONTROL_RATE_LIMITED")
	case identity == "":
		fail("Unauthorized: WebSocket not authenticated", "ERR_WEBSOCKET_NOT_AUTHENTICATED")
	case trimmed(room) == "":
		c.reply("joinFailed", map[string]any{"reason": "Invalid room ID", "code": "ERR_WEBSOCKET_INVALID_ROOM"})
	case !owned:
		fail("Room is not owned by authenticated identity", "ERR_WEBSOCKET_ROOM_NOT_OWNED")
	case !c.reg.Join(c.id, room):
		fail("WebSocket room limit exceeded", "ERR_WEBSOCKET_ROOM_LIMIT")
	default:
		if err := c.follow(room, identity, box); err != nil {
			c.s.log.Warn("live: a room not followed", "handle", c.handle, "room", room, "error", err)
			c.reg.Leave(c.id, room)
			fail("Unexpected error occurred", "")
			return
		}
		c.reply("joinedRoom", map[string]any{"roomId": room})
	}
}

// leaveRoom mirrors go-messagebox-server pkg/handlers/live_socket.go:146-168 (the TS server's
// compose.ts:612-643).
func (c *conn) leaveRoom(data any) {
	room, _ := data.(string)
	fail := func(reason, code string) {
		m := map[string]any{"reason": reason}
		if code != "" {
			m["code"] = code
		}
		c.reply("leaveFailed", m)
	}
	identity := c.reg.Identity(c.id)
	_, owned := OwnRoom(identity, room)
	switch {
	case !c.control.Allow():
		fail("WebSocket control-event rate limit exceeded", "ERR_WEBSOCKET_CONTROL_RATE_LIMITED")
	case identity == "":
		fail("Unauthorized: WebSocket not authenticated", "")
	case trimmed(room) == "":
		fail("Invalid room ID", "")
	case !owned:
		fail("Room is not owned by authenticated identity", "")
	default:
		c.reg.Leave(c.id, room)
		c.unfollow(room)
		c.reply("leftRoom", map[string]any{"roomId": room})
	}
}

// sendMessage: REFUSED. Nothing is read or written; the stock client falls back to HTTP at once.
// The limiter and the two shape answers are the TS server's (compose.ts:400-428).
func (c *conn) sendMessage(data any) {
	if !c.send.Allow() {
		c.reply("messageFailed", map[string]any{"reason": "WebSocket send rate limit exceeded", "code": "ERR_WEBSOCKET_RATE_LIMITED"})
		return
	}
	d, ok := data.(map[string]any)
	if !ok {
		c.reply("messageFailed", map[string]any{"reason": "Invalid data object"})
		return
	}
	room, _ := d["roomId"].(string)
	if trimmed(room) == "" {
		c.reply("messageFailed", map[string]any{"reason": "Invalid room ID"})
		return
	}
	c.reply("sendMessageAck-"+room, map[string]any{"status": "error", "code": SendRefusedCode})
}

// follow: this socket follows room (once).
func (c *conn) follow(room, identity, box string) error {
	c.mu.Lock()
	if _, ok := c.rooms[room]; ok || c.done {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	k, err := c.s.follow(c.handle, identity, box, c.reg)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.rooms[room]; ok || c.done {
		c.s.unfollow(k) // a disconnect or a second join won meanwhile
		return nil
	}
	c.rooms[room] = k
	return nil
}

func (c *conn) unfollow(room string) {
	c.mu.Lock()
	k, ok := c.rooms[room]
	delete(c.rooms, room)
	c.mu.Unlock()
	if ok {
		c.s.unfollow(k)
	}
}

// gone: the socket disconnected: every room it followed is unfollowed.
func (c *conn) gone() {
	c.mu.Lock()
	ks := make([]key, 0, len(c.rooms))
	for _, k := range c.rooms {
		ks = append(ks, k)
	}
	c.rooms, c.done = map[string]key{}, true
	c.mu.Unlock()
	for _, k := range ks {
		c.s.unfollow(k)
	}
}
