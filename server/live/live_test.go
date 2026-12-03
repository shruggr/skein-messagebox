package live

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ipdagcbor "github.com/ipld/go-ipld-prime/codec/dagcbor"
	ipdagjson "github.com/ipld/go-ipld-prime/codec/dagjson"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/node/basicnode"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/pool"
)

// THE JOIN RULE, as a function.
func TestJoinRule(t *testing.T) {
	id := "02" + strings.Repeat("ab", 32)
	other := "03" + strings.Repeat("cd", 32)
	for _, c := range []struct {
		room string
		ok   bool
		box  string
	}{
		{id + "-inbox", true, "inbox"},
		{id + "-box two", true, "box two"},
		{id + "-a-b", true, "a-b"},
		{other + "-inbox", false, ""},
		{id + "-", false, ""},
		{id, false, ""},
		{"", false, ""},
		{"inbox", false, ""},
		{id + "-" + strings.Repeat("x", 128), true, strings.Repeat("x", 128)},
		{id + "-" + strings.Repeat("x", 129), false, ""},
		{id + "-in\nbox", false, ""},
		{id + "-in\u0085box", false, ""},
		{id + "-\xff", false, ""},
		{strings.ToUpper(id) + "-inbox", false, ""},
	} {
		box, ok := OwnRoom(id, c.room)
		if ok != c.ok || box != c.box {
			t.Errorf("OwnRoom(%q) = %q, %v; want %q, %v", c.room, box, ok, c.box, c.ok)
		}
	}
	if _, ok := OwnRoom("", "-inbox"); ok {
		t.Error("no identity owns a room")
	}
	if got := FactName(id, "box two"); got != "messagebox/in/"+id+"/626f782074776f" {
		t.Errorf("FactName: %s", got)
	}
}

// The instance a connection names: the front's rule over the Host and the namespace.
func TestNamespaces(t *testing.T) {
	v := newEnv(t, opts{})
	s := v.svc
	for _, c := range []struct {
		host, nsp, want string
	}{
		{"accounts.localhost:1234", "/messagebox", handle},
		{"accounts.1sat.example", "/messagebox", handle},
		{"127.0.0.1:1", "/@accounts/messagebox", handle},
		{"other.localhost", "/@accounts/messagebox", handle},
		{"127.0.0.1:1", "/messagebox", ""},
		{"ghost.localhost", "/messagebox", ""},
		{"127.0.0.1:1", "/@ghost/messagebox", ""},
		{"accounts.localhost", "/@accounts/other", ""},
		{"accounts.localhost", "/", ""},
		{"accounts.localhost", "/messagebox/x", ""},
	} {
		got, ok := s.instanceOf(c.host, c.nsp)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("instanceOf(%q, %q) = %q, %v; want %q", c.host, c.nsp, got, ok, c.want)
		}
	}
	for nsp, want := range map[string]bool{"/messagebox": true, "/@accounts/messagebox": true, "/@ghost/messagebox": false, "/": false, "/other": false} {
		if got := s.namespaceOK(nsp); got != want {
			t.Errorf("namespaceOK(%q) = %v", nsp, got)
		}
	}
}

// The push from the facts: in index order, the payload exactly, the body as the app's own list
// gives it once both are parsed; a socket of the same key on another instance gets nothing.
func TestPushFromFacts(t *testing.T) {
	v := newEnv(t, opts{hosted: true, handles: []string{handle, "other"}})
	a, b := v.person(), v.person()
	v.register(handle, b)
	listener := v.dial(b, nsPath(handle))
	listener.emit("joinRoom", room(b, "inbox"))
	listener.wait("joinedRoom", nil)
	elsewhere := v.dial(b, nsPath("other"))
	elsewhere.emit("joinRoom", room(b, "inbox"))
	elsewhere.wait("joinedRoom", nil)

	link := blockCid([]byte("a linked block"))
	v.sendJSON(a, b, "inbox", "hello, plain text")
	v.sendJSON(a, b, "inbox", map[string]any{"note": "an object", "n": 7, "list": []any{"x", true}})
	v.sendCbor(a, b, "inbox", map[string]any{"amount": 2, "raw": []byte{0, 1, 2, 255}, "link": link})

	ev := "sendMessage-" + room(b, "inbox")
	pushes := listener.wait(ev, n(3))
	if len(pushes) != 3 {
		t.Fatalf("pushes: %v", pushes)
	}
	listed := v.list(b, "inbox")
	if len(listed) != 3 {
		t.Fatalf("listed: %v", listed)
	}
	for i, x := range pushes {
		m := x.(map[string]any)
		if m["sender"] != a.hex {
			t.Errorf("push %d sender %v, want %s", i, m["sender"], a.hex)
		}
		if m["messageId"] != listed[i]["messageId"] {
			t.Errorf("push %d messageId %v, listed %v", i, m["messageId"], listed[i]["messageId"])
		}
		if len(m) != 3 {
			t.Errorf("push %d: %v", i, m)
		}
	}
	if got := pushes[0].(map[string]any)["body"]; got != "hello, plain text" {
		t.Errorf("text body pushed as %q", got)
	}
	// The object and the CBOR body (bytes and a CID): the pushed DAG-JSON text and the listed
	// {message: …} DAG-JSON text, both parsed, are the same value.
	for i := 1; i < 3; i++ {
		text := pushes[i].(map[string]any)["body"].(string)
		pushed := parseDagJSON(t, text)
		env := parseDagJSON(t, listed[i]["body"].(string))
		msg, err := env.LookupByString("message")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canonical(t, pushed), canonical(t, msg)) {
			t.Errorf("push %d body %s, listed %s", i, text, listed[i]["body"])
		}
	}
	raw, _ := parseDagJSON(t, pushes[2].(map[string]any)["body"].(string)).LookupByString("raw")
	if bs, err := raw.AsBytes(); err != nil || !bytes.Equal(bs, []byte{0, 1, 2, 255}) {
		t.Errorf("the CBOR body's bytes: %v %v", bs, err)
	}
	ln, _ := parseDagJSON(t, pushes[2].(map[string]any)["body"].(string)).LookupByString("link")
	if l, err := ln.AsLink(); err != nil || l.String() != link.String() {
		t.Errorf("the CBOR body's link: %v %v", l, err)
	}
	time.Sleep(300 * time.Millisecond)
	if g := elsewhere.got(ev); len(g) != 0 {
		t.Errorf("a socket of another instance got %v", g)
	}
}

// canonical: a node's dag-cbor bytes (map keys sorted), so two parses compare as values.
func canonical(t *testing.T, n datamodel.Node) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := ipdagcbor.Encode(n, &b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func parseDagJSON(t *testing.T, s string) datamodel.Node {
	t.Helper()
	nb := basicnode.Prototype.Any.NewBuilder()
	if err := ipdagjson.Decode(nb, strings.NewReader(s)); err != nil {
		t.Fatalf("DAG-JSON %q: %v", s, err)
	}
	return nb.Build()
}

// Another key's room is refused and nothing of it is pushed.
func TestJoinOther(t *testing.T) {
	v := newEnv(t, opts{hosted: true})
	a, b := v.person(), v.person()
	v.register(handle, a, b)
	spy := v.dial(b, nsPath(handle))
	spy.emit("joinRoom", room(a, "inbox"))
	f := spy.wait("joinFailed", nil)[0].(map[string]any)
	if f["code"] != "ERR_WEBSOCKET_ROOM_NOT_OWNED" || f["roomId"] != room(a, "inbox") || f["reason"] != "Room is not owned by authenticated identity" {
		t.Fatalf("joinFailed %v", f)
	}
	owner := v.dial(a, nsPath(handle))
	owner.emit("joinRoom", room(a, "inbox"))
	owner.wait("joinedRoom", nil)
	v.sendJSON(b, a, "inbox", "for a")
	owner.wait("sendMessage-"+room(a, "inbox"), nil)
	time.Sleep(300 * time.Millisecond)
	if g := spy.got("sendMessage-" + room(a, "inbox")); len(g) != 0 {
		t.Fatalf("pushed to the spy: %v", g)
	}
	// Leave and the other answers.
	spy.emit("leaveRoom", room(a, "inbox"))
	if l := spy.wait("leaveFailed", nil)[0].(map[string]any); l["reason"] != "Room is not owned by authenticated identity" {
		t.Fatalf("leaveFailed %v", l)
	}
	spy.emit("joinRoom", "")
	if j := spy.wait("joinFailed", n(2))[1].(map[string]any); j["code"] != "ERR_WEBSOCKET_INVALID_ROOM" {
		t.Fatalf("joinFailed %v", j)
	}
}

// A socket sendMessage gets the error ack; nothing enters the instance.
func TestSendRefused(t *testing.T) {
	v := newEnv(t, opts{hosted: true})
	a, b := v.person(), v.person()
	v.register(handle, b)
	s := v.dial(a, nsPath(handle))
	s.emit("joinRoom", room(a, "inbox"))
	s.wait("joinedRoom", nil)
	before := v.ins(handle)
	s.emit("sendMessage", map[string]any{"roomId": room(b, "inbox"), "message": map[string]any{"messageId": "m1", "recipient": b.hex, "body": "hi"}})
	ack := s.wait("sendMessageAck-"+room(b, "inbox"), nil)[0].(map[string]any)
	if ack["status"] != "error" || ack["code"] != SendRefusedCode || len(ack) != 2 {
		t.Fatalf("ack %v", ack)
	}
	s.emit("sendMessage", "not an object")
	if m := s.wait("messageFailed", nil)[0].(map[string]any); m["reason"] != "Invalid data object" {
		t.Fatalf("messageFailed %v", m)
	}
	time.Sleep(200 * time.Millisecond)
	if after := v.ins(handle); after != before {
		t.Fatalf("in facts %d → %d", before, after)
	}
}

// The marker starts at the room's latest event when it is joined: a message before the join is not
// pushed, one after is.
func TestMarkerAtJoin(t *testing.T) {
	v := newEnv(t, opts{hosted: true})
	a, b := v.person(), v.person()
	v.register(handle, b)
	v.sendJSON(a, b, "inbox", "before")
	s := v.dial(b, nsPath(handle))
	s.emit("joinRoom", room(b, "inbox"))
	s.wait("joinedRoom", nil)
	v.sendJSON(a, b, "inbox", "after")
	s.wait("sendMessage-"+room(b, "inbox"), nil)
	time.Sleep(300 * time.Millisecond)
	got := s.got("sendMessage-" + room(b, "inbox"))
	if len(got) != 1 || got[0].(map[string]any)["body"] != "after" {
		t.Fatalf("pushed %v", got)
	}
}

// A `failed` notice re-reads every followed room of its handle: with the emits dropped, nothing is
// pushed until the `failed` notice comes.
func TestFailedNotice(t *testing.T) {
	var drop atomic.Bool
	v := newEnv(t, opts{hosted: true, notices: func(s *Service) func(string, []pool.Notice) {
		return func(h string, ns []pool.Notice) {
			if drop.Load() {
				var keep []pool.Notice
				for _, x := range ns {
					if x.Op != "emit" {
						keep = append(keep, x)
					}
				}
				ns = keep
			}
			s.Notices(h, ns)
		}
	}})
	a, b := v.person(), v.person()
	v.register(handle, b)
	s := v.dial(b, nsPath(handle))
	s.emit("joinRoom", room(b, "inbox"))
	s.wait("joinedRoom", nil)
	drop.Store(true)
	v.sendJSON(a, b, "inbox", "missed wake-up")
	time.Sleep(500 * time.Millisecond)
	if g := s.got("sendMessage-" + room(b, "inbox")); len(g) != 0 {
		t.Fatalf("pushed without a wake-up: %v", g)
	}
	v.svc.Notices(handle, []pool.Notice{{Op: "failed"}})
	if g := s.wait("sendMessage-"+room(b, "inbox"), nil); g[0].(map[string]any)["body"] != "missed wake-up" {
		t.Fatalf("pushed %v", g)
	}
}

// A room is followed while a socket has it joined: leave and disconnect end the follower.
func TestUnfollow(t *testing.T) {
	v := newEnv(t, opts{hosted: true})
	a, b := v.person(), v.person()
	v.register(handle, b)
	followers := func() int {
		v.svc.mu.Lock()
		defer v.svc.mu.Unlock()
		return len(v.svc.fs)
	}
	s := v.dial(b, nsPath(handle))
	s.emit("joinRoom", room(b, "inbox"))
	s.wait("joinedRoom", nil)
	s.emit("joinRoom", room(b, "inbox")) // a second join of the same room counts once
	s.wait("joinedRoom", n(2))
	if followers() != 1 {
		t.Fatalf("followers %d", followers())
	}
	s.emit("leaveRoom", room(b, "inbox"))
	s.wait("leftRoom", nil)
	if followers() != 0 {
		t.Fatalf("followers after leave %d", followers())
	}
	v.sendJSON(a, b, "inbox", "after the leave")
	time.Sleep(300 * time.Millisecond)
	if g := s.got("sendMessage-" + room(b, "inbox")); len(g) != 0 {
		t.Fatalf("pushed after the leave: %v", g)
	}
	if got := v.list(b, "inbox"); len(got) != 1 {
		t.Fatalf("listed %v", got)
	}
	s2 := v.dial(b, nsPath(handle))
	s2.emit("joinRoom", room(b, "box two"))
	s2.wait("joinedRoom", nil)
	if followers() != 1 {
		t.Fatalf("followers %d", followers())
	}
	s2.c.Disconnect()
	deadline := time.Now().Add(5 * time.Second)
	for followers() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if followers() != 0 {
		t.Fatalf("followers after the disconnect %d", followers())
	}
}

// Close: every socket closed, no follower woken after it.
func TestStop(t *testing.T) {
	v := newEnv(t, opts{hosted: true})
	a, b := v.person(), v.person()
	v.register(handle, b)
	s := v.dial(b, nsPath(handle))
	s.emit("joinRoom", room(b, "inbox"))
	s.wait("joinedRoom", nil)
	v.svc.Close()
	v.sendJSON(a, b, "inbox", "after close")
	time.Sleep(300 * time.Millisecond)
	if g := s.got("sendMessage-" + room(b, "inbox")); len(g) != 0 {
		t.Fatalf("pushed after Close: %v", g)
	}
	v.svc.Close() // twice is harmless
}

// BodyText: a text string as it is; anything else DAG-JSON.
func TestBodyText(t *testing.T) {
	link := blockCid([]byte("x"))
	for _, c := range []struct {
		v    any
		want string
	}{
		{"plain", "plain"},
		{`{"encryptedMessage":"abc"}`, `{"encryptedMessage":"abc"}`},
		{map[string]any{"encryptedMessage": "abc"}, `{"encryptedMessage":"abc"}`},
		{int64(123), "123"},
		{[]byte{1, 2}, `{"/":{"bytes":"AQI"}}`},
		{link, `{"/":"` + link.String() + `"}`},
	} {
		got, err := BodyText(dagcbor.MustEncode(c.v))
		if err != nil || got != c.want {
			t.Errorf("BodyText(%v) = %q, %v; want %q", c.v, got, err, c.want)
		}
	}
	if _, err := BodyText([]byte{0xff}); err == nil {
		t.Error("not dag-cbor: no error")
	}
}
