package live

// The test environment: an in-process gohost host (node-less) with the messagebox app's own image
// (this repository's image/, after `zig build dist`), the live service beside its front on one
// httptest server; go-sdk's authhttp client for the signed HTTP requests (at the instance's own host
// name, dialing the server whatever the name says); Go socket clients that speak the stock client's
// protocol (the zishang520 Socket.IO client, a go-sdk auth.Peer over livesocket's Transport, as
// go-messagebox-server's own tests do).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-message-box-server/pkg/livesocket"
	"github.com/bsv-blockchain/go-message-box-server/pkg/livesocket/livesockettest"
	"github.com/bsv-blockchain/go-sdk/auth"
	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	client "github.com/zishang520/socket.io/clients/socket/v3"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/pool"
)

const handle = "accounts"

// imageDir: this repository's image folder; FAILS when the app's dist is missing.
func imageDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "zig-out", "dist", "messagebox", "etc", "app.json")); err != nil {
		t.Fatalf("no zig-out/dist/messagebox in %s (run `zig build dist` there): %v", root, err)
	}
	return filepath.Join(root, "image")
}

type env struct {
	t    *testing.T
	h    *host.Host
	svc  *Service
	addr string // 127.0.0.1:<port>
	port string
}

type opts struct {
	// notices wraps the service's hook (nil: the service's own).
	notices func(s *Service) func(string, []pool.Notice)
	handles []string // instances to make (default: handle)
}

func newEnv(t *testing.T, o opts) *env {
	t.Helper()
	img := imageDir(t)
	home, err := os.MkdirTemp(tmpRoot(t), "live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := New(Config{Log: log})
	hook := svc.Notices
	if o.notices != nil {
		hook = o.notices(svc)
	}
	h, err := host.Start(context.Background(), host.Config{Home: home, Notices: hook, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	hs := o.handles
	if len(hs) == 0 {
		hs = []string{handle}
	}
	for _, hd := range hs {
		if _, err := h.Maker().Create(context.Background(), hd, img); err != nil {
			t.Fatal(err)
		}
	}
	sock, err := svc.Start(h)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(Path, sock)
	mux.Handle("/", h.Front())
	ts := httptest.NewServer(mux)
	t.Cleanup(func() {
		svc.Close()
		ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := h.Stop(ctx); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	addr := strings.TrimPrefix(ts.URL, "http://")
	_, port, _ := net.SplitHostPort(addr)
	return &env{t: t, h: h, svc: svc, addr: addr, port: port}
}

// tmpRoot: TMPDIR, or /var/tmp (/tmp is a RAM disk here and the store is on disk).
func tmpRoot(t *testing.T) string {
	if d := os.Getenv("TMPDIR"); d != "" {
		return d
	}
	return "/var/tmp"
}

// ------------------------------------------------------------------ people and HTTP

type person struct {
	key *ec.PrivateKey
	w   wallet.Interface
	af  *authhttp.AuthFetch
	hex string
}

func (v *env) person() *person {
	k, err := ec.NewPrivateKey()
	if err != nil {
		v.t.Fatal(err)
	}
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		v.t.Fatal(err)
	}
	addr := v.addr
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}}
	return &person{key: k, w: w, hex: k.PubKey().ToDERHex(), af: authhttp.New(w, authhttp.WithHttpClientTransport(tr), authhttp.WithoutLogging())}
}

// url: a route of instance hd at its own host name.
func (v *env) url(hd, route string) string { return "http://" + hd + ".localhost:" + v.port + route }

// post: a signed POST; the status and the body.
func (v *env) post(p *person, hd, route, ctype string, body []byte) (int, []byte) {
	v.t.Helper()
	resp, err := p.af.Fetch(context.Background(), v.url(hd, route), &authhttp.SimplifiedFetchRequestOptions{
		Method: "POST", Headers: map[string]string{"content-type": ctype}, Body: body})
	if err != nil {
		v.t.Fatalf("POST %s: %v", route, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (v *env) postCbor(p *person, hd, route string, val any) map[string]any {
	v.t.Helper()
	st, b := v.post(p, hd, route, "application/cbor", dagcbor.MustEncode(val))
	if st != 200 {
		v.t.Fatalf("POST %s: %d %s", route, st, b)
	}
	m, err := dagcbor.Map(b)
	if err != nil {
		var j map[string]any
		if json.Unmarshal(b, &j) == nil {
			return j
		}
		v.t.Fatalf("POST %s answer: %v", route, err)
	}
	return m
}

func (v *env) postJSON(p *person, hd, route string, val any) map[string]any {
	v.t.Helper()
	body, _ := json.Marshal(val)
	st, b := v.post(p, hd, route, "application/json", body)
	if st != 200 {
		v.t.Fatalf("POST %s: %d %s", route, st, b)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		v.t.Fatalf("POST %s answer %s: %v", route, b, err)
	}
	return m
}

func blockCid(b []byte) cid.Cid {
	sum := sha256.Sum256(b)
	mh, _ := multihash.Encode(sum[:], multihash.SHA2_256)
	return cid.NewCidV1(cid.DagCBOR, mh)
}

// seed: root claims instance hd and seeds its onboard/index with the keys hosted (what skein-onboard
// writes; the messagebox's `hosted` check reads it), through the kernel's own rows — as the M1
// harness (skein gohost/cmd/skein/testdata/messagebox.mjs) does.
func (v *env) seed(hd string, hosted ...*person) {
	v.t.Helper()
	root := v.person()
	keys := map[string]any{}
	for i, p := range hosted {
		keys[p.hex] = "h" + string(rune('0'+i))
	}
	bytes := dagcbor.MustEncode(map[string]any{"kind": "onboard-index", "handles": map[string]any{}, "keys": keys})
	c := blockCid(bytes)
	v.postCbor(root, hd, "/kernel/claim", map[string]any{})
	v.postCbor(root, hd, "/kernel/objects", map[string]any{"records": []any{map[string]any{"cid": c, "bytes": bytes}}})
	v.postCbor(root, hd, "/kernel/head", map[string]any{"name": "onboard/index", "tree": c})
}

// sendJSON: the stock client's send (BRC-33 JSON); body is the message's body as JSON gives it.
func (v *env) sendJSON(from *person, to *person, box string, body any) map[string]any {
	v.t.Helper()
	return v.postJSON(from, handle, "/messagebox/sendMessage", map[string]any{
		"message": map[string]any{"recipient": to.hex, "messageBox": box, "body": body}})
}

// sendCbor: 1sat-sdk's relay send (BRC-231): the body is dag-cbor bytes.
func (v *env) sendCbor(from *person, to *person, box string, body any) map[string]any {
	v.t.Helper()
	return v.postCbor(from, handle, "/messagebox/sendMessage", map[string]any{
		"message": map[string]any{"recipient": to.key.PubKey().Compressed(), "messageBox": box, "body": dagcbor.MustEncode(body)}})
}

// list: the app's own listMessages (JSON) for p's box.
func (v *env) list(p *person, box string) []map[string]any {
	v.t.Helper()
	m := v.postJSON(p, handle, "/messagebox/listMessages", map[string]any{"messageBox": box})
	var out []map[string]any
	for _, x := range m["messages"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

// ins: how many `in` facts the instance holds.
func (v *env) ins(hd string) int {
	v.t.Helper()
	n := 0
	err := v.h.Pool().View(context.Background(), hd, func(c *pool.Call) error {
		r, err := c.Op("events", map[string]any{"prefix": inPrefix})
		if err != nil {
			return err
		}
		x, err := r.Value()
		if err != nil {
			return err
		}
		n = len(x.([]any))
		return nil
	})
	if err != nil {
		v.t.Fatal(err)
	}
	return n
}

// ------------------------------------------------------------------ socket clients

// sock: a Go client of the live channel, speaking what the stock client speaks.
type sock struct {
	t    *testing.T
	c    *client.Socket
	p    *person
	peer *auth.Peer

	mu     sync.Mutex
	events []event
	cond   chan struct{}
}

type event struct {
	name string
	data any
}

// dial: a socket at namespace nsp (e.g. /@accounts/messagebox), authenticated (`authenticated` →
// authenticationSuccess).
func (v *env) dial(p *person, nsp string) *sock {
	v.t.Helper()
	s := v.dialRaw(p, nsp)
	s.emit("authenticated", map[string]any{"identityKey": p.hex})
	s.wait("authenticationSuccess", nil)
	return s
}

func (v *env) dialRaw(p *person, nsp string) *sock {
	v.t.Helper()
	c := livesockettest.NewClient(v.t, "http://"+v.addr+nsp)
	s := &sock{t: v.t, c: c, p: p, cond: make(chan struct{}, 1)}
	tr := livesocket.NewTransport(c.Emit, func(error) {})
	if err := c.On(livesocket.AuthMessageEvent, tr.Receive); err != nil {
		v.t.Fatal(err)
	}
	s.peer = auth.NewPeer(&auth.PeerOptions{Wallet: p.w, Transport: tr})
	s.peer.ListenForGeneralMessages(func(_ context.Context, _ *ec.PublicKey, payload []byte) error {
		var env struct {
			EventName string `json:"eventName"`
			Data      any    `json:"data"`
		}
		if err := json.Unmarshal(payload, &env); err != nil {
			return err
		}
		s.mu.Lock()
		s.events = append(s.events, event{env.EventName, env.Data})
		s.mu.Unlock()
		select {
		case s.cond <- struct{}{}:
		default:
		}
		return nil
	})
	livesockettest.Connect(v.t, c)
	livesockettest.WaitConnected(v.t, c)
	return s
}

func (s *sock) emit(name string, data any) {
	s.t.Helper()
	b, _ := json.Marshal(map[string]any{"eventName": name, "data": data})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.peer.ToPeer(ctx, b, nil, 10_000); err != nil {
		s.t.Fatalf("emit %s: %v", name, err)
	}
}

// got: the events named name received so far.
func (s *sock) got(name string) []any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []any
	for _, e := range s.events {
		if e.name == name {
			out = append(out, e.data)
		}
	}
	return out
}

// wait: until n events named name arrived (n 0: 1), or 10 s; the events.
func (s *sock) wait(name string, n *int) []any {
	s.t.Helper()
	want := 1
	if n != nil {
		want = *n
	}
	deadline := time.After(10 * time.Second)
	for {
		if g := s.got(name); len(g) >= want {
			return g
		}
		select {
		case <-s.cond:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			s.t.Fatalf("no %d %q (have %v)", want, name, s.all())
		}
	}
}

func (s *sock) all() []event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]event(nil), s.events...)
}

func room(p *person, box string) string { return p.hex + "-" + box }

func nsPath(hd string) string { return "/@" + hd + Prefix }

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func n(i int) *int { return &i }
