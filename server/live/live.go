// Package live is the messagebox's live channel: the Socket.IO connection through which the stock
// @bsv/message-box-client gets new deliveries pushed (listenForLiveMessages, joinRoom). It is a
// host-side service beside the front of a gohost host; nothing that arrives on a socket is handed to
// the kernel, and nothing here writes to an instance.
//
//   - The socket's login and signing are go-sdk's auth.Peer, plugged into Socket.IO by
//     go-messagebox-server's pkg/livesocket (one AuthSocket per connection, signing with the chosen
//     instance's own key from Host.Keys).
//   - The namespace is the messagebox URL's path: /messagebox under an instance's own host name, or
//     /@<handle>/messagebox; the instance is chosen with the Front's InstanceOf, as the front chooses it.
//   - A socket may join only rooms of its own authenticated key (the join rule, rooms.go).
//   - A message enters only as a signed HTTP request; a socket sendMessage is refused with an error
//     ack, and the stock client then sends over HTTP at once.
//   - A message leaves as an EVENT: the host's notice hook wakes a follower of the room's fact name
//     messagebox/in/<recipient hex>/<box hex>, which reads the instance's event index from its own
//     marker and pushes sendMessage-<room> to the sockets that joined it (follow.go).
//
// livesocket's Registry knows no instance, so there is one Registry PER INSTANCE and its limits
// (connections, per identity, rooms, rates) are per instance.
package live

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-message-box-server/pkg/livesocket"
	"github.com/zishang520/socket.io/servers/socket/v3"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/store"
)

// Prefix: where the messagebox app's routes start (its etc/app.json), and so the namespace's route.
const Prefix = "/messagebox"

// Path: where the Socket.IO handler is mounted (socket.io-client's default).
const Path = livesocket.Path

// Config of a Service.
type Config struct {
	Limits livesocket.Limits // per instance; zero → livesocket.DefaultLimits()
	Log    *slog.Logger      // nil → slog.Default()
}

// Service: see the package comment. Safe for concurrent use.
type Service struct {
	c   Config
	log *slog.Logger

	h        *host.Host
	io       *socket.Server
	sessions *livesocket.SessionStore

	ctx    context.Context // every follower's; cancelled by Close
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	regs     map[string]*livesocket.Registry // by instance handle
	fs       map[key]*follower               // the followed rooms
	byHandle map[string]int                  // followers per handle
}

// New: a Service that serves nothing until Start. Its Notices may be given to host.Config before
// host.Start: notices before Start find no follower.
func New(c Config) *Service {
	if c.Limits == (livesocket.Limits{}) {
		c.Limits = livesocket.DefaultLimits()
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{c: c, log: log, ctx: ctx, cancel: cancel,
		// One store for every instance: a session made under one instance's key never verifies on a
		// connection to another (go-sdk auth/peer.go handleGeneralMessage checks yourNonce with the
		// connection's own wallet before any session lookup).
		sessions: livesocket.NewSessionStore(livesocket.DefaultResumeWindow),
		regs:     map[string]*livesocket.Registry{}, fs: map[key]*follower{}, byHandle: map[string]int{}}
}

// Start: the Socket.IO server over h. The handler it returns is mounted at Path beside h.Front();
// it clears the HTTP server's read and write deadlines first (net/http sets them from ReadTimeout
// and WriteTimeout before a handler runs and they survive the WebSocket hijack; the engine resets
// only its read deadline per frame), so a socket lives as long as its engine ping/pong does.
func (s *Service) Start(h *host.Host) (http.Handler, error) {
	if h == nil {
		return nil, errors.New("live: no host")
	}
	s.h = h
	s.io = livesocket.NewServer(livesocket.Options{})
	// The root namespace serves no messagebox.
	s.io.Use(func(_ *socket.Socket, next func(*socket.ExtendedError)) {
		next(socket.NewExtendedError("no messagebox at this namespace", nil))
	})
	match := func(name string, _ map[string]any, next func(error, bool)) { next(nil, s.namespaceOK(name)) }
	if err := s.io.Of(socket.ParentNspNameMatchFn(&match), nil).On("connection", s.connection); err != nil {
		return nil, err
	}
	eio := s.io.ServeHandler(nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		eio.ServeHTTP(w, r)
	}), nil
}

// Close: every socket closed, no follower woken again, every running follower finished (none runs a
// pool view after it returns). Call it before the HTTP server's Shutdown (which does not track
// upgraded connections) and before Host.Stop.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	if s.io != nil {
		s.io.Close(nil)
	}
	s.cancel()
	s.wg.Wait()
}

// namespaceOK: a namespace exists for /messagebox, and for /@<handle>/messagebox when handle is an
// instance here (so made-up names make no namespaces).
func (s *Service) namespaceOK(name string) bool {
	if name == Prefix {
		return true
	}
	_, ok := s.instanceOf("", name)
	return ok
}

// instanceOf: the instance a connection names — the front's own rule (Front.InstanceOf: path, the host-name table, the first label) over the
// Host it connected with and its namespace, the rest of the namespace the app's Prefix, and an
// instance record for the handle (as the front tests it).
func (s *Service) instanceOf(hostname, nsp string) (string, bool) {
	handle, base, ok := s.h.Front().InstanceOf(hostname, nsp)
	if !ok || base > len(nsp) || nsp[base:] != Prefix {
		return "", false
	}
	_, ok, err := s.h.Store().Record(store.InstanceKey(handle))
	if err != nil {
		s.log.Error("live: reading an instance record", "handle", handle, "error", err)
		return "", false
	}
	if !ok {
		return "", false
	}
	return handle, true
}

// registry: the instance's Registry (B2: livesocket's Registry matches sockets by identity and room
// only, so one per instance keeps one instance's messages off another's sockets).
func (s *Service) registry(handle string) *livesocket.Registry {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.regs[handle]
	if r == nil {
		r = livesocket.NewRegistry(s.c.Limits)
		s.regs[handle] = r
	}
	return r
}

// connection: one socket of a messagebox namespace (the shape of go-messagebox-server
// pkg/handlers/live_socket.go:45-70, AttachWebSockets).
func (s *Service) connection(args ...any) {
	sock, ok := args[0].(*socket.Socket)
	if !ok {
		return
	}
	host := ""
	if r := sock.Request(); r != nil && r.Request() != nil {
		host = r.Request().Host
	}
	handle, ok := s.instanceOf(host, sock.Nsp().Name())
	if !ok {
		livesocket.Drop(sock)
		return
	}
	w, err := s.h.Keys().Wallet(handle)
	if err != nil {
		s.log.Error("live: the instance's wallet", "handle", handle, "error", err)
		livesocket.Drop(sock)
		return
	}
	a, err := livesocket.NewAuthSocket(sock, w, s.sessions)
	if err != nil {
		s.log.Error("live: socket setup failed", "error", err)
		livesocket.Drop(sock)
		return
	}
	reg := s.registry(handle)
	if !reg.Register(a) {
		s.log.Warn("live: refused a socket: at the instance's connection limit, or already gone", "handle", handle)
		livesocket.Drop(sock)
		return
	}
	c := &conn{s: s, handle: handle, a: a, reg: reg, id: string(sock.Id()),
		send:    livesocket.NewMinuteLimiter(reg.Limits().SendRatePerMinute),
		control: livesocket.NewMinuteLimiter(reg.Limits().ControlRatePerMinute),
		rooms:   map[string]key{}}
	a.On("authenticated", c.authenticated)
	a.On("joinRoom", c.joinRoom)
	a.On("leaveRoom", c.leaveRoom)
	a.On("sendMessage", c.sendMessage)
	_ = sock.On("disconnect", func(...any) { c.gone() })
}

// trimmed: s without leading and trailing white space (the TS server's String.prototype.trim test;
// Go's set, which differs from JS's only in U+0085 and U+FEFF).
func trimmed(s string) string { return strings.TrimSpace(s) }
