// Command skein-messagebox: the skein host (gohost/host) with the messagebox's live channel beside
// its front — the Socket.IO endpoint the stock @bsv/message-box-client gets new deliveries from.
//
//	skein-messagebox run [-home DIR] [-listen ADDR] [flags]   serve (the stock `skein run` flags)
//	skein-messagebox version                                  what this binary is
//
// An instance is made with the stock `skein create -home DIR <handle> <image>` against this binary's
// home (the admin socket is the host's); for a messagebox, the image is skein-messagebox's image/.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/shruggr/skein/gohost/auth"
	"github.com/shruggr/skein/gohost/boot"
	"github.com/shruggr/skein/gohost/engine/wazero"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/kernelwasm"
	"github.com/shruggr/skein/gohost/pool"

	"github.com/shruggr/skein-messagebox/server/live"
)

// stopGrace: how long a stop lets requests in flight finish before their connections are closed.
const stopGrace = 10 * time.Second

const usage = `usage:
  skein-messagebox run [-home DIR] [flags]   serve this home (skein-messagebox run -h for the flags)
  skein-messagebox version                   print what this binary is
make an instance with the stock binary: skein create -home DIR <handle> <image>
`

func main() { os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr)) }

func cli(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return run(args[1:], stderr)
	case "version":
		return version(stdout)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "skein-messagebox: unknown command %q\n%s", args[0], usage)
	return 2
}

// defaultHome: SKEIN_HOME, else ~/.skein-messagebox: this host's own home, since each purpose-built skein host has
// its own keys (the stock binary's is ~/.skein).
func defaultHome() string {
	if h := os.Getenv("SKEIN_HOME"); h != "" {
		return h
	}
	d, err := os.UserHomeDir()
	if err != nil {
		return ".skein-messagebox"
	}
	return filepath.Join(d, ".skein-messagebox")
}

// run: the flags and the signal handling are copied from skein's gohost/cmd/skein/main.go (run),
// same names and defaults; what differs is the listener: the host starts without one, and this
// binary serves the live channel at /socket.io/ beside the front on the host's own http.Server.
func run(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	fl.SetOutput(stderr)
	home := fl.String("home", defaultHome(), "the home: store/, master.key, host.sock (SKEIN_HOME)")
	listen := fl.String("listen", "127.0.0.1:8080", "the HTTP address")
	node := fl.String("node", boot.DefaultNode, "the chain node's handle")
	nodeImage := fl.String("node-image", "", "on a home with no node: the image it is made from; none: the host runs no chain node")
	domain := fl.String("domain", "localhost", "the domain written into every new instance's genesis")
	kernels := fl.Int("kernels", runtime.GOMAXPROCS(0), "kernels running at once (the pool's size)")
	kernelMemory := fl.Int("kernel-memory", pool.DefaultMaxMemory, "bytes of wasm memory past which a kernel is not reused")
	cache := fl.Int64("cache", host.DefaultCache, "bytes of the store's block cache")
	maxBody := fl.Int64("max-body", front.DefaultMaxBody, "the largest request body, bytes")
	answerWait := fl.Duration("answer-wait", front.DefaultAnswerWait, "how long a request waits for its answer after the commit, then 202")
	requestTimeout := fl.Duration("request-timeout", front.DefaultRequestTimeout, "the whole request")
	maxSessions := fl.Int("max-sessions", auth.DefaultMaxSessions, "BRC-103 sessions kept over the host; past it the least recently used goes")
	maxPerInstance := fl.Int("max-sessions-per-instance", auth.DefaultMaxPerInstance, "BRC-103 sessions kept per instance")
	sessionIdle := fl.Duration("session-idle", auth.DefaultSessionIdle, "a BRC-103 session not used for this long is forgotten")
	level := fl.String("log-level", "info", "debug, info, warn or error")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "skein-messagebox run: unexpected %q\n", fl.Arg(0))
		return 2
	}
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(*level)); err != nil {
		fmt.Fprintf(stderr, "skein-messagebox run: -log-level: %v\n", err)
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: lv}))

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	starting := make(chan struct{})
	go func() { // a signal during the start ends it
		select {
		case <-sig:
			log.Info("a signal during the start: stopping it")
			cancel()
		case <-starting:
		}
	}()
	svc := live.New(live.Config{Log: log})
	h, err := host.Start(ctx, host.Config{Home: *home, Node: *node, NodeImage: *nodeImage, Domain: *domain,
		Kernels: *kernels, KernelMemory: *kernelMemory, Cache: *cache, MaxBody: *maxBody,
		AnswerWait: *answerWait, RequestTimeout: *requestTimeout, Log: log,
		MaxSessions: *maxSessions, MaxSessionsPerInstance: *maxPerInstance, SessionIdle: *sessionIdle,
		Notices: svc.Notices})
	close(starting)
	if err != nil {
		log.Error("not started", "error", err)
		return 1
	}
	sockets, err := svc.Start(h)
	if err != nil {
		log.Error("not started: the live channel", "error", err)
		stopHost(h, log)
		return 1
	}
	mux := http.NewServeMux()
	mux.Handle(live.Path, sockets)
	mux.Handle("/", h.Front())
	srv := h.Server(mux)
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Error("not started: listening", "addr", *listen, "error", err)
		svc.Close()
		stopHost(h, log)
		return 1
	}
	go srv.Serve(l)
	log.Info("listening", "addr", l.Addr().String(), "home", *home, "live", live.Path)

	<-sig
	log.Info("stopping (a second signal exits at once)")
	go func() {
		<-sig
		log.Warn("second signal: exiting now; the next start finishes what was half-done")
		os.Exit(1)
	}()
	sctx, scancel := context.WithTimeout(context.Background(), stopGrace)
	defer scancel()
	// The stop order: the sockets (the server's Shutdown does not track upgraded connections) and
	// the followers; the front's waits; the HTTP server; the host.
	svc.Close()
	h.Front().Stopping()
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("the grace ended with requests in flight; closing their connections", "error", err)
		srv.Close()
	}
	if err := h.Stop(sctx); err != nil {
		log.Error("stopped with an error", "error", err)
		return 1
	}
	return 0
}

func stopHost(h *host.Host, log *slog.Logger) {
	sctx, scancel := context.WithTimeout(context.Background(), stopGrace)
	defer scancel()
	if err := h.Stop(sctx); err != nil {
		log.Error("stopped with an error", "error", err)
	}
}

// version: as the stock binary's (gohost/cmd/skein/main.go version).
func version(stdout io.Writer) int {
	rev, modified := "(devel)", ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					modified = " (modified)"
				}
			}
		}
	}
	rt := wazero.New(wazero.Options{})
	name := rt.Name()
	rt.Close()
	fmt.Fprintf(stdout, "skein-messagebox %s%s\nkernel sha256 %s\nengine %s\n%s %s/%s\n", rev, modified, kernelwasm.SHA256(), name, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return 0
}
