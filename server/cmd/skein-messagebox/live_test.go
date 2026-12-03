package main

// THE PROOF against the BUILT binary: skein-messagebox built here (CGO_ENABLED=0), an instance made
// with the STOCK `skein create` (built from the gohost this module is replaced to) against its home,
// then the stock clients unmodified (testdata/live.mjs): the stock @bsv/message-box-client from
// SKEIN_NODE_MODULES (and, with SKEIN_1SAT_SDK_DIR, that checkout's install too) and 1sat-sdk's relay.
// After the binary stops, its home is opened here and the instance's `in` facts counted.
//
// The clients reach the binary through a TLS proxy of this test at https://accounts.localhost:<port>
// (its own CA, given to node as NODE_EXTRA_CA_CERTS): the stock socket client accepts cleartext only
// at exactly localhost, 127.0.0.1 and [::1], and the stock HTTP client shakes hands at the origin's
// /.well-known/auth, which names an instance only by host name — no cleartext URL serves both.
//
// SKEIN_NODE_MODULES: a node_modules holding @bsv/sdk, @bsv/message-box-client, @ipld/dag-cbor and
// multiformats; unset: SKIPPED; set but unusable: FAILED. SKEIN_1SAT_SDK_DIR: a 1sat-sdk checkout,
// used read only; unset: the relay and the second install are SKIPPED and say so; set but unusable:
// FAILED. The app is this repository's own: no zig-out/dist/messagebox → FAILED (run zig build dist).
// SKEIN_ONBOARD_DIR: a skein-onboard folder (etc/app.json, bin/onboard.wasm, zig-out/dist/onboard): the
// instance installs it beside the messagebox and the listeners are hosted by registering through it (MB2;
// the binary's answer wait 200 ms: a registration with no certifier answers 202 when it ends); unset:
// SKIPPED naming it; set but unusable: FAILED.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/pool"
)

const (
	nodeModulesEnv = "SKEIN_NODE_MODULES"
	oneSatEnv      = "SKEIN_1SAT_SDK_DIR"
	instance       = "accounts"
)

func tmp(t *testing.T) string {
	root := os.Getenv("TMPDIR")
	if root == "" {
		root = "/var/tmp"
	}
	d, err := os.MkdirTemp(root, "skein-messagebox-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// clients: node, SKEIN_NODE_MODULES, SKEIN_1SAT_SDK_DIR ("" when unset) — or skip / fail.
func clients(t *testing.T) (node, modules, oneSat string) {
	t.Helper()
	modules = os.Getenv(nodeModulesEnv)
	if modules == "" {
		t.Skipf("%s is not set: set it to a node_modules directory holding @bsv/sdk and @bsv/message-box-client to run this test", nodeModulesEnv)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("%s=%s but no node on PATH: %v", nodeModulesEnv, modules, err)
	}
	for _, p := range []string{"@bsv/sdk", "@bsv/message-box-client", "@ipld/dag-cbor", "multiformats"} {
		if _, err := os.Stat(filepath.Join(modules, p, "package.json")); err != nil {
			t.Fatalf("%s=%s: no %s there: %v", nodeModulesEnv, modules, p, err)
		}
	}
	oneSat = os.Getenv(oneSatEnv)
	if oneSat == "" {
		t.Run("1sat-sdk", func(t *testing.T) {
			t.Skipf("%s is not set: the 1sat-sdk relay and the stock client of its install are not run", oneSatEnv)
		})
		return node, modules, ""
	}
	for _, p := range []string{"packages/actions/src/metanet/relay.ts", "packages/actions/node_modules/@bsv/message-box-client/package.json"} {
		if _, err := os.Stat(filepath.Join(oneSat, p)); err != nil {
			t.Fatalf("%s=%s: no %s there: %v", oneSatEnv, oneSat, p, err)
		}
	}
	return node, modules, oneSat
}

func goBuild(t *testing.T, dir, out, pkg string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s in %s: %v\n%s", pkg, dir, err, b)
	}
}

// gohostDir: the folder the gohost module is replaced to.
func gohostDir(t *testing.T) string {
	t.Helper()
	b, err := exec.Command("go", "list", "-m", "-json", "github.com/shruggr/skein/gohost").Output()
	if err != nil {
		t.Fatalf("go list -m gohost: %v", err)
	}
	var m struct {
		Dir     string
		Replace *struct{ Dir string }
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Replace != nil && m.Replace.Dir != "" {
		return m.Replace.Dir
	}
	return m.Dir
}

type proc struct {
	cmd  *exec.Cmd
	mu   sync.Mutex
	log  strings.Builder
	done chan error
}

func (p *proc) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.Write(b)
}

func (p *proc) logs() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.String()
}

func start(t *testing.T, bin string, args ...string) *proc {
	t.Helper()
	p := &proc{cmd: exec.Command(bin, args...), done: make(chan error, 1)}
	p.cmd.Stdout, p.cmd.Stderr = p, p
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(func() {
		if p.cmd.ProcessState == nil {
			p.cmd.Process.Kill()
			<-p.done
		}
	})
	return p
}

func (p *proc) wait(t *testing.T) int {
	t.Helper()
	select {
	case err := <-p.done:
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(30 * time.Second):
		t.Fatalf("the binary did not stop\n%s", p.logs())
		return -1
	}
}

// tlsProxy: https at 127.0.0.1:<port> for accounts.localhost, proxying to target (the Host kept, the
// WebSocket upgrade carried by httputil.ReverseProxy); the CA's PEM file for node.
func tlsProxy(t *testing.T, target string) (port, caFile string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "skein-messagebox test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: instance + ".localhost"},
		DNSNames: []string{instance + ".localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(tmp(t), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://" + target)
	ts := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(u))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	_, port, _ = net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	return port, caFile
}

type liveOut struct {
	PathForm string `json:"pathForm"`
	Relay    *struct {
		File, Sha256, Sdk string
	} `json:"relay"`
	Runs []struct {
		Install, Client, Sdk, Authsocket string
		A, B                             string
		JoinFailed                       map[string]any `json:"joinFailed"`
		Ack                              map[string]any `json:"ack"`
		LiveSendMs                       int            `json:"liveSendMs"`
		Pushed                           []struct {
			ID     string `json:"id"`
			Sender string `json:"sender"`
			Body   string `json:"body"`
		} `json:"pushed"`
		RelayID         string `json:"relayId"`
		ListedBeforeAck int    `json:"listedBeforeAck"`
	} `json:"runs"`
}

func TestBinaryLive(t *testing.T) {
	node, modules, oneSat := clients(t)
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "zig-out", "dist", "messagebox", "etc", "app.json")); err != nil {
		t.Fatalf("no zig-out/dist/messagebox in %s (run `zig build dist` there): %v", root, err)
	}
	img := hostedImage(t, root, onboardApp(t), filepath.Join(root, "zig-out", "dist", "messagebox"))
	dir := tmp(t)
	bin := filepath.Join(dir, "skein-messagebox")
	goBuild(t, ".", bin, ".")
	stock := filepath.Join(dir, "skein")
	goBuild(t, gohostDir(t), stock, "./cmd/skein")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	home := filepath.Join(dir, "home")
	p := start(t, bin, "run", "-home", home, "-listen", addr, "-answer-wait", "200ms")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the binary did not listen\n%s", p.logs())
		}
	}
	if out, err := exec.Command(stock, "create", "-home", home, instance, img).CombinedOutput(); err != nil || !strings.Contains(string(out), `"handle":"accounts"`) {
		t.Fatalf("skein create: %v %s", err, out)
	}
	port, caFile := tlsProxy(t, addr)

	args := []string{filepath.Join("testdata", "live.mjs"), "https://" + instance + ".localhost:" + port, "http://" + addr + "/@" + instance, modules}
	if oneSat != "" {
		args = append(args, oneSat)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, args...)
	cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+caFile)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("the clients: %v\n%s\nthe binary:\n%s", err, stderr.String(), p.logs())
	}
	var out liveOut
	if err := json.Unmarshal(stdout, &out); err != nil {
		t.Fatalf("the clients said %q: %v\n%s", stdout, err, stderr.String())
	}
	t.Logf("the clients: %s", stdout)

	wantRuns := 1
	if oneSat != "" {
		wantRuns = 2
	}
	if len(out.Runs) != wantRuns {
		t.Fatalf("runs %d, want %d", len(out.Runs), wantRuns)
	}
	if out.PathForm == "" {
		t.Fatal("the path-named origin's send did not fail")
	}
	perRun := 3 // live 1, live 3, offline 1
	for _, r := range out.Runs {
		want := []string{"live 1", "live 3"}
		if oneSat != "" {
			want = []string{"live 1", `{"amount":1,"note":"m1"}`, "live 3"}
		}
		if len(r.Pushed) != len(want) {
			t.Fatalf("%s: pushed %v", r.Install, r.Pushed)
		}
		for i, w := range want {
			if r.Pushed[i].Body != w && !(i == 1 && oneSat != "" && sameJSON(r.Pushed[i].Body, w)) {
				t.Errorf("%s: push %d body %q, want %q", r.Install, i, r.Pushed[i].Body, w)
			}
		}
		if r.Ack["status"] != "error" || r.Ack["code"] != "ERR_SEND_REQUIRES_AUTHFETCH" {
			t.Errorf("%s: ack %v", r.Install, r.Ack)
		}
		if r.JoinFailed["code"] != "ERR_WEBSOCKET_ROOM_NOT_OWNED" {
			t.Errorf("%s: joinFailed %v", r.Install, r.JoinFailed)
		}
		t.Logf("%s: @bsv/message-box-client %s, @bsv/sdk %s, @bsv/authsocket-client %s; the live send fell back in %d ms", r.Install, r.Client, r.Sdk, r.Authsocket, r.LiveSendMs)
	}
	if out.Relay != nil {
		t.Logf("relay %s sha256 %s on @bsv/sdk %s", out.Relay.File, out.Relay.Sha256, out.Relay.Sdk)
	}
	t.Logf("the path-named origin: %s", out.PathForm)

	p.cmd.Process.Signal(syscall.SIGTERM)
	if code := p.wait(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, p.logs())
	}

	// The binary's home: one `in` fact per accepted send.
	h, err := host.Start(context.Background(), host.Config{Home: home, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer scancel()
		if err := h.Stop(sctx); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	count := func(prefix string) int {
		var n int
		if err := h.Pool().View(context.Background(), instance, func(c *pool.Call) error {
			r, err := c.Op("events", map[string]any{"prefix": prefix})
			if err != nil {
				return err
			}
			v, err := r.Value()
			if err != nil {
				return err
			}
			n = len(v.([]any))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ins := count("messagebox/in/")
	// The listeners are hosted: the onboard app's key fact, one per install's listener.
	if keys := count("onboard/key/"); keys != wantRuns {
		t.Fatalf("onboard/key facts %d, want %d", keys, wantRuns)
	}
	want := perRun * wantRuns
	if oneSat != "" {
		want += wantRuns
	}
	if ins != want {
		t.Fatalf("in facts %d, want %d", ins, want)
	}
}

// onboardEnv: the skein-onboard folder the listeners register through.
const onboardEnv = "SKEIN_ONBOARD_DIR"

// onboardApp: a copy of SKEIN_ONBOARD_DIR's zig-out/dist/onboard with its config.onboard written for the
// test (next has no install-time config) — or skip (unset) / fail (unusable). (A copy of server/live's
// test helper: package main cannot import that package's test code.)
func onboardApp(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(onboardEnv)
	if dir == "" {
		t.Skipf("%s is not set: set it to a skein-onboard folder (etc/app.json, bin/onboard.wasm, zig-out/dist/onboard) to run this test (its listeners are hosted by registering through the onboard app)", onboardEnv)
	}
	for _, f := range []string{"etc/app.json", "bin/onboard.wasm", "zig-out/dist/onboard/etc/app.json"} {
		if info, err := os.Stat(filepath.Join(dir, f)); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s=%s: %s is not a file there (%v)", onboardEnv, dir, f, err)
		}
	}
	app := filepath.Join(t.TempDir(), "onboard")
	if err := os.CopyFS(app, os.DirFS(filepath.Join(dir, "zig-out", "dist", "onboard"))); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(app, "etc", "app.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	// Without `messagebox` every registration is 503 ERR_NO_MESSAGEBOX.
	m["config"] = map[string]any{"onboard": map[string]any{"domain": "localhost", "origin": "https://accounts.localhost",
		"messagebox": "https://accounts.localhost/messagebox"}}
	if b, err = json.MarshalIndent(m, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return app
}

// hostedImage: this repository's image rows (image/etc/routes.json and config.json) with apps.json
// installing skein-onboard and the messagebox.
func hostedImage(t *testing.T, root, onboard, messagebox string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "image")
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"routes.json", "config.json"} {
		b, err := os.ReadFile(filepath.Join(root, "image", "etc", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "etc", f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]any{"install": []string{onboard, messagebox}})
	if err := os.WriteFile(filepath.Join(dir, "etc", "apps.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func sameJSON(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return string(xb) == string(yb)
}

// The commands.
func TestCommands(t *testing.T) {
	var o, e strings.Builder
	if cli([]string{"create", "x", "y"}, &o, &e) != 2 || !strings.Contains(e.String(), "unknown command") {
		t.Fatalf("create: %q", e.String())
	}
	if cli(nil, &o, &e) != 2 {
		t.Fatal("no command")
	}
	o.Reset()
	if cli([]string{"version"}, &o, &e) != 0 || !strings.HasPrefix(o.String(), "skein-messagebox ") {
		t.Fatalf("version: %q", o.String())
	}
}
