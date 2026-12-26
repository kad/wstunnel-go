package tester

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/internal/radiusdebug"
)

// The RADIUS tests run real server and client processes against the debugging
// RADIUS server, which knows the users in radiusUsers.

const radiusSecret = "e2e-shared-secret"

var radiusUsers = map[string]string{"alice": "alice-pw", "bob": "bob-token"}

type radiusServer struct {
	addr string

	mu     sync.Mutex
	logins []string // user names of the Access-Requests
	acct   []*radius.Packet
}

// startRadius runs the server of cmd/radius-debug inside the test, and keeps
// the requests it answered.
func startRadius(t *testing.T) *radiusServer { return startRadiusWith(t, nil) }

func startRadiusWith(t *testing.T, allow map[string][]string, configure ...func(*radiusdebug.Server)) *radiusServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	s := &radiusServer{addr: pc.LocalAddr().String()}
	srv := &radiusdebug.Server{
		Secret: []byte(radiusSecret),
		Users:  radiusUsers,
		Allow:  allow,
		Out:    io.Discard,
		Seen: func(p *radius.Packet) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if p.Code == radius.CodeAccessRequest {
				s.logins = append(s.logins, rfc2865.UserName_GetString(p))
			} else {
				s.acct = append(s.acct, p)
			}
		},
	}
	for _, f := range configure {
		f(srv)
	}
	go func() { _ = srv.Serve(pc) }()
	return s
}

func (s *radiusServer) asked(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.logins {
		if strings.EqualFold(u, user) {
			return true
		}
	}
	return false
}

// record waits for the accounting request of a user with the given status.
func (s *radiusServer) record(t *testing.T, user string, status rfc2866.AcctStatusType) *radius.Packet {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s.mu.Lock()
		for _, p := range s.acct {
			if rfc2865.UserName_GetString(p) == user && rfc2866.AcctStatusType_Get(p) == status {
				s.mu.Unlock()
				return p
			}
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no accounting %v for %s", status, user)
		}
	}
}

// restrictions writes a rules file that uses the RADIUS server, with one local
// user, carol, whose token is "carol-token".
func (s *radiusServer) restrictions(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	rules := fmt.Sprintf(`auth_providers: [local, radius]
radius:
  auth_server: %[1]s
  acct_server: %[1]s
  secret: %[2]s
users:
  - name: carol
    token_sha256: "%[3]x"
restrictions:
  - name: all
    match:
      - User: ".+"
    allow:
      - !Tunnel {}
      - !ReverseTunnel {}
`, s.addr, radiusSecret, sha256.Sum256([]byte("carol-token")))
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// daemon is a process whose output is shown only if the test fails.
type daemon struct {
	cmd  *exec.Cmd
	done chan error
}

func startDaemon(t *testing.T, bin string, args ...string) *daemon {
	t.Helper()
	var out bytes.Buffer
	d := &daemon{cmd: exec.Command(bin, args...), done: make(chan error, 1)}
	d.cmd.Env = reverseEnv()
	d.cmd.Stdout, d.cmd.Stderr = &out, &out
	if err := d.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { d.done <- d.cmd.Wait() }()
	t.Cleanup(func() {
		_ = d.cmd.Process.Kill()
		d.done <- <-d.done // wait, and leave the result for another reader
		if t.Failed() {
			t.Logf("%s %s:\n%s", filepath.Base(bin), strings.Join(args, " "), out.String())
		}
	})
	return d
}

func radiusBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "wstunnel-go")
	if out, err := exec.Command("go", "build", "-tags", "radius", "-o", bin, "../../cmd/wstunnel-go").CombinedOutput(); err != nil {
		t.Fatalf("build with RADIUS: %v\n%s", err, out)
	}
	return bin
}

func freePort(t *testing.T) int {
	t.Helper()
	port, err := findFreeTCPPort("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func echoPort(t *testing.T) int {
	t.Helper()
	port := freePort(t)
	stop, err := runEchoServer(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(stop) })
	return port
}

// dialRetry connects to a port that may not be listening yet.
func dialRetry(t *testing.T, port int) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			return c
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func echoes(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		return false
	}
	buf := make([]byte, 5)
	_, err := io.ReadFull(c, buf)
	return err == nil && string(buf) == "hello"
}

// forward starts a client with one forward tunnel to target and returns a
// connection through it.
func forward(t *testing.T, bin, serverURL, prefix, credential string, target int) net.Conn {
	t.Helper()
	local := freePort(t)
	startDaemon(t, bin, "client", "--http-upgrade-path-prefix", prefix, "--http-upgrade-credentials", credential,
		"-L", fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:%d", local, target), serverURL)
	return dialRetry(t, local)
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// checkSession checks the Start and Stop of one closed tunnel that echoed "hello".
func checkSession(t *testing.T, s *radiusServer, user, called string) {
	t.Helper()
	start := s.record(t, user, rfc2866.AcctStatusType_Value_Start)
	stop := s.record(t, user, rfc2866.AcctStatusType_Value_Stop)
	if rfc2866.AcctSessionID_GetString(start) != rfc2866.AcctSessionID_GetString(stop) {
		t.Errorf("%s: Start and Stop have different session ids", user)
	}
	if got := rfc2865.CalledStationID_GetString(stop); got != called {
		t.Errorf("%s: Called-Station-Id = %q, want %q", user, got, called)
	}
	if got := rfc2865.CallingStationID_GetString(stop); got != "127.0.0.1" {
		t.Errorf("%s: Calling-Station-Id = %q", user, got)
	}
	in, out := rfc2866.AcctInputOctets_Get(stop), rfc2866.AcctOutputOctets_Get(stop)
	if in != 5 || out != 5 || rfc2866.AcctTerminateCause_Get(stop) != rfc2866.AcctTerminateCause_Value_UserRequest {
		t.Errorf("%s: Stop has in %d, out %d, cause %v", user, in, out, rfc2866.AcctTerminateCause_Get(stop))
	}
}

func TestRadius(t *testing.T) {
	bin := radiusBinary(t)
	for _, scheme := range []string{"ws", "http"} {
		t.Run(scheme, func(t *testing.T) {
			rs := startRadius(t)
			target := echoPort(t)
			called := fmt.Sprintf("127.0.0.1:%d", target)
			port := freePort(t)
			url := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
			server := startDaemon(t, bin, "server", "--restrict-config", rs.restrictions(t), url)
			if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
				t.Fatal(err)
			}

			for user, login := range map[string]struct{ prefix, credential string }{
				"alice": {"v1", basic("alice", "alice-pw")},
				"bob":   {"v1/bob", "Bearer bob-token"},
				"carol": {"v1/carol", "Bearer carol-token"}, // local
			} {
				c := forward(t, bin, url, login.prefix, login.credential, target)
				if !echoes(c) {
					t.Fatalf("%s: no tunnel", user)
				}
				_ = c.Close()
				checkSession(t, rs, user, called)
			}
			if rs.asked("carol") {
				t.Error("a local user was sent to RADIUS")
			}

			if echoes(forward(t, bin, url, "v1", basic("mallory", "guess"), target)) {
				t.Error("a rejected login got a tunnel")
			}
			if !rs.asked("mallory") {
				t.Error("the rejected login never reached RADIUS")
			}

			// A reverse tunnel also reports who visited.
			listen := freePort(t)
			startDaemon(t, bin, "client", "--http-upgrade-path-prefix", "v1", "--http-upgrade-credentials", basic("alice", "alice-pw"),
				"-R", fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:%d", listen, target), url)
			rs.mu.Lock()
			rs.acct = nil
			rs.mu.Unlock()
			visitor := dialRetry(t, listen)
			if !echoes(visitor) {
				t.Fatal("no reverse tunnel")
			}
			from := visitor.LocalAddr().String()
			_ = visitor.Close()
			reversed := fmt.Sprintf("127.0.0.1:%d", listen)
			checkSession(t, rs, "alice", reversed)
			if got := rfc2869.ConnectInfo_GetString(rs.record(t, "alice", rfc2866.AcctStatusType_Value_Stop)); got != from {
				t.Errorf("Connect-Info = %q, want the visitor %q", got, from)
			}

			// A tunnel still open when the server is told to stop.
			rs.mu.Lock()
			rs.acct = nil
			rs.mu.Unlock()
			if !echoes(forward(t, bin, url, "v1/bob", "Bearer bob-token", target)) {
				t.Fatal("no tunnel")
			}
			if err := server.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			stop := rs.record(t, "bob", rfc2866.AcctStatusType_Value_Stop)
			if cause := rfc2866.AcctTerminateCause_Get(stop); cause != rfc2866.AcctTerminateCause_Value_AdminReboot {
				t.Errorf("cause on shutdown = %v", cause)
			}
			select {
			case err := <-server.done:
				server.done <- err
				if err != nil {
					t.Errorf("server exit: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Error("the server did not stop")
			}
		})
	}
}

// A user's WST-Allow limits them although the file allows everything.
func TestRadiusRules(t *testing.T) {
	bin := radiusBinary(t)
	allowed, refused := echoPort(t), echoPort(t)
	rs := startRadiusWith(t, map[string][]string{"alice": {fmt.Sprintf("tunnel tcp 127.0.0.1:%d", allowed)}})
	port := freePort(t)
	url := fmt.Sprintf("ws://127.0.0.1:%d", port)
	startDaemon(t, bin, "server", "--restrict-config", rs.restrictions(t), url)
	if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if !echoes(forward(t, bin, url, "v1", basic("alice", "alice-pw"), allowed)) {
		t.Error("the allowed tunnel carries nothing")
	}
	if echoes(forward(t, bin, url, "v1", basic("alice", "alice-pw"), refused)) {
		t.Error("a tunnel outside the user's rules works")
	}
}

// A reload replaces the module instance while its tunnel stays up; the exit
// after it must still report that tunnel.
func TestRadiusCaddyReloadThenStop(t *testing.T) {
	caddy := caddyBinary()
	if caddy == "" {
		t.Skip("no Caddy with the wstunnel module: run 'make build-caddy-radius' or set " + tunCaddyEnv)
	}
	if info, err := exec.Command("go", "version", "-m", caddy).Output(); err != nil || !bytes.Contains(info, []byte("layeh.com/radius")) {
		t.Skip("Caddy was built without RADIUS: run 'make build-caddy-radius'")
	}
	bin := radiusBinary(t)
	rs := startRadius(t)
	target := echoPort(t)
	port, admin := freePort(t), freePort(t)
	rules := rs.restrictions(t)
	config := func(ping string) string {
		path := filepath.Join(t.TempDir(), "Caddyfile")
		content := fmt.Sprintf("{\n\tadmin 127.0.0.1:%d\n\tauto_https off\n}\n\nhttp://127.0.0.1:%d {\n\twstunnel {\n\t\trestrict_config %s\n\t\tping_interval %s\n\t}\n}\n",
			admin, port, rules, ping)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	control := func(args ...string) {
		t.Helper()
		cmd := exec.Command(caddy, args...)
		cmd.Env = reverseEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("caddy %s: %v\n%s", args[0], err, out)
		}
	}
	startDaemon(t, caddy, "run", "--config", config("30s"))
	if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	c := forward(t, bin, fmt.Sprintf("ws://127.0.0.1:%d", port), "v1", basic("alice", "alice-pw"), target)
	if !echoes(c) {
		t.Fatal("no tunnel")
	}

	control("reload", "--config", config("31s"), "--address", fmt.Sprintf("127.0.0.1:%d", admin))
	if !echoes(c) {
		t.Fatal("the reload cut the tunnel")
	}
	control("stop", "--address", fmt.Sprintf("127.0.0.1:%d", admin))
	stop := rs.record(t, "alice", rfc2866.AcctStatusType_Value_Stop)
	if cause := rfc2866.AcctTerminateCause_Get(stop); cause != rfc2866.AcctTerminateCause_Value_AdminReboot {
		t.Errorf("cause = %v", cause)
	}
}

// A client that opts in gets the tunnels its login adds; the permission for them
// comes with them.
func TestRadiusServerTunnels(t *testing.T) {
	bin := radiusBinary(t)
	for _, server := range []string{"ws", "http", "caddy"} {
		t.Run(server, func(t *testing.T) {
			target, local, reverse, port := echoPort(t), freePort(t), freePort(t), freePort(t)
			rs := startRadiusWith(t, map[string][]string{"alice": {"tunnel tcp 127.0.0.1:1"}}, func(s *radiusdebug.Server) {
				s.Local = map[string][]string{"alice": {fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:%d", local, target)}}
				s.Remote = map[string][]string{"alice": {fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:%d", reverse, target)}}
			})
			scheme := server
			if server == "caddy" {
				scheme = "ws"
				startRadiusCaddy(t, port, rs.restrictions(t))
			} else {
				startDaemon(t, bin, "server", "--restrict-config", rs.restrictions(t), fmt.Sprintf("%s://127.0.0.1:%d", server, port))
			}
			if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			client := []string{"client", "--http-upgrade-path-prefix", "v1", "--http-upgrade-credentials", basic("alice", "alice-pw")}
			url := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)

			out, err := exec.Command(bin, append(client, url)...).CombinedOutput()
			if err == nil || !bytes.Contains(out, []byte("no tunnels specified")) {
				t.Errorf("without the flag: %v\n%s", err, out)
			}

			startDaemon(t, bin, append(client, "--accept-server-tunnels", url)...)
			if !echoes(dialRetry(t, local)) {
				t.Error("the server's local tunnel carries nothing")
			}
			if !echoes(dialRetry(t, reverse)) {
				t.Error("the server's reverse tunnel carries nothing")
			}
		})
	}
}

// The Rust client knows nothing of server tunnels, and works as before.
func TestRadiusServerTunnelsRustClient(t *testing.T) {
	rust, err := exec.LookPath("wstunnel")
	if err != nil {
		t.Skip("no Rust wstunnel on PATH")
	}
	bin := radiusBinary(t)
	target, local, port := echoPort(t), freePort(t), freePort(t)
	rs := startRadiusWith(t, nil, func(s *radiusdebug.Server) {
		s.Local = map[string][]string{"alice": {"socks5://127.0.0.1:1"}}
	})
	url := fmt.Sprintf("ws://127.0.0.1:%d", port)
	startDaemon(t, bin, "server", "--restrict-config", rs.restrictions(t), url)
	if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	startDaemon(t, rust, "client", "--http-upgrade-path-prefix", "v1", "--http-upgrade-credentials", "alice:alice-pw",
		"-L", fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:%d", local, target), url)
	if !echoes(dialRetry(t, local)) {
		t.Error("the Rust client's own tunnel carries nothing")
	}
}

// startRadiusCaddy runs Caddy with the module and RADIUS on port, or skips.
func startRadiusCaddy(t *testing.T, port int, rules string) {
	t.Helper()
	caddy := caddyBinary()
	if caddy == "" {
		t.Skip("no Caddy with the wstunnel module: run 'make build-caddy-radius' or set " + tunCaddyEnv)
	}
	if info, err := exec.Command("go", "version", "-m", caddy).Output(); err != nil || !bytes.Contains(info, []byte("layeh.com/radius")) {
		t.Skip("Caddy was built without RADIUS: run 'make build-caddy-radius'")
	}
	path := filepath.Join(t.TempDir(), "Caddyfile")
	content := fmt.Sprintf("{\n\tadmin off\n\tauto_https off\n}\n\nhttp://127.0.0.1:%d {\n\twstunnel {\n\t\trestrict_config %s\n\t}\n}\n", port, rules)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	startDaemon(t, caddy, "run", "--config", path)
}
