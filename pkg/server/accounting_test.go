package server

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/client"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/tunnel"
)

// fakeAccounter keeps the records it is given.
type fakeAccounter struct {
	mu            sync.Mutex
	starts, stops []auth.Record
}

func (f *fakeAccounter) Start(r auth.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, r)
}

func (f *fakeAccounter) Stop(r auth.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, r)
}

func (f *fakeAccounter) records() (starts, stops []auth.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]auth.Record(nil), f.starts...), append([]auth.Record(nil), f.stops...)
}

// waitStop returns the only session's Stop record.
func (f *fakeAccounter) waitStop(t *testing.T) auth.Record {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		starts, stops := f.records()
		if len(stops) > 0 {
			if len(starts) != 1 || len(stops) != 1 || starts[0].SessionID != stops[0].SessionID {
				t.Fatalf("records: starts %+v, stops %+v", starts, stops)
			}
			return stops[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no Stop record; starts %+v", starts)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTrackerSession(t *testing.T) {
	sink := &fakeAccounter{}
	tr := newTracker([]auth.Accounter{sink})
	a := tr.begin("fkzl", "10.0.0.1:5", "host:22", "")

	client, server := net.Pipe()
	c := a.conn(server)
	go func() {
		_, _ = client.Write([]byte("abc"))
		_, _ = io.ReadFull(client, make([]byte, 2))
		_ = client.Close()
	}()
	if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("de")); err != nil {
		t.Fatal(err)
	}

	idle := false
	tr.whenIdle(func() { idle = true })
	if idle {
		t.Fatal("idle with a session open")
	}
	a.end(auth.CauseUserRequest)
	a.end(auth.CauseAdminReboot)
	got := sink.waitStop(t)
	// The wrapped side is the target: what is read from it goes to the client.
	if got.OutOctets != 3 || got.InOctets != 2 || got.Cause != auth.CauseUserRequest {
		t.Fatalf("Stop = %+v", got)
	}
	if !idle || len(got.SessionID) != 32 {
		t.Fatalf("idle = %v, SessionID = %q", idle, got.SessionID)
	}
}

func TestTrackerWithoutSinksPassesThrough(t *testing.T) {
	a := newTracker(nil).begin("u", "", "", "")
	c, _ := net.Pipe()
	if a.conn(c) != c {
		t.Fatal("conn was wrapped with no accounting")
	}
	a.end(auth.CauseUserRequest)
}

func TestCountedConnKeepsDatagramSemantics(t *testing.T) {
	a := newTracker([]auth.Accounter{&fakeAccounter{}}).begin("u", "", "", "")
	udp, err := net.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	if !tunnel.IsPacket(a.conn(udp)) {
		t.Fatal("a wrapped UDP socket lost its datagram boundaries")
	}
	tcp, other := net.Pipe()
	defer func() { _, _ = tcp.Close(), other.Close() }()
	if tunnel.IsPacket(a.conn(tcp)) {
		t.Fatal("a wrapped stream became a datagram socket")
	}
}

// accountingServer starts a server for one user that reports to sink, and
// returns the URL for a client of the given transport. setup changes the server
// before it starts.
func accountingServer(t *testing.T, scheme, mode string, sink *fakeAccounter, setup ...func(*Server)) (*Server, string) {
	t.Helper()
	cfg := Config{WebsocketProtocol: mode}
	var addr string
	if scheme == "wts" {
		addr = freeAddr(t)
		dir := t.TempDir()
		cfg.TlsCertificate, cfg.TlsPrivateKey = filepath.Join(dir, "crt"), filepath.Join(dir, "key")
		writeSelfSigned(t, cfg.TlsCertificate, cfg.TlsPrivateKey, "localhost")
		// The scheme is what makes the server listen for WebTransport.
		cfg.ListenAddr = "wts://" + addr
	}
	s := NewServer(cfg)
	rules := hardeningRules(t)
	rules.Restrictions = []RestrictionConfig{{
		Match: []MatchConfig{{User: regexp.MustCompile("^fkzl$")}},
		Allow: []AllowConfig{{Tunnel: &AllowTunnelConfig{}, ReverseTunnel: &AllowReverseTunnelConfig{}}},
	}}
	s.SetRules(rules)
	s.acct = newTracker([]auth.Accounter{sink})
	s.rvMgr.acct = s.acct
	for _, f := range setup {
		f(s)
	}
	if scheme != "wts" {
		// A server the test can stop, so clients left running reach nothing.
		// Cleanups run last first: the tunnels are ended, then the server.
		url := scheme + "://" + stoppableServer(t, s)
		t.Cleanup(func() { _ = s.Close() })
		return s, url
	}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Start() }()
	waitFor(t, func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	return s, scheme + "://" + addr
}

// stoppableServer is startTunServer that cuts the open connections when the test
// ends: a forward tunnel over HTTP/2 lasts as long as its client, which these
// tests cannot stop.
func stoppableServer(t *testing.T, s *Server) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(s.mux)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(func() {
		_ = srv.Config.Close()
		srv.Close()
	})
	return strings.TrimPrefix(srv.URL, "http://")
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
	}
}

func accountingClient(url, mode string) *client.Client {
	return client.NewClient(client.Config{
		ServerURL:              url,
		PathPrefix:             "v1",
		WebsocketProtocol:      mode,
		HttpUpgradeCredentials: basicHeader("fkzl:pw"),
	})
}

// freeAddr returns an address free for both TCP and UDP: a WebTransport server
// needs the two.
func freeAddr(t *testing.T) string {
	t.Helper()
	for {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", ln.Addr().String())
		_ = ln.Close()
		if err == nil {
			_ = pc.Close()
			return ln.Addr().String()
		}
	}
}

var accountingTransports = []struct {
	name, scheme, mode string
	udp                bool // the transport keeps datagram boundaries
}{
	{"websocket", "ws", "rust", true},
	{"rfc6455", "ws", "ws", true},
	{"http2", "http", "rust", false},
	{"webtransport", "wts", "rust", true},
}

func splitPort(t *testing.T, addr string) (string, uint16) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(n)
}

func checkStop(t *testing.T, got auth.Record, destination string, in, out uint64) {
	t.Helper()
	if got.User != "fkzl" || !strings.HasPrefix(got.ClientAddr, "127.0.0.1:") || got.Destination != destination {
		t.Fatalf("Stop = %+v, want user fkzl, a loopback client, destination %s", got, destination)
	}
	if got.InOctets != in || got.OutOctets != out {
		t.Fatalf("octets in %d out %d, want %d and %d", got.InOctets, got.OutOctets, in, out)
	}
}

func TestForwardTCPAccounting(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			echo := echoListener(t).String()
			host, port := splitPort(t, echo)
			_, url := accountingServer(t, tr.scheme, tr.mode, sink)
			local := freeAddr(t)
			go accountingClient(url, tr.mode).StartTunnel(&protocol.LocalToRemote{
				Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}},
				Local:    local, Remote: host, Port: port,
			})
			var c net.Conn
			waitFor(t, func() bool {
				var err error
				c, err = net.Dial("tcp", local)
				return err == nil
			})
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			checkStop(t, sink.waitStop(t), echo, 5, 5)
		})
	}
}

func udpEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestForwardUDPAccounting(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			echo := udpEcho(t)
			host, port := splitPort(t, echo)
			s, url := accountingServer(t, tr.scheme, tr.mode, sink)
			local := freeAddr(t)
			go accountingClient(url, tr.mode).StartTunnel(&protocol.LocalToRemote{
				Protocol: protocol.LocalProtocol{Udp: &protocol.UdpProtocol{Timeout: protocol.NewDuration(time.Second)}},
				Local:    local, Remote: host, Port: port,
			})
			c, err := net.Dial("udp", local)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			// The client's listener may not be up yet, so repeat the first
			// datagram until it is answered.
			buf := make([]byte, 65536)
			sent, echoed := uint64(0), uint64(0)
			waitFor(t, func() bool {
				if _, err := c.Write([]byte("x")); err == nil {
					sent++
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, err := c.Read(buf)
				echoed += uint64(n)
				return err == nil
			})
			// Take the answers to any repeats, so they are not mistaken below.
			for {
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, err := c.Read(buf)
				if err != nil {
					break
				}
				echoed += uint64(n)
			}
			sizes := []int{0, 40000}
			if !tr.udp {
				sizes = []int{100} // no boundaries to check, only the count
			}
			for _, size := range sizes {
				msg := bytes.Repeat([]byte("y"), size)
				if _, err := c.Write(msg); err != nil {
					t.Fatal(err)
				}
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := c.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], msg) {
					t.Fatalf("datagram of %d bytes came back as %d bytes: %v", size, n, err)
				}
				sent += uint64(size)
				echoed += uint64(size)
			}
			// The Go client keeps a UDP tunnel open while it runs, so the
			// session is ended here, once the last write has been counted.
			time.Sleep(100 * time.Millisecond)
			s.acct.endAll(auth.CauseAdminReboot)
			// Repeats sent before the client listened may never have left it.
			got := sink.waitStop(t)
			if got.InOctets > sent {
				t.Fatalf("In = %d, more than the %d sent", got.InOctets, sent)
			}
			checkStop(t, got, echo, echoed, echoed)
		})
	}
}

func TestTunAccounting(t *testing.T) {
	sink := &fakeAccounter{}
	s := NewServer(Config{EnableTun: true})
	s.SetRules(tunRules(t, tunLoopbackRules))
	s.acct = newTracker([]auth.Accounter{sink})
	pc, err := dialTunWST(t, startTunServer(t, s), tunToken(t, 1400))
	if err != nil {
		t.Fatal(err)
	}
	// An IPv4 header of 20 bytes addressed nowhere: counted, then dropped.
	packet := append([]byte{0x45, 0, 0, 20}, make([]byte, 16)...)
	if err := pc.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = pc.Close()
	got := sink.waitStop(t)
	if got.InOctets != 20 || got.Destination != "tun" {
		t.Fatalf("Stop = %+v, want In 20 to tun", got)
	}
}

func TestFailedDialIsNotASession(t *testing.T) {
	sink := &fakeAccounter{}
	_, url := accountingServer(t, "ws", "rust", sink)
	host, port := splitPort(t, freeAddr(t)) // nothing listens here
	local := freeAddr(t)
	go accountingClient(url, "rust").StartTunnel(&protocol.LocalToRemote{
		Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}},
		Local:    local, Remote: host, Port: port,
	})
	var c net.Conn
	waitFor(t, func() bool {
		var err error
		c, err = net.Dial("tcp", local)
		return err == nil
	})
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Read(make([]byte, 1)) // ends when the server gives up
	if starts, _ := sink.records(); len(starts) != 0 {
		t.Fatalf("records for a failed dial: %+v", starts)
	}
}
