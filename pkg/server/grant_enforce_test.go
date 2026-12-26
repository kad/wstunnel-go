package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/client"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/tun"
)

var grantTransports = []struct{ name, scheme, mode string }{
	{"websocket", "ws", ""},
	{"rfc6455", "ws", "ws"},
	{"http2", "http", ""},
	{"webtransport", "wts", ""},
}

// grantClient is a client of a server whose provider answers every login with
// rules; the restrictions file allows everything.
func grantClient(t *testing.T, scheme, mode string, rules auth.Grant, configure ...func(*Server)) *client.Client {
	t.Helper()
	_, url := accountingServer(t, scheme, mode, &fakeAccounter{}, func(s *Server) {
		s.rules.providers = []namedProvider{{name: "fake", listed: true}}
		s.rules.backends = []auth.Provider{&recordingProvider{grant: rules}}
		s.rules.Restrictions[0].Match[0] = MatchConfig{Any: true}
		for _, f := range configure {
			f(s)
		}
	})
	return client.NewClient(client.Config{
		ServerURL: url, PathPrefix: "v1", WebsocketProtocol: mode,
		HttpUpgradeCredentials: basicHeader("remote:secret"),
	})
}

// countingEcho echoes TCP and UDP on one port and counts what reaches it.
func countingEcho(t *testing.T) (uint16, *atomic.Int32) {
	t.Helper()
	var reached atomic.Int32
	ln, err := net.Listen("tcp", freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reached.Add(1)
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	_, port := splitPort(t, ln.Addr().String())
	return port, &reached
}

// echoes starts a forward tunnel to host:port and reports whether data comes
// back through it.
func echoes(t *testing.T, c *client.Client, network, host string, port uint16) bool {
	t.Helper()
	local := freeAddr(t)
	p := protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}}
	if network == "udp" {
		p = protocol.LocalProtocol{Udp: &protocol.UdpProtocol{Timeout: &protocol.Duration{Secs: 30}}}
	}
	go c.StartTunnel(&protocol.LocalToRemote{Protocol: p, Local: local, Remote: host, Port: port})
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		conn, err := net.Dial(network, local)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 2)
		if _, err := conn.Write([]byte("hi")); err == nil {
			if _, err := io.ReadFull(conn, buf[:]); err == nil {
				return true
			}
		}
		_ = conn.Close()
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func TestGrantEnforceAllowList(t *testing.T) {
	for _, tr := range grantTransports {
		t.Run(tr.name, func(t *testing.T) {
			open, _ := countingEcho(t)
			closed, reached := countingEcho(t)
			c := grantClient(t, tr.scheme, tr.mode, auth.Grant{Allow: []string{"tunnel tcp *:" + itoa(open)}})
			if !echoes(t, c, "tcp", "127.0.0.1", open) {
				t.Error("the allowed tunnel carries nothing")
			}
			if echoes(t, c, "tcp", "127.0.0.1", closed) || reached.Load() != 0 {
				t.Errorf("a tunnel outside the allow list reached its target %d times", reached.Load())
			}
		})
	}
}

// A name is judged by the address it resolves to.
func TestGrantEnforceDeniedAddresses(t *testing.T) {
	for _, tr := range grantTransports {
		for _, network := range []string{"tcp", "udp"} {
			for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0"} {
				t.Run(tr.name+"/"+network+"/"+host, func(t *testing.T) {
					port, reached := countingEcho(t)
					c := grantClient(t, tr.scheme, tr.mode, auth.Grant{
						Allow: []string{"tunnel tcp *:*", "tunnel udp *:*"},
						Deny: []string{"tunnel tcp 127.0.0.0/8:*", "tunnel tcp [::1/128]:*",
							"tunnel udp 127.0.0.0/8:*", "tunnel udp [::1/128]:*"},
					})
					if echoes(t, c, network, host, port) || reached.Load() != 0 {
						t.Errorf("a denied address was reached %d times", reached.Load())
					}
				})
			}
		}
	}
}

// With deny rules only, the file still decides the rest.
func TestGrantEnforceDenyOnly(t *testing.T) {
	port, _ := countingEcho(t)
	c := grantClient(t, "ws", "", auth.Grant{Deny: []string{"tunnel tcp 10.0.0.0/8:*"}})
	if !echoes(t, c, "tcp", "127.0.0.1", port) {
		t.Error("a destination the file allows was refused")
	}
}

func TestGrantEnforceReverse(t *testing.T) {
	for _, tr := range grantTransports {
		t.Run(tr.name, func(t *testing.T) {
			port, _ := countingEcho(t)
			refused, allowed := freeAddr(t), freeAddr(t)
			_, allowedPort := splitPort(t, allowed)
			c := grantClient(t, tr.scheme, tr.mode, auth.Grant{Allow: []string{"reverse tcp 127.0.0.1:" + itoa(allowedPort)}})
			start := func(bind string) {
				ltr, err := client.ParseTunnelArg("tcp://"+bind+":127.0.0.1:"+itoa(port), true)
				if err != nil {
					t.Fatal(err)
				}
				go c.StartReverseTunnel(ltr)
			}
			listening := func(addr string) bool {
				conn, err := net.Dial("tcp", addr)
				if err == nil {
					_ = conn.Close()
				}
				return err == nil
			}
			start(refused)
			start(allowed)
			waitFor(t, func() bool { return listening(allowed) })
			time.Sleep(300 * time.Millisecond)
			if listening(refused) {
				t.Error("a listener outside the allow list was opened")
			}
		})
	}
}

func TestGrantEnforceTunFlows(t *testing.T) {
	s := NewServer(Config{})
	rules := hardeningRules(t)
	rules.Restrictions = []RestrictionConfig{{Match: []MatchConfig{{Any: true}}, Allow: []AllowConfig{{Tunnel: &AllowTunnelConfig{}}}}}
	flow := func(dst string) tun.Flow {
		return tun.Flow{Network: "tcp", Dst: netip.MustParseAddrPort(dst)}
	}
	held := mustGrant(t, []string{"tunnel tun", "tunnel tcp 10.0.0.0/8:*"}, nil)
	for dst, want := range map[string]bool{"10.1.1.1:80": true, "192.0.2.1:80": false} {
		if got := s.authorizeTunFlow(held, nil, flow(dst)); got != want {
			t.Errorf("held to 10/8, %s = %v", dst, got)
		}
	}
	denied := mustGrant(t, nil, []string{"tunnel tcp 10.0.0.0/8:*"})
	for dst, want := range map[string]bool{"10.1.1.1:80": false, "192.0.2.1:80": true} {
		if got := s.authorizeTunFlow(denied, &rules.Restrictions[0], flow(dst)); got != want {
			t.Errorf("deny only, %s = %v", dst, got)
		}
	}
	if !s.authorizeTunFlow(nil, &rules.Restrictions[0], flow("192.0.2.1:80")) {
		t.Error("without rules of its own, a login lost the file's")
	}
}

func itoa(port uint16) string { return strconv.Itoa(int(port)) }

// switchingProvider refuses everything once revoked is set.
type switchingProvider struct{ revoked atomic.Bool }

func (p *switchingProvider) Authenticate(context.Context, auth.Request) (auth.Grant, error) {
	if p.revoked.Load() {
		return auth.Grant{Deny: []string{"tunnel tcp *:*"}}, nil
	}
	return auth.Grant{}, nil
}

// A change in RADIUS applies from the next tunnel connection, also on a
// WebTransport session that is already open.
func TestGrantEnforceRulesChangeBetweenTunnels(t *testing.T) {
	for _, tr := range grantTransports {
		t.Run(tr.name, func(t *testing.T) {
			port, _ := countingEcho(t)
			provider := &switchingProvider{}
			_, url := accountingServer(t, tr.scheme, tr.mode, &fakeAccounter{}, func(s *Server) {
				s.rules.providers = []namedProvider{{name: "fake", listed: true}}
				s.rules.backends = []auth.Provider{provider}
				s.rules.Restrictions[0].Match[0] = MatchConfig{Any: true}
			})
			c := client.NewClient(client.Config{
				ServerURL: url, PathPrefix: "v1", WebsocketProtocol: tr.mode,
				HttpUpgradeCredentials: basicHeader("remote:secret"),
			})
			if !echoes(t, c, "tcp", "127.0.0.1", port) {
				t.Fatal("no tunnel before the change")
			}
			provider.revoked.Store(true)
			if echoes(t, c, "tcp", "127.0.0.1", port) {
				t.Error("a tunnel opened after the change kept the old rules")
			}
		})
	}
}

// A server tunnel is permitted where the file allows nothing, and only it.
func TestGrantEnforceProvisioned(t *testing.T) {
	for _, tr := range grantTransports {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(tr.name+"/"+network, func(t *testing.T) {
				given, _ := countingEcho(t)
				other, reached := countingEcho(t)
				c := grantClient(t, tr.scheme, tr.mode,
					auth.Grant{Local: []string{network + "://1:127.0.0.1:" + itoa(given)}},
					func(s *Server) { s.rules.Restrictions = nil })
				if !echoes(t, c, network, "127.0.0.1", given) {
					t.Error("the server's tunnel carries nothing")
				}
				if echoes(t, c, network, "127.0.0.1", other) || reached.Load() != 0 {
					t.Errorf("another destination was reached %d times", reached.Load())
				}
			})
		}
	}
}
