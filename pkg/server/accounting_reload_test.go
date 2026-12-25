package server

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/client"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

func admittedTunnels(s *Server) int {
	s.acct.mu.Lock()
	defer s.acct.mu.Unlock()
	return s.acct.admitted
}

// slowProvider answers a login when released, or gives up with its context.
type slowProvider struct {
	asked   atomic.Int32
	release chan struct{}
}

func (p *slowProvider) Authenticate(ctx context.Context, _ auth.Request) error {
	p.asked.Add(1)
	select {
	case <-p.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// loginInProgress returns a server with a client whose login is waiting for the
// provider, and a function that starts another tunnel connection.
func loginInProgress(t *testing.T, scheme, mode string) (*Server, *slowProvider, *countingBackend, *fakeAccounter, func()) {
	t.Helper()
	sink := &fakeAccounter{}
	provider := &slowProvider{release: make(chan struct{})}
	backend := &countingBackend{}
	s, url := accountingServer(t, scheme, mode, sink, func(s *Server) {
		s.rules.providers = []namedProvider{{name: "fake", listed: true}}
		s.rules.backends = []auth.Provider{provider}
		s.rules.Restrictions[0].Match[0] = MatchConfig{Any: true}
		s.backends = []auth.Backend{backend}
	})

	host, port := splitPort(t, echoListener(t).String())
	local := freeAddr(t)
	c := client.NewClient(client.Config{
		ServerURL: url, PathPrefix: "v1", WebsocketProtocol: mode,
		HttpUpgradeCredentials: basicHeader("remote:secret"),
	})
	go c.StartTunnel(&protocol.LocalToRemote{
		Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}},
		Local:    local, Remote: host, Port: port,
	})
	connect := func() {
		var conn net.Conn
		waitFor(t, func() bool {
			var err error
			conn, err = net.Dial("tcp", local)
			return err == nil
		})
		t.Cleanup(func() { _ = conn.Close() })
		_, _ = conn.Write([]byte("x"))
	}
	connect()
	waitFor(t, func() bool { return provider.asked.Load() == 1 })
	return s, provider, backend, sink, connect
}

// A reload closes the server while a login is still being checked: the tunnel
// it admits must still be reported, and no later one may start.
func TestCloseDuringALogin(t *testing.T) {
	for _, tr := range accountingTransports {
		if tr.scheme == "wts" {
			continue // Close takes the WebTransport listener down with it
		}
		t.Run(tr.name, func(t *testing.T) {
			s, provider, backend, sink, connect := loginInProgress(t, tr.scheme, tr.mode)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			if backend.closed.Load() != 0 {
				t.Fatal("the provider was closed during a login")
			}
			connect()
			time.Sleep(200 * time.Millisecond)
			if n := provider.asked.Load(); n != 1 {
				t.Errorf("%d logins checked, want none after Close", n)
			}
			close(provider.release)
			waitFor(t, func() bool {
				starts, _ := sink.records()
				return len(starts) == 1
			})
			if backend.closed.Load() != 0 {
				t.Error("the provider was closed under the admitted tunnel")
			}
		})
	}
}

func TestShutdownAbortsALoginInProgress(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			s, _, _, sink, _ := loginInProgress(t, tr.scheme, tr.mode)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("Shutdown took %v", d)
			}
			if n := admittedTunnels(s); n != 0 {
				t.Errorf("%d requests still running after Shutdown", n)
			}
			if starts, _ := sink.records(); len(starts) != 0 {
				t.Errorf("sessions = %+v, want none", starts)
			}
		})
	}
}

// A reverse request admitted before a reload must not open a listener on the
// closed manager: nothing would ever close it.
func TestClosedReverseManagerOpensNoListener(t *testing.T) {
	m := NewReverseTunnelManager(0, time.Minute)
	m.Close()
	claims := &protocol.JwtTunnelConfig{Remote: "127.0.0.1", Protocol: protocol.LocalProtocol{ReverseTcp: &struct{}{}}}
	if tl, _, err := m.getOrCreateListener(claims); err == nil {
		m.closeTunnelListener(tl, true)
		t.Fatal("a listener was opened after Close")
	}
}
