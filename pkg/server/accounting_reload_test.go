package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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

func (p *slowProvider) Authenticate(ctx context.Context, _ auth.Request) (auth.Grant, error) {
	p.asked.Add(1)
	select {
	case <-p.release:
		return auth.Grant{}, nil
	case <-ctx.Done():
		return auth.Grant{}, ctx.Err()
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

// lingeringProvider takes a moment to return after its context is canceled.
type lingeringProvider struct{ asked, finished atomic.Bool }

func (p *lingeringProvider) Authenticate(ctx context.Context, _ auth.Request) (auth.Grant, error) {
	p.asked.Store(true)
	<-ctx.Done()
	time.Sleep(200 * time.Millisecond)
	p.finished.Store(true)
	return auth.Grant{}, ctx.Err()
}

// orderBackend records whether it was closed before the login had returned.
type orderBackend struct {
	p             *lingeringProvider
	closed, early atomic.Bool
}

func (b *orderBackend) Close(context.Context) error {
	b.early.Store(!b.p.finished.Load())
	b.closed.Store(true)
	return nil
}

// A login that outlasts the shutdown deadline: Shutdown gives up on time, and
// the provider is closed only once the login has returned.
func TestProviderStaysOpenForALoginPastTheShutdownDeadline(t *testing.T) {
	for name, sinks := range map[string][]auth.Accounter{
		"accounting":         {&fakeAccounter{}},
		"without accounting": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := NewServer(Config{})
			provider := &lingeringProvider{}
			backend := &orderBackend{p: provider}
			rules := hardeningRules(t)
			rules.providers = []namedProvider{{name: "fake", listed: true}}
			rules.backends = []auth.Provider{provider}
			s.SetRules(rules)
			s.backends = []auth.Backend{backend}
			s.acct = newTracker(sinks)

			login := httptest.NewRequest(http.MethodGet, "/v1/events", nil)
			login.Header.Set("Authorization", basicHeader("remote:secret"))
			go func() { _, _, _ = s.authenticate(login) }()
			waitFor(t, provider.asked.Load)

			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if err := s.Shutdown(ctx); err == nil {
				t.Error("Shutdown reported success with a login still running")
			}
			waitFor(t, backend.closed.Load)
			if backend.early.Load() {
				t.Error("the provider was closed during a login")
			}
		})
	}
}

// Without accounting, Shutdown still cancels the logins in progress and waits
// for them, but not for the tunnels already established.
func TestShutdownWaitsForLoginsWithoutAccounting(t *testing.T) {
	s := NewServer(Config{})
	provider := &lingeringProvider{}
	backend := &orderBackend{p: provider}
	rules := hardeningRules(t)
	rules.providers = []namedProvider{{name: "fake", listed: true}}
	rules.backends = []auth.Provider{provider}
	s.SetRules(rules)
	s.backends = []auth.Backend{backend}

	established, ok := s.acct.admit()
	if !ok {
		t.Fatal("tunnel refused")
	}
	defer established()

	login := httptest.NewRequest(http.MethodGet, "/v1/events", nil)
	login.Header.Set("Authorization", basicHeader("remote:secret"))
	go func() { _, _, _ = s.authenticate(login) }()
	waitFor(t, provider.asked.Load)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !backend.closed.Load() || backend.early.Load() {
		t.Errorf("closed = %v, during the login = %v", backend.closed.Load(), backend.early.Load())
	}

	provider.asked.Store(false)
	bounded, stopWaiting := context.WithTimeout(context.Background(), time.Second)
	defer stopWaiting()
	if _, _, err := s.authenticate(login.WithContext(bounded)); err == nil || provider.asked.Load() {
		t.Errorf("a login after Shutdown reached the provider: %v", err)
	}
}
