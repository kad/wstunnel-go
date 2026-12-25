package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

// Stop carries the final counts, so nothing may flow once it has been taken,
// and no tunnel may start afterwards.
func TestShutdownCutsTunnelsBeforeReportingThem(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			echo := echoListener(t).String()
			host, port := splitPort(t, echo)
			s, url := accountingServer(t, tr.scheme, tr.mode, sink)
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
			defer func() { _ = c.Close() }()
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			got := sink.waitStop(t)
			checkStop(t, got, echo, 5, 5)
			if got.Cause != auth.CauseAdminReboot {
				t.Errorf("cause = %v", got.Cause)
			}
			_, _ = c.Write([]byte("more"))
			if _, err := io.ReadFull(c, make([]byte, 4)); err == nil {
				t.Error("the tunnel still carries data after Stop was reported")
			}

			late, err := net.Dial("tcp", local)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = late.Close() }()
			_ = late.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = late.Write([]byte("late"))
			if _, err := io.ReadFull(late, make([]byte, 4)); err == nil {
				t.Error("a tunnel was admitted after Shutdown")
			}
			if starts, _ := sink.records(); len(starts) != 1 {
				t.Errorf("starts = %d, want 1", len(starts))
			}
		})
	}
}

// A handler that has been admitted may still be dialing its target when a
// reload closes the server, and will report its session afterwards.
func TestCloseWaitsForAdmittedTunnels(t *testing.T) {
	s, sink, backend := lifecycleServer()
	done, ok := s.acct.admit()
	if !ok {
		t.Fatal("not admitted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if backend.closed.Load() != 0 {
		t.Fatal("the provider was closed under an admitted tunnel")
	}
	session := s.acct.begin("u", "c", "d", "")
	session.end(auth.CauseUserRequest)
	done()
	sink.waitStop(t)
	waitFor(t, func() bool { return backend.closed.Load() == 1 })
}

type stuckBackend struct{ release chan struct{} }

func (b stuckBackend) Close(context.Context) error { <-b.release; return nil }

// The close that Close started in the background must not hold Shutdown past
// its own deadline.
func TestShutdownKeepsItsDeadlineWhileAProviderIsClosing(t *testing.T) {
	s := NewServer(Config{})
	backend := stuckBackend{make(chan struct{})}
	defer close(backend.release)
	s.backends = []auth.Backend{backend}
	_ = s.Close()
	time.Sleep(100 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- s.Shutdown(ctx) }()
	select {
	case err := <-returned:
		if err == nil {
			t.Error("Shutdown reported success with a provider still closing")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown blocked past its deadline")
	}
}
