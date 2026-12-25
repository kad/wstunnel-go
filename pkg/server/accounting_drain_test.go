//go:build linux

package server

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

func admittedTunnels(s *Server) int {
	s.acct.mu.Lock()
	defer s.acct.mu.Unlock()
	return s.acct.admitted
}

// stuckListener returns the address of a socket that never completes another
// handshake, so a dial to it stays pending.
func stuckListener(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil { // accept is never called
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", sa.(*syscall.SockaddrInet4).Port)
	for range 8 {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return addr // the queue is full
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Skip("cannot fill the accept queue here")
	return ""
}

// shutdownLeavesNothing shuts s down and checks that no tunnel handler is left
// to report after the providers were closed.
func shutdownLeavesNothing(t *testing.T, s *Server) {
	t.Helper()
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
		t.Errorf("%d tunnel handlers still running after Shutdown", n)
	}
}

func TestShutdownAbortsPendingDials(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			host, port := splitPort(t, stuckListener(t))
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
			_, _ = c.Write([]byte("x"))
			waitFor(t, func() bool { return admittedTunnels(s) == 1 })
			shutdownLeavesNothing(t, s)
		})
	}
}

// Reverse handlers wait too: for a parked client's tunnel, or for a visitor to
// finish saying where to connect.
func TestShutdownEndsWaitingReverseHandlers(t *testing.T) {
	listen := freeAddr(t)
	s := startReverse(t, "ws", "rust", "socks5://"+listen, &fakeAccounter{})
	silent := dialVisitor(t, listen)
	defer func() { _ = silent.Close() }()
	// The parked client's handler and the visitor's.
	waitFor(t, func() bool { return admittedTunnels(s) >= 1 })
	time.Sleep(200 * time.Millisecond)
	shutdownLeavesNothing(t, s)
}
