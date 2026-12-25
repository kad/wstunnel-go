package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/client"
)

// startReverse runs a client with one reverse tunnel against an accounting
// server.
func startReverse(t *testing.T, scheme, mode, arg string, sink *fakeAccounter) *Server {
	t.Helper()
	s, url := accountingServer(t, scheme, mode, sink)
	ltr, err := client.ParseTunnelArg(arg, true)
	if err != nil {
		t.Fatal(err)
	}
	go accountingClient(url, mode).StartReverseTunnel(ltr)
	return s
}

// dialVisitor dials the reverse listener once it is up.
func dialVisitor(t *testing.T, addr string) net.Conn {
	t.Helper()
	var c net.Conn
	waitFor(t, func() bool {
		var err error
		c, err = net.Dial("tcp", addr)
		return err == nil
	})
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestReverseTCPAccounting(t *testing.T) {
	for _, tr := range accountingTransports {
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			listen := freeAddr(t)
			startReverse(t, tr.scheme, tr.mode, fmt.Sprintf("tcp://%s:%s", listen, echoListener(t)), sink)
			c := dialVisitor(t, listen)
			visitor := c.LocalAddr().String()
			roundTrip(t, c, "hello")
			_ = c.Close()
			got := sink.waitStop(t)
			checkStop(t, got, listen, 5, 5)
			if got.VisitorAddr != visitor {
				t.Fatalf("visitor = %q, want %q", got.VisitorAddr, visitor)
			}
		})
	}
}

func TestParkedReverseConnectionIsNotASession(t *testing.T) {
	sink := &fakeAccounter{}
	listen := freeAddr(t)
	s := startReverse(t, "ws", "rust", fmt.Sprintf("tcp://%s:%s", listen, echoListener(t)), sink)
	waitFor(t, func() bool {
		s.rvMgr.mu.Lock()
		defer s.rvMgr.mu.Unlock()
		return len(s.rvMgr.listeners) == 1
	})
	time.Sleep(200 * time.Millisecond)
	if starts, _ := sink.records(); len(starts) != 0 {
		t.Fatalf("records with no visitor: %+v", starts)
	}
}

func TestReverseUDPAccounting(t *testing.T) {
	for _, tr := range accountingTransports {
		if !tr.udp {
			continue
		}
		t.Run(tr.name, func(t *testing.T) {
			sink := &fakeAccounter{}
			listen := freeAddr(t)
			echo := udpEcho(t)
			s := startReverse(t, tr.scheme, tr.mode, fmt.Sprintf("udp://%s:%s?timeout_sec=2", listen, echo), sink)
			waitFor(t, func() bool {
				s.rvMgr.mu.Lock()
				defer s.rvMgr.mu.Unlock()
				return len(s.rvMgr.listeners) == 1
			})
			c, err := net.Dial("udp", listen)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			buf := make([]byte, 65536)
			for _, size := range []int{5, 0, 40000} {
				msg := bytes.Repeat([]byte("y"), size)
				if _, err := c.Write(msg); err != nil {
					t.Fatal(err)
				}
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := c.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], msg) {
					t.Fatalf("datagram of %d bytes came back as %d bytes: %v", size, n, err)
				}
			}
			// The peer's idle timeout ends the session.
			got := sink.waitStop(t)
			checkStop(t, got, listen, 40005, 40005)
			if got.VisitorAddr != c.LocalAddr().String() {
				t.Fatalf("visitor = %q", got.VisitorAddr)
			}
		})
	}
}

func TestReverseSocks5AccountingNamesTheTarget(t *testing.T) {
	sink := &fakeAccounter{}
	listen := freeAddr(t)
	echo := echoListener(t)
	startReverse(t, "ws", "rust", "socks5://"+listen, sink)

	c := dialVisitor(t, listen)
	// Greeting with no authentication, then CONNECT to the IPv4 echo server.
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{5, 1, 0, 1}, echo.Addr().AsSlice()...)
	req = binary.BigEndian.AppendUint16(req, echo.Port())
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatalf("SOCKS5 reply %v, %v", reply, err)
	}
	roundTrip(t, c, "hello")
	_ = c.Close()
	got := sink.waitStop(t)
	checkStop(t, got, echo.String(), 5, 5)
	if !strings.HasPrefix(got.VisitorAddr, "127.0.0.1:") {
		t.Fatalf("visitor = %q", got.VisitorAddr)
	}
}
