package server

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/tun"
	"github.com/kad/wstunnel-go/pkg/tunnel"
)

// tracker follows the open sessions and reports them to the accounting sinks.
type tracker struct {
	sinks []auth.Accounter

	mu   sync.Mutex
	open map[*acctSession]struct{}
	idle []func()
}

func newTracker(sinks []auth.Accounter) *tracker {
	return &tracker{sinks: sinks, open: map[*acctSession]struct{}{}}
}

// acctSession is one reported session. A nil session, which is what there is
// without accounting, does nothing and wraps nothing.
type acctSession struct {
	t       *tracker
	rec     auth.Record
	in, out atomic.Uint64
	once    sync.Once
}

// begin reports the start of a session, and returns nil when nothing records
// sessions.
func (t *tracker) begin(user, clientAddr, destination, visitorAddr string) *acctSession {
	if t == nil || len(t.sinks) == 0 {
		return nil
	}
	var id [16]byte
	_, _ = rand.Read(id[:]) // never fails
	a := &acctSession{t: t, rec: auth.Record{
		SessionID:   hex.EncodeToString(id[:]),
		User:        user,
		ClientAddr:  clientAddr,
		Destination: destination,
		VisitorAddr: visitorAddr,
		Start:       time.Now(),
	}}
	// The sinks do not block, and calling them under the lock keeps a session's
	// Start ahead of its Stop.
	t.mu.Lock()
	defer t.mu.Unlock()
	t.open[a] = struct{}{}
	for _, s := range t.sinks {
		s.Start(a.rec)
	}
	return a
}

// end reports the end of the session, once.
func (a *acctSession) end(cause auth.Cause) {
	if a == nil {
		return
	}
	a.once.Do(func() {
		rec := a.rec
		rec.Duration = time.Since(rec.Start)
		rec.InOctets, rec.OutOctets = a.in.Load(), a.out.Load()
		rec.Cause = cause

		t := a.t
		t.mu.Lock()
		for _, s := range t.sinks {
			s.Stop(rec)
		}
		delete(t.open, a)
		var idle []func()
		if len(t.open) == 0 {
			idle, t.idle = t.idle, nil
		}
		t.mu.Unlock()
		for _, f := range idle {
			f()
		}
	})
}

// whenIdle runs f once no session is open, now if none is.
func (t *tracker) whenIdle(f func()) {
	t.mu.Lock()
	if len(t.open) > 0 {
		t.idle = append(t.idle, f)
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	f()
}

// endAll ends every open session.
func (t *tracker) endAll(cause auth.Cause) {
	t.mu.Lock()
	open := make([]*acctSession, 0, len(t.open))
	for a := range t.open {
		open = append(open, a)
	}
	t.mu.Unlock()
	for _, a := range open {
		a.end(cause)
	}
}

// countedConn is the far side of a tunnel, the target or the visitor: what is
// read from it goes to the client, and what is written to it came from there.
type countedConn struct {
	net.Conn
	a *acctSession
}

func (c countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.a.out.Add(uint64(n))
	return n, err
}

func (c countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.a.in.Add(uint64(n))
	return n, err
}

// countedDatagrams keeps a datagram socket recognizable as one, so the pipes go
// on preserving its boundaries.
type countedDatagrams struct{ countedConn }

func (countedDatagrams) DatagramWrites() {}

func (a *acctSession) conn(c net.Conn) net.Conn {
	if a == nil {
		return c
	}
	if tunnel.IsPacket(c) {
		return countedDatagrams{countedConn{c, a}}
	}
	return countedConn{c, a}
}

// countedPackets counts a tun session, whose far side is the client.
type countedPackets struct {
	tun.PacketConn
	a *acctSession
}

func (c countedPackets) ReadPacket() ([]byte, error) {
	p, err := c.PacketConn.ReadPacket()
	c.a.in.Add(uint64(len(p)))
	return p, err
}

func (c countedPackets) WritePacket(p []byte) error {
	err := c.PacketConn.WritePacket(p)
	if err == nil {
		c.a.out.Add(uint64(len(p)))
	}
	return err
}

func (a *acctSession) packets(p tun.PacketConn) tun.PacketConn {
	if a == nil {
		return p
	}
	return countedPackets{p, a}
}

// account starts the session of a forward tunnel over conn, and returns the
// connection to pipe and the function that ends the session.
func (s *Server) account(claims *protocol.JwtTunnelConfig, destination string, conn net.Conn) (net.Conn, func()) {
	a := s.acct.begin(claims.Owner, claims.ClientAddr, destination, "")
	return a.conn(conn), func() { a.end(auth.CauseUserRequest) }
}
