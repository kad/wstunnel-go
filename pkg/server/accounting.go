package server

import (
	"context"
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
	// admitted counts the tunnel handlers that are running. One may still be
	// dialing its target, and will report a session afterwards.
	admitted int
	ending   bool // the process is exiting: no new tunnels, open ones are cut
	closed   bool // the server is closed: no new tunnels
	idle     []func()
	// logins counts the calls to the providers that have not returned.
	logins sync.WaitGroup
	// exit is canceled when the process is exiting, which ends what a handler
	// is still waiting for.
	exit   context.Context
	cancel context.CancelFunc
}

func newTracker(sinks []auth.Accounter) *tracker {
	t := &tracker{sinks: sinks, open: map[*acctSession]struct{}{}}
	t.exit, t.cancel = context.WithCancel(context.Background())
	return t
}

// refuse turns new tunnels away and lets the admitted ones finish.
func (t *tracker) refuse() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
}

// login is called around every authentication, and refuses it once stop has been
// called, so that awaitLogins sees all of them.
func (t *tracker) login() (done func(), ok bool) {
	if t == nil {
		return func() {}, true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ending {
		return nil, false
	}
	t.logins.Add(1)
	return t.logins.Done, true
}

// awaitLogins waits after stop until no authentication is running, or ctx ends.
func (t *tracker) awaitLogins(ctx context.Context) {
	returned := make(chan struct{})
	go func() {
		t.logins.Wait()
		close(returned)
	}()
	select {
	case <-returned:
	case <-ctx.Done():
	}
}

// exiting is canceled by stop.
func (t *tracker) exiting() context.Context {
	if t == nil {
		return context.Background()
	}
	return t.exit
}

// acctSession is one reported session. A nil session, which is what there is
// without accounting, does nothing and wraps nothing.
type acctSession struct {
	t       *tracker
	rec     auth.Record
	in, out atomic.Uint64
	once    sync.Once
	cut     func() error // closes the far side; guarded by t.mu
}

// admit is called for every tunnel before it can begin a session, and done when
// its handler returns. It refuses tunnels once refuse or stop has been called.
func (t *tracker) admit() (done func(), ok bool) {
	if t == nil {
		return func() {}, true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ending || t.closed {
		return nil, false
	}
	t.admitted++
	return func() { t.release(func() { t.admitted-- }) }, true
}

// release applies change, and runs what was waiting for the tracker to be idle.
func (t *tracker) release(change func()) {
	t.mu.Lock()
	change()
	var idle []func()
	if t.isIdle() {
		idle, t.idle = t.idle, nil
	}
	t.mu.Unlock()
	for _, f := range idle {
		f()
	}
}

// isIdle needs t.mu.
func (t *tracker) isIdle() bool { return len(t.open) == 0 && t.admitted == 0 }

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
		t.release(func() {
			// Cutting a tunnel ends its handler, which does not know why.
			if t.ending {
				rec.Cause = auth.CauseAdminReboot
			}
			for _, s := range t.sinks {
				s.Stop(rec)
			}
			delete(t.open, a)
		})
	})
}

// stop refuses new tunnels and cuts the open ones, so that each handler reports
// the final counts of its session.
func (t *tracker) stop() {
	t.mu.Lock()
	t.ending = true
	t.cancel()
	var cuts []func() error
	for a := range t.open {
		if a.cut != nil {
			cuts = append(cuts, a.cut)
		}
	}
	t.mu.Unlock()
	for _, cut := range cuts {
		_ = cut()
	}
}

// drain waits until no tunnel is left, or ctx ends.
func (t *tracker) drain(ctx context.Context) {
	idle := make(chan struct{})
	t.whenIdle(func() { close(idle) })
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// whenIdle runs f once no tunnel is left, now if none is.
func (t *tracker) whenIdle(f func()) {
	t.mu.Lock()
	if !t.isIdle() {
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
	a.t.mu.Lock()
	a.cut = c.Close
	ending := a.t.ending
	a.t.mu.Unlock()
	if ending {
		_ = c.Close() // admitted before the exit began, connected after it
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
