package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/auth"
)

type countingBackend struct{ closed atomic.Int32 }

func (b *countingBackend) Close(context.Context) error { b.closed.Add(1); return nil }

func lifecycleServer() (*Server, *fakeAccounter, *countingBackend) {
	s := NewServer(Config{})
	sink, backend := &fakeAccounter{}, &countingBackend{}
	s.backends = []auth.Backend{backend}
	s.acct = newTracker([]auth.Accounter{sink})
	return s, sink, backend
}

// Close is what a Caddy reload runs: forward tunnels are left to finish, and
// their Stop is sent when they do.
func TestCloseLeavesOpenSessionsAndTheirBackend(t *testing.T) {
	s, sink, backend := lifecycleServer()
	forward := s.acct.begin("u", "c", "d", "")

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, stops := sink.records(); len(stops) != 0 || backend.closed.Load() != 0 {
		t.Fatalf("stops = %+v, backend closed %d times; want the session left running", stops, backend.closed.Load())
	}

	forward.end(auth.CauseUserRequest)
	sink.waitStop(t)
	waitFor(t, func() bool { return backend.closed.Load() == 1 })
}

func TestShutdownEndsOpenSessions(t *testing.T) {
	s, sink, backend := lifecycleServer()
	forward := s.acct.begin("u", "c", "d", "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sink.waitStop(t); got.Cause != auth.CauseAdminReboot {
		t.Fatalf("cause = %v", got.Cause)
	}
	if backend.closed.Load() != 1 {
		t.Fatalf("backend closed %d times before Shutdown returned", backend.closed.Load())
	}
	forward.end(auth.CauseUserRequest)
	_ = s.Close()
	if _, stops := sink.records(); len(stops) != 1 || backend.closed.Load() != 1 {
		t.Fatalf("a second end reported again: %+v", stops)
	}
}

func TestHasAccounting(t *testing.T) {
	if NewServer(Config{}).HasAccounting() {
		t.Fatal("a server with no providers claims accounting")
	}
	if s, _, _ := lifecycleServer(); !s.HasAccounting() {
		t.Fatal("accounting not reported")
	}
}

// A process that exits after a reload has to end the sessions that the reloaded
// (closed) server is still running, or their Stop is never sent.
func TestShutdownClosedEndsSessionsOfClosedServers(t *testing.T) {
	s, sink, backend := lifecycleServer()
	forward := s.acct.begin("u", "c", "d", "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ShutdownClosed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, stops := sink.records(); len(stops) != 1 || stops[0].Cause != auth.CauseAdminReboot {
		t.Fatalf("stops = %+v, want one admin reboot", stops)
	}
	if backend.closed.Load() != 1 {
		t.Fatalf("backend closed %d times before ShutdownClosed returned", backend.closed.Load())
	}
	forward.end(auth.CauseUserRequest)
	waitFor(t, func() bool { _, ok := closing.Load(s); return !ok })
}
