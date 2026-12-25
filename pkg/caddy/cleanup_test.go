package caddy

import (
	"context"
	"testing"
)

type recordingServer struct{ closed, shutdown bool }

func (r *recordingServer) Close() error                   { r.closed = true; return nil }
func (r *recordingServer) Shutdown(context.Context) error { r.shutdown = true; return nil }

// A reload must not cut sessions short; only a process that is exiting does.
func TestCleanupShutsDownOnlyWhenExiting(t *testing.T) {
	reload, exit := &recordingServer{}, &recordingServer{}
	if err := cleanup(reload, false); err != nil || !reload.closed || reload.shutdown {
		t.Fatalf("reload: %+v, %v", reload, err)
	}
	if err := cleanup(exit, true); err != nil || !exit.shutdown {
		t.Fatalf("exit: %+v, %v", exit, err)
	}
}
