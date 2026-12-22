package server

import (
	"testing"
	"time"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

// A reverse bind address belongs to the user that opened it: another user
// asking for the same address must be refused, not handed the listener.
func TestReverseListenerIsOwnedByOneUser(t *testing.T) {
	mgr := NewReverseTunnelManager(0, time.Minute)
	t.Cleanup(mgr.Close)

	claimsFor := func(owner string) *protocol.JwtTunnelConfig {
		return &protocol.JwtTunnelConfig{
			ID:       owner,
			Remote:   "127.0.0.1",
			Port:     0,
			Owner:    owner,
			Protocol: protocol.LocalProtocol{ReverseTcp: &struct{}{}},
		}
	}

	if _, _, err := mgr.getOrCreateListener(claimsFor("alice")); err != nil {
		t.Fatalf("alice listener: %v", err)
	}
	if _, _, err := mgr.getOrCreateListener(claimsFor("bob")); err == nil {
		t.Fatal("bob reused alice's listener; want an error")
	}
	if _, _, err := mgr.getOrCreateListener(claimsFor("alice")); err != nil {
		t.Fatalf("alice second tunnel: %v", err)
	}
}
