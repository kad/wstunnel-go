package caddy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/server"
)

// A server whose providers did not start denies everything, but inline rules
// added after that would open it again, without authentication.
func TestProvisionFailsWhenAProviderDoesNotStart(t *testing.T) {
	auth.Register("broken", func(*yaml.Node) (auth.Parsed, error) {
		return auth.Parsed{
			Authenticates: true,
			New:           func() (auth.Backend, error) { return nil, errors.New("cannot connect") },
		}, nil
	})
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rules, []byte("auth_providers: [local, broken]\nbroken: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &Wstunnel{
		Config:       server.Config{RestrictConfig: rules},
		Restrictions: []server.RestrictionConfig{{Name: "inline", Match: []server.MatchConfig{{Any: true}}}},
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	if err := w.Provision(ctx); err == nil || !strings.Contains(err.Error(), "cannot connect") {
		t.Fatalf("Provision = %v, want the start error", err)
	}
}
