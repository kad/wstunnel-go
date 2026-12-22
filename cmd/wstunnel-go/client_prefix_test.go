package main

import (
	"testing"

	"github.com/kad/wstunnel-go/pkg/client"
)

// The prefix default is filled in by the CLI, so a Bearer client without an
// explicit prefix must still fail validation rather than name the user "v1".
func TestBearerWithoutExplicitPrefixIsRejected(t *testing.T) {
	c := newTestContext(t, []string{"--http-upgrade-credentials", "Bearer tok"})
	var cfg client.Config
	applyClientFlagOverrides(c, &cfg, "ws://example.invalid:8080", nil)
	if err := client.ValidateConfig(cfg); err == nil {
		t.Fatalf("Bearer without a prefix accepted; PathPrefix=%q", cfg.PathPrefix)
	}
}

func TestBasicKeepsDefaultPrefix(t *testing.T) {
	c := newTestContext(t, []string{"--http-upgrade-credentials", "Basic Zm9vOmJhcg=="})
	var cfg client.Config
	applyClientFlagOverrides(c, &cfg, "ws://example.invalid:8080", nil)
	if cfg.PathPrefix != "v1" {
		t.Fatalf("PathPrefix = %q, want the v1 default for Basic", cfg.PathPrefix)
	}
}
