//go:build radius

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/server"
)

func TestRadiusProviderIsLinkedIn(t *testing.T) {
	if _, ok := auth.Lookup("radius"); !ok {
		t.Fatalf("registered providers = %v, want radius", auth.Registered())
	}
}

// The RADIUS examples only load in a build that has the provider.
func TestRadiusDocumentedConfigLoads(t *testing.T) {
	var checked int
	for _, block := range docBlocks(t, "../../docs/CONFIG.md", "yaml") {
		if !strings.HasPrefix(block, "auth_providers:") {
			continue
		}
		path := filepath.Join(t.TempDir(), "rules.yaml")
		if err := os.WriteFile(path, []byte(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := server.LoadRestrictions(path); err != nil {
			t.Errorf("docs/CONFIG.md: %v\n%s", err, block)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("docs/CONFIG.md has no auth_providers example")
	}
}
