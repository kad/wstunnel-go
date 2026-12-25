package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/server"
)

// A server that could only deny everything must not look as if it had started.
func TestStartServerFailsWhenAProviderDoesNotStart(t *testing.T) {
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
	returned := make(chan error, 1)
	go func() {
		returned <- startServer(nil, &server.Config{ListenAddr: "ws://127.0.0.1:0", RestrictConfig: rules})
	}()
	select {
	case err := <-returned:
		if err == nil || !strings.Contains(err.Error(), "cannot connect") {
			t.Fatalf("startServer = %v, want the start error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the server started")
	}
}
