package auth

import (
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestRegisterLookup(t *testing.T) {
	Register("registry-test", func(*yaml.Node) (Parsed, error) { return Parsed{}, nil })
	t.Cleanup(func() { delete(parsers, "registry-test") })

	if _, ok := Lookup("registry-test"); !ok {
		t.Fatal("registered provider not found")
	}
	if !slices.Contains(Registered(), "registry-test") {
		t.Fatalf("Registered() = %v, want it listed", Registered())
	}
	if _, ok := Lookup("no-such-provider"); ok {
		t.Fatal("unknown provider found")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("registering a name twice did not panic")
		}
	}()
	Register("registry-test", nil)
}
