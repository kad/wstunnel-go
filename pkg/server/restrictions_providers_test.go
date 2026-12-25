package server

import (
	"context"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/internal/yamlkeys"
	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

// The "fake" provider stands in for an external one. Its section keys pick what
// it can do.
func init() {
	auth.Register("fake", func(n *yaml.Node) (auth.Parsed, error) {
		if err := yamlkeys.Check(n, "auth", "acct"); err != nil {
			return auth.Parsed{}, err
		}
		var cfg struct {
			Auth string `yaml:"auth"`
			Acct string `yaml:"acct"`
		}
		if err := n.Decode(&cfg); err != nil {
			return auth.Parsed{}, err
		}
		return auth.Parsed{
			Authenticates: cfg.Auth != "",
			Accounts:      cfg.Acct != "",
			New:           func() (auth.Backend, error) { return nopBackend{}, nil },
		}, nil
	})
}

type nopBackend struct{}

func (nopBackend) Close(context.Context) error { return nil }

func parseBoth(t *testing.T, doc string) (*RestrictionsRules, error) {
	t.Helper()
	loaded, lerr := loadHardeningDoc(t, doc)
	var direct RestrictionsRules
	derr := yaml.Unmarshal([]byte(doc), &direct)
	if (lerr == nil) != (derr == nil) {
		t.Fatalf("LoadRestrictions err = %v, yaml.Unmarshal err = %v", lerr, derr)
	}
	if lerr == nil && loaded.authEnabled() != direct.authEnabled() {
		t.Fatalf("authEnabled differs between the two loaders")
	}
	return loaded, lerr
}

func TestProvidersTurnAuthOn(t *testing.T) {
	r, err := parseBoth(t, "auth_providers: [local, fake]\nfake: {auth: x}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !r.authEnabled() {
		t.Fatal("a listed provider left authentication off")
	}
	claims := &protocol.JwtTunnelConfig{Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}}}
	if _, ok := r.ValidateMatchUser(claims, "/", "", "", "someone"); ok {
		t.Fatal("providers with no restrictions admitted a tunnel")
	}
}

func TestProvidersAccountingOnly(t *testing.T) {
	r, err := parseBoth(t, "fake: {acct: x}\n")
	if err != nil {
		t.Fatal(err)
	}
	if r.authEnabled() {
		t.Fatal("an accounting-only provider turned authentication on")
	}
}

func TestProvidersRejected(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"local not first":  {"auth_providers: [fake, local]\nfake: {auth: x}\n", "local"},
		"listed twice":     {"auth_providers: [fake, fake]\nfake: {auth: x}\n", "twice"},
		"no section":       {"auth_providers: [fake]\n", "section"},
		"cannot auth":      {"auth_providers: [fake]\nfake: {acct: x}\n", "authenticat"},
		"section unlisted": {"fake: {auth: x}\n", "auth_providers"},
		"unbuilt listed":   {"auth_providers: [radius]\n", "not built"},
		"unbuilt section":  {"radius: {auth_server: x}\n", "not built"},
		"unknown name":     {"auth_providers: [ldap]\n", "unknown"},
		"unknown section":  {"ldap: {}\n", "unknown key"},
		"bad section key":  {"auth_providers: [fake]\nfake: {auht: x}\n", "unknown key"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseBoth(t, c.doc)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}
