package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kad/wstunnel-go/pkg/protocol"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
)

func TestUserMatchAdmitsOnlyThatUser(t *testing.T) {
	const doc = `
restrictions:
  - name: fkzl
    match:
      - User: "^fkzl$"
    allow:
      - !Tunnel
        protocol: [Tcp]
        port: ["22"]
`
	var rules RestrictionsRules
	if err := yaml.Unmarshal([]byte(doc), &rules); err != nil {
		t.Fatal(err)
	}
	claims := &protocol.JwtTunnelConfig{
		Remote:   "10.0.0.1",
		Port:     22,
		Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}},
	}

	if _, ok := rules.ValidateMatchUser(claims, "/xyz/fkzl", "", "", "fkzl"); !ok {
		t.Error("user fkzl: want admitted")
	}
	if _, ok := rules.ValidateMatchUser(claims, "/xyz/fkzl", "", "", "klrk"); ok {
		t.Error("user klrk: want rejected")
	}
	if _, ok := rules.ValidateMatchUser(claims, "/xyz/fkzl", "", "", ""); ok {
		t.Error("anonymous: want rejected")
	}
}

func TestValidateUsersAcceptsGood(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	users := []UserConfig{
		{Name: "fkzl", PasswordHash: string(hash)},
		{Name: "klrk", TokenSHA256: strings.Repeat("a", 64)},
	}
	if err := ValidateUsers(users); err != nil {
		t.Fatalf("ValidateUsers: %v", err)
	}
}

func TestValidateUsersRejects(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	good := strings.Repeat("a", 64)
	cases := map[string][]UserConfig{
		"duplicate name":   {{Name: "a", TokenSHA256: good}, {Name: "a", TokenSHA256: good}},
		"bad name colon":   {{Name: "a:b", TokenSHA256: good}},
		"empty name":       {{Name: "", TokenSHA256: good}},
		"no secret":        {{Name: "a"}},
		"plain password":   {{Name: "a", PasswordHash: "plain"}},
		"short token hash": {{Name: "a", TokenSHA256: "xyz"}},
		"non-hex token":    {{Name: "a", TokenSHA256: strings.Repeat("z", 64)}},
		"good then bad":    {{Name: "a", PasswordHash: string(hash)}, {Name: "b", PasswordHash: "plain"}},
	}
	for name, users := range cases {
		if err := ValidateUsers(users); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestValidateConfigRejectsPlainPasswordHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	doc := "users:\n  - name: fkzl\n    password_hash: plain\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfig(Config{RestrictConfig: path}); err == nil {
		t.Fatal("ValidateConfig accepted a plain-text password_hash; want an error at startup")
	}
}

func TestLoadRestrictionsRejectsMisspelledUsersKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	doc := "user:\n  - name: fkzl\n    token_sha256: " + strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRestrictions(path); err == nil {
		t.Fatal("LoadRestrictions accepted an unknown key 'user'; want an error")
	}
	if err := ValidateConfig(Config{RestrictConfig: path}); err == nil {
		t.Fatal("ValidateConfig accepted a misspelled users key; want startup to fail")
	}
}

func TestEmptyUsersKeyEnablesAuthAndDeniesEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	doc := "users: []\nrestrictions:\n  - name: any\n    match:\n      - Any\n    allow:\n      - !Tunnel\n        protocol: [Tcp]\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRestrictions(path)
	if err != nil {
		t.Fatal(err)
	}
	if user, ok := rules.AuthenticateRequest(context.Background(), basicHeader("fkzl:secret"), "/"); ok {
		t.Fatalf("empty users: authenticated %q; want every request refused", user)
	}
}

func TestValidateUsersRejectsDotNames(t *testing.T) {
	for _, name := range []string{".", ".."} {
		if err := ValidateUsers([]UserConfig{{Name: name, TokenSHA256: strings.Repeat("a", 64)}}); err == nil {
			t.Errorf("name %q: want error; the mux would normalize its path", name)
		}
	}
}

func TestValidateUsersRejectsNonDefaultCost(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateUsers([]UserConfig{{Name: "a", PasswordHash: string(hash)}}); err == nil {
		t.Fatal("cost 4 hash accepted; a dummy at another cost would reveal unknown names")
	}
}

func loadRestrictionsDoc(t *testing.T, doc string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadRestrictions(path)
	return err
}

func TestLoadRestrictionsRejectsUnknownMatchKey(t *testing.T) {
	doc := "restrictions:\n  - name: a\n    match:\n      - User2: \"^fkzl$\"\n    allow:\n      - !Tunnel\n        protocol: [Tcp]\n"
	if err := loadRestrictionsDoc(t, doc); err == nil {
		t.Fatal("unknown match key accepted; the rule would never match")
	}
}

func TestLoadRestrictionsRejectsUnknownAllowKey(t *testing.T) {
	doc := "restrictions:\n  - name: a\n    match:\n      - Any\n    allow:\n      - !Tunnel\n        protocl: [Tcp]\n"
	if err := loadRestrictionsDoc(t, doc); err == nil {
		t.Fatal("misspelled allow key accepted; the protocol check would be dropped")
	}
}
