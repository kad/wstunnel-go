package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
)

func hardeningRules(t *testing.T) *RestrictionsRules {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	return &RestrictionsRules{Users: []UserConfig{{Name: "fkzl", PasswordHash: string(h), TokenSHA256: TokenSHA256("tok")}}}
}

func TestCanceledRequestDoesNotAuthenticate(t *testing.T) {
	r := hardeningRules(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkzl:pw"))
	if _, ok := r.AuthenticateRequest(ctx, basic, "/"); ok {
		t.Fatal("canceled Basic request authenticated")
	}
	if _, ok := r.AuthenticateRequest(ctx, "Bearer tok", "/xyz/fkzl/events"); ok {
		t.Fatal("canceled Bearer request authenticated")
	}
}

func TestBcryptWaitIsBounded(t *testing.T) {
	old := bcryptWaitLimit
	bcryptWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { bcryptWaitLimit = old })
	for i := 0; i < cap(bcryptSlots); i++ {
		bcryptSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for len(bcryptSlots) > 0 {
			<-bcryptSlots
		}
	})
	start := time.Now()
	if err := compareBcrypt(context.Background(), dummyBcrypt(), []byte("x")); err == nil {
		t.Fatal("compare ran with every slot taken")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("wait %v, want it bounded by bcryptWaitLimit", d)
	}
}

func TestValidateUsersRejectsUnusableSalt(t *testing.T) {
	bad := "$2a$10$" + strings.Repeat("!", 53)
	if err := ValidateUsers([]UserConfig{{Name: "fkzl", PasswordHash: bad}}); err == nil {
		t.Fatal("hash with an unusable salt accepted at startup")
	}
}

func loadHardeningDoc(t *testing.T, doc string) (*RestrictionsRules, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "restrict.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadRestrictions(path)
}

func TestLoadRestrictionsAcceptsMergeKeys(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`users:
  - name: fkzl
    password_hash: %q
restrictions:
  - name: r
    match:
      - &base
        PathPrefix: "^/v1/"
      - <<: *base
        User: "^fkzl$"
    allow:
      - !Tunnel
        protocol: [Tcp]
`, string(h))
	rules, err := loadHardeningDoc(t, doc)
	if err != nil {
		t.Fatalf("merge keys rejected: %v", err)
	}
	if rules.Restrictions[0].Match[1].User == nil {
		t.Fatal("merged match lost its User key")
	}
}

func TestLoadRestrictionsRejectsUnknownKeyBehindMerge(t *testing.T) {
	doc := "restrictions:\n  - name: r\n    match:\n      - &base\n        Usr: \"^fkzl$\"\n      - <<: *base\n    allow:\n      - !Tunnel\n        protocol: [Tcp]\n"
	if _, err := loadHardeningDoc(t, doc); err == nil {
		t.Fatal("unknown key inside a merged match was accepted")
	}
}

func TestDirectYAMLKeepsEmptyUsersAuthEnabled(t *testing.T) {
	var r RestrictionsRules
	if err := yaml.Unmarshal([]byte("users: []\n"), &r); err != nil {
		t.Fatal(err)
	}
	if !r.authEnabled() {
		t.Fatal("users: [] through yaml.Unmarshal left authentication off")
	}
	var typo RestrictionsRules
	if err := yaml.Unmarshal([]byte("usres: []\n"), &typo); err == nil {
		t.Fatal("misspelled top-level key accepted by yaml.Unmarshal")
	}
}
