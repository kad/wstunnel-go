package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func testUserRules(t *testing.T) *RestrictionsRules {
	t.Helper()
	pass, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	colon, err := bcrypt.GenerateFromPassword([]byte("pa:ss"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	tok := sha256.Sum256([]byte("tok"))
	return &RestrictionsRules{Users: []UserConfig{
		{Name: "fkzl", PasswordHash: string(pass), TokenSHA256: hex.EncodeToString(tok[:])},
		{Name: "klrk", PasswordHash: string(colon)},
	}}
}

func basic(userPass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userPass))
}

func TestAuthenticateRequest(t *testing.T) {
	rules := testUserRules(t)
	cases := []struct {
		name     string
		header   string
		path     string
		wantUser string
		wantOK   bool
	}{
		{"basic correct", basic("fkzl:secret"), "/xyz/other", "fkzl", true},
		{"basic password with colon", basic("klrk:pa:ss"), "/xyz/other", "klrk", true},
		{"basic wrong password", basic("fkzl:wrong"), "/", "", false},
		{"basic unknown user", basic("nobody:secret"), "/", "", false},
		{"basic bad base64", "Basic !!!", "/", "", false},
		{"basic no colon", basic("fkzlsecret"), "/", "", false},
		{"bearer correct", "Bearer tok", "/xyz/fkzl", "fkzl", true},
		{"bearer trailing slash", "Bearer tok", "/xyz/fkzl/", "fkzl", true},
		{"bearer wrong token", "Bearer nope", "/xyz/fkzl", "", false},
		{"bearer unknown segment", "Bearer tok", "/xyz/nobody", "", false},
		{"bearer client path", "Bearer tok", "/xyz/fkzl/events", "fkzl", true},
		{"bearer events only", "Bearer tok", "/events", "", false},
		{"bearer extra spaces", "Bearer  tok", "/xyz/fkzl", "fkzl", true},
		{"bearer no segment", "Bearer tok", "/", "", false},
		{"empty header", "", "/xyz/fkzl", "", false},
		{"unknown scheme", "Digest x", "/xyz/fkzl", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, ok := rules.AuthenticateRequest(context.Background(), tc.header, tc.path)
			if user != tc.wantUser || ok != tc.wantOK {
				t.Fatalf("AuthenticateRequest(context.Background(), %q, %q) = (%q, %v); want (%q, %v)",
					tc.header, tc.path, user, ok, tc.wantUser, tc.wantOK)
			}
		})
	}
}

func TestAuthenticateRequestNoUsers(t *testing.T) {
	if user, ok := (&RestrictionsRules{}).AuthenticateRequest(context.Background(), "", "/"); !ok || user != "" {
		t.Fatalf("no users: got (%q, %v); want (\"\", true)", user, ok)
	}
	if user, ok := (*RestrictionsRules)(nil).AuthenticateRequest(context.Background(), "", "/"); !ok || user != "" {
		t.Fatalf("nil rules: got (%q, %v); want (\"\", true)", user, ok)
	}
}

// hash-token and the server must agree on a token with stray whitespace, so a
// token pasted with a newline still matches the hash the operator stored.
func TestTokenSHA256IgnoresSurroundingWhitespace(t *testing.T) {
	if TokenSHA256(" abc\n") != TokenSHA256("abc") {
		t.Fatal("token with surrounding whitespace hashes differently from the trimmed token")
	}
}

// bcrypt is the expensive step, so it runs under a bounded number of slots. A
// flood of bad Basic headers then queues instead of saturating every core.
func TestBcryptCompareIsBounded(t *testing.T) {
	old := bcryptSlots
	bcryptSlots = make(chan struct{}, 1)
	defer func() { bcryptSlots = old }()
	rules := testUserRules(t)

	bcryptSlots <- struct{}{} // hold the only slot
	done := make(chan struct{})
	go func() {
		rules.AuthenticateRequest(context.Background(), basic("fkzl:secret"), "/")
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("compare ran while the only slot was held")
	case <-time.After(100 * time.Millisecond):
	}
	<-bcryptSlots // release
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("compare did not run after the slot was released")
	}
}

func TestBearerRejectsEmptyToken(t *testing.T) {
	empty := sha256.Sum256(nil)
	rules := &RestrictionsRules{Users: []UserConfig{{Name: "fkzl", TokenSHA256: hex.EncodeToString(empty[:])}}}
	for _, h := range []string{"Bearer", "Bearer   "} {
		if user, ok := rules.AuthenticateRequest(context.Background(), h, "/xyz/fkzl"); ok {
			t.Fatalf("header %q authenticated as %q; an empty token must never match", h, user)
		}
	}
}

func TestBearerIgnoresEmptyPathSegments(t *testing.T) {
	rules := testUserRules(t)
	for _, p := range []string{"/xyz/fkzl//events", "/xyz/fkzl/"} {
		if user, ok := rules.AuthenticateRequest(context.Background(), "Bearer tok", p); !ok || user != "fkzl" {
			t.Fatalf("path %q: got (%q, %v); want (\"fkzl\", true)", p, user, ok)
		}
	}
}

// A canceled request must not keep waiting for a bcrypt slot, or abandoned
// requests pile up behind a flood.
func TestBcryptWaitEndsWhenRequestIsCanceled(t *testing.T) {
	old := bcryptSlots
	bcryptSlots = make(chan struct{}, 1)
	defer func() { bcryptSlots = old }()
	rules := testUserRules(t)

	bcryptSlots <- struct{}{} // hold the only slot
	defer func() { <-bcryptSlots }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() {
		_, ok := rules.AuthenticateRequest(ctx, basic("fkzl:secret"), "/")
		done <- ok
	}()
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("canceled request authenticated")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled request still waiting for a bcrypt slot")
	}
}
