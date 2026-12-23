package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestCyclicMergeIsRejectedNotRecursed(t *testing.T) {
	doc := "restrictions:\n  - name: r\n    match:\n      - &m\n        <<: *m\n        PathPrefix: \"^/v1/\"\n    allow: []\n"
	if _, err := loadHardeningDoc(t, doc); err == nil {
		t.Fatal("self-referential merge accepted")
	}
}

func TestEmptyPasswordIsNeverACredential(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte(""), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateUsers([]UserConfig{{Name: "fkzl", PasswordHash: string(h)}}); err == nil {
		t.Fatal("hash of an empty password accepted at startup")
	}
	// Programmatic rules skip ValidateUsers, so the request path must refuse too.
	r := &RestrictionsRules{Users: []UserConfig{{Name: "fkzl", PasswordHash: string(h)}}}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkzl:"))
	if _, err := r.Authenticate(context.Background(), basic, "/"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("empty password: err = %v, want ErrAuthFailed", err)
	}
}

func TestFullAdmissionReturnsBusyNotFailure(t *testing.T) {
	for i := 0; i < cap(bcryptAdmit); i++ {
		bcryptAdmit <- struct{}{}
	}
	t.Cleanup(func() {
		for len(bcryptAdmit) > 0 {
			<-bcryptAdmit
		}
	})
	r := hardeningRules(t)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkzl:pw"))
	if _, err := r.Authenticate(context.Background(), basic, "/"); !errors.Is(err, ErrAuthBusy) {
		t.Fatalf("full server: err = %v, want ErrAuthBusy", err)
	}
}

func TestAuthErrorResponses(t *testing.T) {
	rec := httptest.NewRecorder()
	writeAuthError(rec, ErrAuthBusy)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("busy: code %d, Retry-After %q; want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}

	rec = httptest.NewRecorder()
	writeAuthError(rec, ErrAuthFailed)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("failed: code %d; want 401 with challenge", rec.Code)
	}

	rec = httptest.NewRecorder()
	writeAuthError(rec, context.Canceled)
	if rec.Body.Len() != 0 {
		t.Fatalf("canceled client got a body: %q", rec.Body.String())
	}
}

func TestMalformedBasicPreservesBusyAndCancel(t *testing.T) {
	r := hardeningRules(t)
	for i := 0; i < cap(bcryptAdmit); i++ {
		bcryptAdmit <- struct{}{}
	}
	t.Cleanup(func() {
		for len(bcryptAdmit) > 0 {
			<-bcryptAdmit
		}
	})
	if _, err := r.Authenticate(context.Background(), "Basic !!not-base64", "/"); !errors.Is(err, ErrAuthBusy) {
		t.Fatalf("malformed Basic on a full server: err = %v, want ErrAuthBusy", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Authenticate(ctx, "Basic !!not-base64", "/"); !errors.Is(err, context.Canceled) {
		t.Fatalf("malformed Basic canceled: err = %v, want context.Canceled", err)
	}
}
