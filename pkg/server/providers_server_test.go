package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
)

// recorderBackend is what the "recorder" provider starts in these tests.
var recorderBackend struct {
	provider *closingProvider
	err      error
}

type closingProvider struct {
	recordingProvider
	closed int
}

func (p *closingProvider) Close(context.Context) error { p.closed++; return nil }

func init() {
	auth.Register("recorder", func(*yaml.Node) (auth.Parsed, error) {
		return auth.Parsed{Authenticates: true, New: func() (auth.Backend, error) {
			if recorderBackend.err != nil {
				return nil, recorderBackend.err
			}
			return recorderBackend.provider, nil
		}}, nil
	})
}

const recorderDoc = `auth_providers: [recorder]
recorder: {}
restrictions:
  - name: remote
    match:
      - User: "^remote$"
    allow:
      - !Tunnel
        protocol: [Tcp]
`

func newRecorderServer(t *testing.T, providerErr, startErr error) (*Server, *closingProvider) {
	t.Helper()
	p := &closingProvider{recordingProvider: recordingProvider{err: providerErr}}
	recorderBackend.provider, recorderBackend.err = p, startErr
	path := filepath.Join(t.TempDir(), "restrict.yaml")
	if err := os.WriteFile(path, []byte(recorderDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{RestrictConfig: path})
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

func TestServerAuthenticatesThroughProvider(t *testing.T) {
	s, p := newRecorderServer(t, nil, nil)
	w, r := httptest.NewRecorder(), userRequest(t, "/v1/events", basicHeader("remote:pw"))
	s.ServeHTTP(w, r)
	// The recorder cannot be upgraded; anything past the gates is admission.
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden || w.Code == http.StatusServiceUnavailable {
		t.Fatalf("status = %d", w.Code)
	}
	if len(p.seen) != 1 || p.seen[0].ClientAddr != r.RemoteAddr {
		t.Fatalf("provider saw %+v, want client %q", p.seen, r.RemoteAddr)
	}

	wt := NewWebTransportServer(s)
	cr := httptest.NewRequest(http.MethodConnect, "/v1/events", nil)
	cr.Header.Set("Authorization", basicHeader("remote:pw"))
	if user, _, ok := wt.authenticate(httptest.NewRecorder(), cr); !ok || user != "remote" || p.seen[1].ClientAddr != cr.RemoteAddr {
		t.Fatalf("WebTransport: %q %v %+v", user, ok, p.seen)
	}
}

func TestServerProviderUnavailableIs503(t *testing.T) {
	s, _ := newRecorderServer(t, auth.ErrUnavailable, nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, userRequest(t, "/v1/events", basicHeader("remote:pw")))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("status = %d, Retry-After = %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestServerProviderStartFailureDeniesEverything(t *testing.T) {
	s, _ := newRecorderServer(t, nil, errors.New("no socket"))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, userRequest(t, "/v1/events", basicHeader("remote:pw")))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestTokenCannotSetClientAddrOrOwner(t *testing.T) {
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"ClientAddr": "1.2.3.4:1", "Owner": "x"}).SignedString([]byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{})
	claims, err := s.parseJWTClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.ClientAddr != "" || claims.Owner != "" {
		t.Fatalf("token set ClientAddr %q, Owner %q", claims.ClientAddr, claims.Owner)
	}
}
