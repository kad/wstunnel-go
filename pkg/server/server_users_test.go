package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"golang.org/x/crypto/bcrypt"
)

// newUserServer returns a server with two users: fkzl has a rule admitting
// TCP, klrk has a password but no rule.
func newUserServer(t *testing.T) *Server {
	t.Helper()
	fkzlHash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	klrkHash, err := bcrypt.GenerateFromPassword([]byte("other"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	tok := sha256.Sum256([]byte("tok"))
	s := NewServer(Config{})
	s.SetRules(&RestrictionsRules{
		Users: []UserConfig{
			{Name: "fkzl", PasswordHash: string(fkzlHash), TokenSHA256: hex.EncodeToString(tok[:])},
			{Name: "klrk", PasswordHash: string(klrkHash)},
		},
		Restrictions: []RestrictionConfig{{
			Name:  "fkzl",
			Match: []MatchConfig{{User: regexp.MustCompile("^fkzl$")}},
			Allow: []AllowConfig{{Tunnel: &AllowTunnelConfig{Protocol: []string{"Tcp"}}}},
		}},
	})
	return s
}

// userRequest builds a WebSocket-style request carrying a JWT for a TCP tunnel,
// so only the authentication step decides the outcome.
func userRequest(t *testing.T, path, authHeader string) *http.Request {
	t.Helper()
	claims := &protocol.JwtTunnelConfig{
		Remote:   "10.0.0.1",
		Port:     22,
		Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Sec-WebSocket-Protocol", protocol.JwtHeaderPrefix+token)
	if authHeader != "" {
		r.Header.Set("Authorization", authHeader)
	}
	return r
}

func basicHeader(userPass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userPass))
}

func TestServeHTTPUsers(t *testing.T) {
	s := newUserServer(t)

	t.Run("no credentials", func(t *testing.T) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, userRequest(t, "/xyz/fkzl", ""))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d; want 401", w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != `Basic realm="wstunnel"` {
			t.Fatalf("WWW-Authenticate = %q", got)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, userRequest(t, "/xyz/fkzl", basicHeader("fkzl:nope")))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d; want 401", w.Code)
		}
	})

	t.Run("user without a rule", func(t *testing.T) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, userRequest(t, "/xyz/klrk", basicHeader("klrk:other")))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d; want 403", w.Code)
		}
	})

	t.Run("user with a rule gets past the rules", func(t *testing.T) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, userRequest(t, "/xyz/fkzl", basicHeader("fkzl:secret")))
		if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
			t.Fatalf("status = %d; want the request to pass authentication and rules", w.Code)
		}
	})
}
