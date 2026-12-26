package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The authentication gate runs before wtServer.Upgrade, so a rejected client
// never gets a WebTransport session. The gate is tested directly; a full
// session needs a QUIC client, which the package does not have a harness for.
func TestWebTransportAuthenticate(t *testing.T) {
	w := NewWebTransportServer(newUserServer(t))

	t.Run("no credentials", func(t *testing.T) {
		rw := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodConnect, "/xyz/fkzl", nil)
		user, _, ok := w.authenticate(rw, r)
		if ok || user != "" {
			t.Fatalf("authenticate = (%q, %v); want (\"\", false)", user, ok)
		}
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d; want 401", rw.Code)
		}
		if got := rw.Header().Get("WWW-Authenticate"); got != `Basic realm="wstunnel"` {
			t.Fatalf("WWW-Authenticate = %q", got)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		rw := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodConnect, "/xyz/fkzl", nil)
		r.Header.Set("Authorization", basicHeader("fkzl:nope"))
		if _, _, ok := w.authenticate(rw, r); ok || rw.Code != http.StatusUnauthorized {
			t.Fatalf("ok = %v, status = %d; want false, 401", ok, rw.Code)
		}
	})

	t.Run("correct credentials", func(t *testing.T) {
		rw := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodConnect, "/xyz/other", nil)
		r.Header.Set("Authorization", basicHeader("fkzl:secret"))
		user, _, ok := w.authenticate(rw, r)
		if !ok || user != "fkzl" {
			t.Fatalf("authenticate = (%q, %v); want (\"fkzl\", true)", user, ok)
		}
		if rw.Code != http.StatusOK {
			t.Fatalf("status = %d; a success must not write a response", rw.Code)
		}
	})
}
