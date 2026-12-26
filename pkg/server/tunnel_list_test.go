package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/quic-go/quic-go/http3"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

var listedTunnels = auth.Grant{Local: []string{"socks5://1080"}, Remote: []string{"tcp://2222:localhost:22"}}

func listServer(t *testing.T, p *recordingProvider) *Server {
	t.Helper()
	s := NewServer(Config{PathPrefix: "v1"})
	t.Cleanup(func() { _ = s.Close() })
	rules := hardeningRules(t)
	rules.providers = []namedProvider{{name: "fake", listed: true}}
	rules.backends = []auth.Provider{p}
	s.SetRules(rules)
	return s
}

func askList(s *Server, path, credentials string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if credentials != "" {
		r.Header.Set("Authorization", basicHeader(credentials))
	}
	r.Header.Set(protocol.TunnelListHeader, "1")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	return rec
}

func checkList(t *testing.T, status int, header http.Header, body []byte, want auth.Grant) {
	t.Helper()
	var got protocol.TunnelList
	if status != http.StatusOK || header.Get(protocol.TunnelListHeader) != "1" ||
		header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, headers %v", status, header)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Local, want.Local) || !slices.Equal(got.Remote, want.Remote) {
		t.Fatalf("list = %+v, want %+v", got, want)
	}
}

func TestTunnelList(t *testing.T) {
	provider := &recordingProvider{grant: listedTunnels}
	s := listServer(t, provider)
	for credentials, want := range map[string]auth.Grant{"remote:secret": listedTunnels, "fkzl:pw": {}} {
		rec := askList(s, "/v1/events", credentials)
		checkList(t, rec.Code, rec.Header(), rec.Body.Bytes(), want)
	}
	open := NewServer(Config{})
	rec := askList(open, "/v1/events", "")
	checkList(t, rec.Code, rec.Header(), rec.Body.Bytes(), auth.Grant{})

	for name, tc := range map[string]struct {
		path, credentials string
		status            int
	}{
		"wrong password": {"/v1/events", "fkzl:nope", http.StatusUnauthorized},
		"other path":     {"/other", "remote:secret", http.StatusNotFound},
	} {
		if rec := askList(s, tc.path, tc.credentials); rec.Code != tc.status {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}

	// Without the header it is a tunnel request with no tunnel.
	r := httptest.NewRequest(http.MethodGet, "/v1/events", nil)
	r.Header.Set("Authorization", basicHeader("remote:secret"))
	plain := httptest.NewRecorder()
	s.ServeHTTP(plain, r)
	if plain.Code != http.StatusUnauthorized || !strings.Contains(plain.Body.String(), "Missing authorization token") {
		t.Errorf("without the header: %d %q", plain.Code, plain.Body)
	}

	provider.grant = auth.Grant{Local: []string{"tcp://nope"}}
	if rec := askList(s, "/v1/events", "remote:secret"); rec.Code != http.StatusUnauthorized {
		t.Errorf("unreadable tunnel: %d", rec.Code)
	}
	provider.grant, provider.err = auth.Grant{}, auth.ErrUnavailable
	if rec := askList(s, "/v1/events", "remote:secret"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("provider down: %d", rec.Code)
	}
	s.acct.stop() // as Shutdown does before it closes real providers
	if rec := askList(s, "/v1/events", "fkzl:pw"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("after shutdown: %d", rec.Code)
	}
}

func TestTunnelListOverHTTP3(t *testing.T) {
	_, url := accountingServer(t, "wts", "", &fakeAccounter{}, func(s *Server) {
		s.rules.providers = []namedProvider{{name: "fake", listed: true}}
		s.rules.backends = []auth.Provider{&recordingProvider{grant: listedTunnels}}
	})
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { _ = tr.Close() })
	r, err := http.NewRequest(http.MethodGet, "https://"+strings.TrimPrefix(url, "wts://")+"/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", basicHeader("remote:secret"))
	r.Header.Set(protocol.TunnelListHeader, "1")
	var resp *http.Response
	waitFor(t, func() bool {
		resp, err = tr.RoundTrip(r)
		return err == nil
	})
	defer func() { _ = resp.Body.Close() }()
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	checkList(t, resp.StatusCode, resp.Header, body[:n], listedTunnels)
}

// waitingProvider answers only when the server gives up on the login.
type waitingProvider struct{ asked chan struct{} }

func (p waitingProvider) Authenticate(ctx context.Context, _ auth.Request) (auth.Grant, error) {
	close(p.asked)
	<-ctx.Done()
	return auth.Grant{}, ctx.Err()
}

// A client must take a server that is stopping for one to ask again.
func TestTunnelListFromAStoppingServer(t *testing.T) {
	s := listServer(t, &recordingProvider{})
	provider := waitingProvider{asked: make(chan struct{})}
	s.rules.backends = []auth.Provider{provider}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- askList(s, "/v1/events", "remote:secret") }()
	<-provider.asked
	s.acct.stop()
	if rec := <-done; rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
}
