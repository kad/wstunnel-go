package server

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"testing"

	"github.com/kad/wstunnel-go/pkg/auth"
)

// recordingProvider answers every request with err and keeps what it was asked.
type recordingProvider struct {
	grant auth.Grant
	err   error
	mu    sync.Mutex // logins arrive together
	seen  []auth.Request
}

func (p *recordingProvider) Authenticate(_ context.Context, req auth.Request) (auth.Grant, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, req)
	return p.grant, p.err
}

// chainRules has the local users "fkzl" (password "pw", token "tok") and "nokey"
// (token only), and the given external providers.
func chainRules(t *testing.T, providers ...auth.Provider) *RestrictionsRules {
	t.Helper()
	r := hardeningRules(t)
	r.Users = append(r.Users, UserConfig{Name: "nokey", TokenSHA256: TokenSHA256("t2")})
	for range providers {
		r.providers = append(r.providers, namedProvider{name: "fake", listed: true})
	}
	r.backends = providers
	return r
}

func chainBasic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func TestChainAsksProviderForUnknownNames(t *testing.T) {
	p := &recordingProvider{}
	r := chainRules(t, p)

	user, err := r.AuthenticateClient(context.Background(), chainBasic("remote", "secret"), "/v1/events", "10.0.0.1:5")
	if err != nil || user != "remote" {
		t.Fatalf("Basic: %q, %v", user, err)
	}
	user, err = r.AuthenticateClient(context.Background(), "Bearer abc", "/xyz/other/events", "10.0.0.2:6")
	if err != nil || user != "other" {
		t.Fatalf("Bearer: %q, %v", user, err)
	}
	want := []auth.Request{{User: "remote", Secret: "secret", ClientAddr: "10.0.0.1:5"}, {User: "other", Secret: "abc", ClientAddr: "10.0.0.2:6"}}
	if len(p.seen) != 2 || p.seen[0] != want[0] || p.seen[1] != want[1] {
		t.Fatalf("provider saw %+v, want %+v", p.seen, want)
	}
}

// A local name is judged locally only: its password, right or wrong, never
// leaves the server.
func TestChainNeverSendsLocalNames(t *testing.T) {
	cases := map[string]struct{ header, path string }{
		"wrong password":    {chainBasic("fkzl", "bad"), "/"},
		"other case":        {chainBasic("FKZL", "pw"), "/"},
		"no password set":   {chainBasic("nokey", "pw"), "/"},
		"wrong token":       {"Bearer bad", "/xyz/fkzl"},
		"token, other case": {"Bearer tok", "/xyz/Fkzl"},
		"empty password":    {chainBasic("remote", ""), "/"},
		"empty name":        {chainBasic("", "pw"), "/"},
		"empty token":       {"Bearer ", "/xyz/remote"},
		"unknown scheme":    {"Digest abc", "/xyz/remote"},
		"malformed basic":   {"Basic !!", "/"},
	}
	p := &recordingProvider{}
	r := chainRules(t, p)
	for name, c := range cases {
		if _, err := r.Authenticate(context.Background(), c.header, c.path); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("%s: err = %v, want ErrAuthFailed", name, err)
		}
	}
	if len(p.seen) != 0 {
		t.Fatalf("provider was asked: %+v", p.seen)
	}
}

func TestChainOutcomes(t *testing.T) {
	cases := map[string]struct {
		first       error
		want        error
		secondAsked int
	}{
		"rejected":    {auth.ErrRejected, ErrAuthFailed, 0},
		"unknown":     {auth.ErrUnknownUser, nil, 1},
		"unavailable": {auth.ErrUnavailable, ErrAuthBusy, 0},
		"other error": {errors.New("boom"), ErrAuthBusy, 0},
	}
	for name, c := range cases {
		first, second := &recordingProvider{err: c.first}, &recordingProvider{}
		r := chainRules(t, first, second)
		_, err := r.Authenticate(context.Background(), chainBasic("remote", "s"), "/")
		if !errors.Is(err, c.want) || len(second.seen) != c.secondAsked {
			t.Errorf("%s: err = %v (want %v), second asked %d (want %d)", name, err, c.want, len(second.seen), c.secondAsked)
		}
	}
	// Every provider saying unknown is a failed login.
	r := chainRules(t, &recordingProvider{err: auth.ErrUnknownUser})
	if _, err := r.Authenticate(context.Background(), chainBasic("remote", "s"), "/"); !errors.Is(err, ErrAuthFailed) {
		t.Errorf("all unknown: err = %v", err)
	}
}

func TestChainBoundsExternalRequests(t *testing.T) {
	for i := 0; i < cap(externalSlots); i++ {
		externalSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for len(externalSlots) > 0 {
			<-externalSlots
		}
	})
	p := &recordingProvider{}
	r := chainRules(t, p)
	if _, err := r.Authenticate(context.Background(), chainBasic("remote", "s"), "/"); !errors.Is(err, ErrAuthBusy) || len(p.seen) != 0 {
		t.Fatalf("err = %v, asked %d; want ErrAuthBusy without asking", err, len(p.seen))
	}
}

func TestChainWithoutStartedProviderFailsClosed(t *testing.T) {
	r := chainRules(t, &recordingProvider{})
	r.backends = nil
	if _, err := r.Authenticate(context.Background(), chainBasic("remote", "s"), "/"); err == nil {
		t.Fatal("a listed provider that never started admitted a request")
	}
}

func TestChainReturnsTheProvidersRules(t *testing.T) {
	p := &recordingProvider{grant: auth.Grant{Allow: []string{"tunnel tcp *:22"}}}
	r := chainRules(t, p)
	user, g, err := r.authenticateGrant(context.Background(), chainBasic("remote", "s"), "/", "")
	if err != nil || user != "remote" || g == nil || len(g.allow) != 1 {
		t.Fatalf("user %q, grant %+v, err %v", user, g, err)
	}
	// A local user has none.
	if _, g, err := r.authenticateGrant(context.Background(), chainBasic("fkzl", "pw"), "/", ""); err != nil || g != nil {
		t.Errorf("local user: grant %+v, err %v", g, err)
	}
	// A rule that cannot be read refuses the login, whatever else came with it.
	p.grant = auth.Grant{Allow: []string{"tunnel tcp *:22", "bogus"}}
	if _, g, err := r.authenticateGrant(context.Background(), chainBasic("remote", "s"), "/", ""); !errors.Is(err, ErrAuthFailed) || g != nil {
		t.Errorf("unreadable rule: grant %+v, err %v", g, err)
	}
}
