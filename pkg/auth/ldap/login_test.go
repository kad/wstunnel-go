package ldap

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
)

func TestGrantFrom(t *testing.T) {
	g, err := grantFrom(goldap.NewEntry("uid=alice,dc=example", map[string][]string{
		"wstallow":        {"a1", "a2"},
		"wstDeny":         {"d"},
		"WSTTUNNELLOCAL":  {"l"},
		"wsttunnelremote": {"r"},
		"mail":            {"alice@example.com"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := auth.Grant{Allow: []string{"a1", "a2"}, Deny: []string{"d"}, Local: []string{"l"}, Remote: []string{"r"}}
	if !reflect.DeepEqual(g, want) {
		t.Errorf("grant = %+v, want %+v", g, want)
	}
	// A misspelt attribute must not leave the user to the file's rules.
	_, err = grantFrom(goldap.NewEntry("uid=typo,dc=example", map[string][]string{"wstAlow": {"x"}}))
	if !errors.Is(err, auth.ErrRejected) {
		t.Errorf("misspelt attribute: err = %v", err)
	}
}

func TestExactName(t *testing.T) {
	e := goldap.NewEntry("uid=alice,dc=example", map[string][]string{"uid": {"alice", "al"}})
	for name, want := range map[string]bool{
		"alice": true, "al": true,
		"Alice": false, " alice": false, "alice ": false, "\uff41lice": false, "al\u00adice": false, "": false,
	} {
		if got := exactName(e, "uid", name); got != want {
			t.Errorf("exactName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestInGroup(t *testing.T) {
	group, err := goldap.ParseDN("cn=tunnel,ou=groups,dc=example,dc=com")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		memberOf []string
		want     bool
	}{
		{[]string{"cn=other,dc=com", "CN=Tunnel,OU=Groups,DC=example,DC=com"}, true},
		{[]string{"cn=tunnel,ou=groups,dc=example,dc=org"}, false},
		{[]string{"nonsense"}, false},
		{nil, false},
	} {
		e := goldap.NewEntry("uid=a,dc=example", map[string][]string{"memberOf": c.memberOf})
		if got := inGroup(e, group); got != c.want {
			t.Errorf("inGroup(%v) = %v", c.memberOf, got)
		}
	}
}

func TestBindError(t *testing.T) {
	for _, code := range []uint16{49, 48, 19, 53} {
		if err := bindError(goldap.NewError(code, errors.New("no"))); !errors.Is(err, auth.ErrRejected) {
			t.Errorf("code %d: %v", code, err)
		}
	}
	for _, err := range []error{
		goldap.NewError(goldap.LDAPResultBusy, errors.New("busy")),
		goldap.NewError(goldap.LDAPResultUnavailable, errors.New("down")),
		goldap.NewError(goldap.ErrorNetwork, io.ErrUnexpectedEOF),
		io.ErrUnexpectedEOF,
	} {
		if got := bindError(err); !errors.Is(got, auth.ErrUnavailable) {
			t.Errorf("%v: %v", err, got)
		}
	}
}

func TestMustChange(t *testing.T) {
	ppolicy := func(code int8, grace, expire int64) []goldap.Control {
		return []goldap.Control{&goldap.ControlBeheraPasswordPolicy{Error: code, Grace: grace, Expire: expire}}
	}
	if !mustChange(ppolicy(goldap.BeheraChangeAfterReset, -1, -1)) {
		t.Error("change after reset accepted")
	}
	for name, c := range map[string][]goldap.Control{"grace": ppolicy(-1, 2, -1), "expiring": ppolicy(-1, -1, 60), "none": nil} {
		if mustChange(c) {
			t.Errorf("%s: refused", name)
		}
	}
}

func startBackend(t *testing.T, text string) *backend {
	t.Helper()
	p, err := parseYAML(t, text)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.New()
	if err != nil {
		t.Fatal(err)
	}
	return b.(*backend)
}

func TestEmptySecret(t *testing.T) {
	// Nothing listens there: an empty password must be refused without asking.
	b := startBackend(t, with("url: ldap://127.0.0.1:1"))
	_, err := b.Authenticate(context.Background(), auth.Request{User: "alice"})
	if !errors.Is(err, auth.ErrRejected) {
		t.Errorf("err = %v", err)
	}
}

func TestSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	for _, extra := range []string{"start_tls: false", "start_tls: true"} {
		b := startBackend(t, with("url: ldap://"+l.Addr().String(), extra, "timeout: 500ms"))
		start := time.Now()
		_, err = b.Authenticate(context.Background(), auth.Request{User: "alice", Secret: "x"})
		if !errors.Is(err, auth.ErrUnavailable) {
			t.Errorf("%s: err = %v", extra, err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: took %v", extra, took)
		}
	}
}

// A server that agrees to StartTLS and then never does the handshake.
func TestStalledStartTLS(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			if _, err := c.Read(make([]byte, 512)); err == nil {
				// ExtendedResponse, success, to message 1.
				_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
			}
		}
	}()
	b := startBackend(t, with("url: ldap://"+l.Addr().String(), "start_tls: true", "timeout: 1s"))
	for range 5 {
		start := time.Now()
		_, err = b.Authenticate(context.Background(), auth.Request{User: "alice", Secret: "x"})
		if !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
		if took := time.Since(start); took > 1500*time.Millisecond {
			t.Fatalf("took %v with a timeout of 1s", took)
		}
	}
}

// A canceled request must not wait out the timeout, wherever the login stands.
func TestCancelDuringLogin(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	for name, url := range map[string]string{"ldaps handshake": "ldaps://", "bind": "ldap://"} {
		b := startBackend(t, with("url: "+url+l.Addr().String(), "timeout: 10s"))
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		_, err := b.Authenticate(ctx, auth.Request{User: "alice", Secret: "x"})
		if !errors.Is(err, auth.ErrUnavailable) {
			t.Errorf("%s: err = %v", name, err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: took %v after cancel", name, took)
		}
	}
}
