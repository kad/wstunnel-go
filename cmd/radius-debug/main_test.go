package main

import (
	"io"
	"maps"
	"slices"
	"testing"

	"github.com/kad/wstunnel-go/internal/radiusdebug"
)

func run(args ...string) (listen []string, secret string, users map[string]string, err error) {
	app := newApp(func(l []string, s *radiusdebug.Server) error {
		listen, secret, users = l, string(s.Secret), s.Users
		return nil
	})
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	err = app.Run(append([]string{"radius-debug"}, args...))
	return
}

func TestFlags(t *testing.T) {
	// A comma or a colon belongs to the password.
	listen, secret, users, err := run("--secret", "s,1", "--user", "alice:a,b:c", "--user", "bob:pw")
	want := map[string]string{"alice": "a,b:c", "bob": "pw"}
	if err != nil || !slices.Equal(listen, []string{"127.0.0.1:1812", "127.0.0.1:1813"}) || secret != "s,1" || !maps.Equal(users, want) {
		t.Fatalf("listen %q, secret %q, users %v, err %v", listen, secret, users, err)
	}
	// One address for both is one socket.
	listen, _, _, err = run("--secret", "s", "--listen", "127.0.0.1:9", "--acct-listen", "127.0.0.1:9")
	if err != nil || !slices.Equal(listen, []string{"127.0.0.1:9"}) {
		t.Fatalf("listen %q, err %v", listen, err)
	}
	for _, args := range [][]string{
		{"--user", "a:b"},                      // no secret
		{"--secret", "s", "--user", "nocolon"}, // no password
		{"--secret", "s", "--user", ":pw"},     // no name
		{"--secret", "s", "stray"},             // no arguments are taken
	} {
		if _, _, _, err := run(args...); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestRuleFlags(t *testing.T) {
	var got *radiusdebug.Server
	app := newApp(func(_ []string, s *radiusdebug.Server) error { got = s; return nil })
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	err := app.Run([]string{"radius-debug", "--secret", "s", "--user", "alice:pw", "--vendor-id", "42",
		"--allow", "alice=tunnel tcp *:22,23", "--allow", "alice=reverse unix /a=b", "--deny", "alice=tunnel tun",
		"--tunnel-local", "alice=socks5://1080", "--tunnel-remote", "alice=tcp://2222:localhost:22"})
	if err != nil || got.VendorID != 42 ||
		!slices.Equal(got.Allow["alice"], []string{"tunnel tcp *:22,23", "reverse unix /a=b"}) ||
		!slices.Equal(got.Deny["alice"], []string{"tunnel tun"}) ||
		!slices.Equal(got.Local["alice"], []string{"socks5://1080"}) ||
		!slices.Equal(got.Remote["alice"], []string{"tcp://2222:localhost:22"}) {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, args := range [][]string{
		{"--allow", "tunnel tun"},                     // no user
		{"--user", "a:p", "--deny", "bob=tunnel tun"}, // not a user
		{"--user", "a:p", "--allow", "a="},            // no rule
		{"--vendor-id", "16777216"},                   // too big
		{"--tunnel-local", "bob=socks5://1"},
		{"--tunnel-remote", "a"},
	} {
		if err := app.Run(append([]string{"radius-debug", "--secret", "s"}, args...)); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}
