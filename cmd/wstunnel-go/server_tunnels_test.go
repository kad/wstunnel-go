package main

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/client"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/server"
)

var stubTunnels atomic.Pointer[auth.Grant]

type tunnelStub struct{}

func (tunnelStub) Authenticate(context.Context, auth.Request) (auth.Grant, error) {
	return *stubTunnels.Load(), nil
}

func (tunnelStub) Close(context.Context) error { return nil }

func init() {
	auth.Register("tunnelstub", func(*yaml.Node) (auth.Parsed, error) {
		return auth.Parsed{New: func() (auth.Backend, error) { return tunnelStub{}, nil }, Authenticates: true}, nil
	})
}

// freePort is a loopback address nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	return ln.Addr().String()
}

// tunnelClient is the config of a client of a server that adds grant to its
// login, and the number of requests the server got.
func tunnelClient(t *testing.T, grant auth.Grant) (*client.Config, *atomic.Int32) {
	t.Helper()
	stubTunnels.Store(&grant)
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rules, []byte("auth_providers: [local, tunnelstub]\ntunnelstub: {}\n"+
		"restrictions:\n- name: all\n  match:\n  - !Any {}\n  allow:\n  - !Tunnel {}\n  - !ReverseTunnel {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := server.NewServer(server.Config{PathPrefix: "v1", RestrictConfig: rules})
	if err := s.StartError(); err != nil {
		t.Fatal(err)
	}
	var lists atomic.Int32
	srv := httptest.NewServer(countLists(s, &lists))
	t.Cleanup(func() { _ = s.Close(); srv.Close() })
	return &client.Config{
		ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), PathPrefix: "v1",
		HttpUpgradeCredentials: "Basic " + base64.StdEncoding.EncodeToString([]byte("remote:secret")),
	}, &lists
}

func echoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func carries(addr string) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 2)
		_, err = conn.Write([]byte("hi"))
		if err == nil {
			_, err = io.ReadFull(conn, buf)
		}
		_ = conn.Close()
		if err == nil {
			return true
		}
	}
	return false
}

// run is startClient, which returns only when it cannot go on.
func run(config *client.Config) <-chan error {
	done := make(chan error, 1)
	go func() { done <- startClient(nil, config) }()
	return done
}

func failsWith(t *testing.T, config *client.Config, says string) {
	t.Helper()
	select {
	case err := <-run(config):
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("err = %v, want %q", err, says)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("still running, want %q", says)
	}
}

func TestServerTunnelsNeedTheFlag(t *testing.T) {
	config, lists := tunnelClient(t, auth.Grant{Local: []string{"tcp://" + freePort(t) + ":" + echoTarget(t)}})
	failsWith(t, config, "no tunnels specified")
	if lists.Load() != 0 {
		t.Fatal("the client asked without the flag")
	}
}

func TestServerTunnelsAreOpened(t *testing.T) {
	target, local, reverse := echoTarget(t), freePort(t), freePort(t)
	config, _ := tunnelClient(t, auth.Grant{Local: []string{"tcp://" + local + ":" + target}, Remote: []string{"tcp://" + reverse + ":" + target}})
	config.AcceptServerTunnels = true
	done := run(config)
	if !carries(local) || !carries(reverse) {
		t.Fatal("a server tunnel carries nothing")
	}
	select {
	case err := <-done:
		t.Fatalf("the client stopped: %v", err)
	default:
	}
}

func TestServerTunnelsSameAsOwnAreOpenedOnce(t *testing.T) {
	target, local, reverse := echoTarget(t), freePort(t), freePort(t)
	_, port, _ := net.SplitHostPort(local)
	config, _ := tunnelClient(t, auth.Grant{Local: []string{"tcp://" + local + ":" + target}, Remote: []string{"tcp://" + reverse + ":" + target}})
	config.AcceptServerTunnels = true
	// Spelled without the default bind address.
	config.LocalToRemote = []string{"tcp://" + port + ":" + target}
	config.RemoteToLocal = []string{"tcp://" + reverse + ":" + target}
	done := run(config)
	if !carries(local) {
		t.Fatal("the tunnel carries nothing")
	}
	select {
	case err := <-done:
		t.Fatalf("the client stopped: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestServerTunnelsFailures(t *testing.T) {
	config, _ := tunnelClient(t, auth.Grant{})
	config.AcceptServerTunnels = true
	failsWith(t, config, "no tunnels specified, and the server adds none")

	target := echoTarget(t)
	config, _ = tunnelClient(t, auth.Grant{Local: []string{"tcp://" + target + ":" + target}})
	config.AcceptServerTunnels = true
	failsWith(t, config, "address already in use")

	local := freePort(t)
	config, _ = tunnelClient(t, auth.Grant{Local: []string{"tcp://" + local + ":" + target}})
	config.AcceptServerTunnels = true
	config.LocalToRemote = []string{"tcp://" + local + ":other.example:1"}
	failsWith(t, config, "address already in use")
}

func countLists(next http.Handler, n *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(protocol.TunnelListHeader) != "" {
			n.Add(1)
		}
		next.ServeHTTP(w, r)
	})
}

// Two reverse tunnels on one listener would share its visitors between their
// targets.
func TestServerReverseTunnelClash(t *testing.T) {
	target, listen := echoTarget(t), freePort(t)
	config, _ := tunnelClient(t, auth.Grant{Remote: []string{"tcp://" + listen + ":" + target}})
	config.AcceptServerTunnels = true
	config.RemoteToLocal = []string{"tcp://" + listen + ":other.example:1"}
	failsWith(t, config, "another reverse tunnel")

	config, _ = tunnelClient(t, auth.Grant{Remote: []string{"socks5://" + listen + "?login=a&password=b", "socks5://" + listen}})
	config.AcceptServerTunnels = true
	failsWith(t, config, "another reverse tunnel")

	config, _ = tunnelClient(t, auth.Grant{Remote: []string{"udp://" + listen + ":" + target}})
	config.AcceptServerTunnels = true
	config.RemoteToLocal = []string{"tcp://" + listen + ":" + target}
	select {
	case err := <-run(config):
		t.Fatalf("tcp and udp on one port: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

// Our own -L that could not listen does not stand in for the server's.
func TestServerTunnelOnAPortOurOwnCouldNotGet(t *testing.T) {
	target := echoTarget(t)
	spec := "tcp://" + target + ":" + target
	config, _ := tunnelClient(t, auth.Grant{Local: []string{spec}})
	config.AcceptServerTunnels = true
	config.LocalToRemote = []string{spec}
	failsWith(t, config, "address already in use")
}
