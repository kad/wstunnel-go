package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/server"
)

// stubTunnels is what the "tunnelstub" provider answers each login with. Tests
// that set it do not run in parallel.
var stubTunnels auth.Grant

type tunnelStub struct{}

func (tunnelStub) Authenticate(context.Context, auth.Request) (auth.Grant, error) {
	return stubTunnels, nil
}

func (tunnelStub) Close(context.Context) error { return nil }

func init() {
	auth.Register("tunnelstub", func(*yaml.Node) (auth.Parsed, error) {
		return auth.Parsed{New: func() (auth.Backend, error) { return tunnelStub{}, nil }, Authenticates: true}, nil
	})
}

var stubCredentials = "Basic " + base64.StdEncoding.EncodeToString([]byte("remote:secret"))

// stubServer is a server whose logins are answered by tunnelStub.
func stubServer(t *testing.T, config server.Config, grant auth.Grant) *server.Server {
	t.Helper()
	stubTunnels = grant
	config.RestrictConfig = filepath.Join(t.TempDir(), "rules.yaml")
	rules := "auth_providers: [local, tunnelstub]\ntunnelstub: {}\n" +
		"restrictions:\n- name: all\n  match:\n  - !Any {}\n  allow:\n  - !Tunnel {}\n  - !ReverseTunnel {}\n"
	if err := os.WriteFile(config.RestrictConfig, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	config.PathPrefix = "v1"
	s := server.NewServer(config)
	if err := s.StartError(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestFetchServerTunnels(t *testing.T) {
	want := auth.Grant{Local: []string{"socks5://1080"}, Remote: []string{"tcp://2222:localhost:22"}}
	for _, tc := range []struct{ scheme, mode string }{
		{"ws", "rust"}, {"wss", "rust"}, {"ws", "ws"}, {"http", "rust"}, {"https", "rust"}, {"wt", "rust"},
	} {
		t.Run(tc.scheme+"/"+tc.mode, func(t *testing.T) {
			var url string
			config := server.Config{WebsocketProtocol: tc.mode}
			if tc.scheme == "wt" {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := ln.Addr().String()
				_ = ln.Close()
				config.ListenAddr = "wt://" + addr
				s := stubServer(t, config, want)
				go func() { _ = s.Start() }()
				url = "wt://" + addr
			} else {
				srv := httptest.NewUnstartedServer(stubServer(t, config, want))
				srv.Config.Protocols = new(http.Protocols)
				srv.Config.Protocols.SetHTTP1(true)
				srv.Config.Protocols.SetHTTP2(true)
				srv.Config.Protocols.SetUnencryptedHTTP2(true)
				if tc.scheme == "wss" || tc.scheme == "https" {
					srv.EnableHTTP2 = true
					srv.StartTLS()
				} else {
					srv.Start()
				}
				t.Cleanup(srv.Close)
				url = tc.scheme + "://" + srv.Listener.Addr().String()
			}
			c := NewClient(Config{ServerURL: url, PathPrefix: "v1", WebsocketProtocol: tc.mode, HttpUpgradeCredentials: stubCredentials})

			var got protocol.TunnelList
			var err error
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				got, err = c.FetchServerTunnels(context.Background())
				if err == nil || time.Now().After(deadline) {
					break
				}
			}
			if err != nil || !slices.Equal(got.Local, want.Local) || !slices.Equal(got.Remote, want.Remote) {
				t.Fatalf("list = %+v, %v", got, err)
			}
		})
	}
}

func TestFetchServerTunnelsSendsWhatATunnelDoes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/a/b/events" || r.Header.Get("Authorization") != "Bearer tok" ||
			r.Header.Get("X-Extra") != "1" || r.Header.Get(protocol.TunnelListHeader) == "" {
			http.Error(w, "bad request", http.StatusTeapot)
			return
		}
		w.Header().Set(protocol.TunnelListHeader, "1")
		_, _ = w.Write([]byte(`{"local":["socks5://1"],"remote":[]}`))
	}))
	t.Cleanup(srv.Close)
	c := NewClient(Config{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), PathPrefix: "a/b",
		HttpUpgradeCredentials: "Bearer tok", Headers: map[string]string{"X-Extra": "1"}})
	got, err := c.FetchServerTunnels(context.Background())
	if err != nil || !slices.Equal(got.Local, []string{"socks5://1"}) {
		t.Fatalf("list = %+v, %v", got, err)
	}
}

func TestFetchServerTunnelsErrors(t *testing.T) {
	reply := func(status int, marked bool, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if marked {
				w.Header().Set(protocol.TunnelListHeader, "1")
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return "ws" + strings.TrimPrefix(srv.URL, "http")
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for name, tc := range map[string]struct {
		url, says string
		temporary bool
	}{
		"refused":         {reply(401, false, "Unauthorized"), "401", false},
		"old server":      {reply(401, false, "Missing authorization token"), "Missing authorization token", false},
		"not found":       {reply(404, false, ""), "404", false},
		"someone's page":  {reply(200, false, "<html>"), "does not offer server tunnels", false},
		"redirect":        {reply(302, false, ""), "302", false},
		"too long":        {reply(200, true, `{"local":["`+strings.Repeat("a", 70_000)+`"]}`), "too long", false},
		"not JSON":        {reply(200, true, "x"), "unreadable", false},
		"busy":            {reply(503, false, ""), "503", true},
		"too many":        {reply(429, false, ""), "429", true},
		"nothing listens": {"ws" + strings.TrimPrefix(closed.URL, "http"), "", true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewClient(Config{ServerURL: tc.url, PathPrefix: "v1"}).FetchServerTunnels(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.says) || errors.Is(err, ErrServerTunnelsTemporary) != tc.temporary {
				t.Fatalf("err = %v, temporary %v", err, errors.Is(err, ErrServerTunnelsTemporary))
			}
		})
	}
}

func listHandler(t *testing.T, fail int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail > 0 {
			fail--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(protocol.TunnelListHeader, "1")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return NewClient(Config{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), PathPrefix: "v1",
		ConnectionRetryMaxBackoff: 10 * time.Millisecond})
}

func TestServerTunnelsRetriesAndDropsDuplicates(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	c := listHandler(t, 2, `{"local":["tcp://1:h:2","socks5://3?login=a&password=hunter2","tcp://127.0.0.1:1:h:2"],`+
		`"remote":["tcp://4:h:5","tcp://4:h:5"]}`)
	local, remote, err := c.ServerTunnels(context.Background())
	if err != nil || len(local) != 2 || len(remote) != 1 || local[1].Local != "127.0.0.1:3" || remote[0].Protocol.ReverseTcp == nil {
		t.Fatalf("%v %v, %v", local, remote, err)
	}
	if strings.Contains(logs.String(), "hunter2") {
		t.Errorf("the password was logged: %s", logs.String())
	}
}

func TestServerTunnelsTakesAllOrNothing(t *testing.T) {
	for _, body := range []string{`{"local":["tcp://1:h:2","tun://x"]}`, `{"remote":["unix:///run/s"]}`} {
		local, remote, err := listHandler(t, 0, body).ServerTunnels(context.Background())
		if err == nil || local != nil || remote != nil {
			t.Errorf("%s: %v %v, %v", body, local, remote, err)
		}
	}
}

func TestServerTunnelsStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := listHandler(t, 1<<30, "").ServerTunnels(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenTunnelReportsATakenPort(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	c := NewClient(Config{ServerURL: "ws://127.0.0.1:1"})
	for _, arg := range []string{
		"tcp://" + tcp.Addr().String() + ":h:1", "udp://" + udp.LocalAddr().String() + ":h:1",
		"socks5://" + tcp.Addr().String(), "http://" + tcp.Addr().String(),
	} {
		ltr, err := ParseTunnelArg(arg, false)
		if err != nil {
			t.Fatal(err)
		}
		if serve, err := c.OpenTunnel(ltr); err == nil || serve != nil {
			t.Errorf("%s: err = %v", arg, err)
		}
	}
}

func TestFetchServerTunnelsSendsTheHostHeader(t *testing.T) {
	var host string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		w.Header().Set(protocol.TunnelListHeader, "1")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	c := NewClient(Config{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), PathPrefix: "v1",
		Headers: map[string]string{"Host": "front.example"}})
	if _, err := c.FetchServerTunnels(context.Background()); err != nil || host != "front.example" {
		t.Fatalf("host %q, %v", host, err)
	}
}
