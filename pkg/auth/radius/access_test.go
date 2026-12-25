package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	lradius "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/pkg/auth"
)

const testSecret = "test-shared-secret"

// fakeServer answers on a loopback port with handle, and returns its address.
func fakeServer(t *testing.T, handle lradius.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &lradius.PacketServer{SecretSource: lradius.StaticSecretSource([]byte(testSecret)), Handler: handle}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String()
}

// validMAC reports whether packet's Message-Authenticator is right for it.
func validMAC(packet *lradius.Packet) bool {
	b, err := packet.MarshalBinary()
	if err != nil {
		return false
	}
	for i := 20; i+1 < len(b); i += int(b[i+1]) {
		if b[i] == 80 && b[i+1] == 18 {
			got := append([]byte(nil), b[i+2:i+18]...)
			clear(b[i+2 : i+18])
			m := hmac.New(md5.New, []byte(testSecret))
			m.Write(b)
			return hmac.Equal(got, m.Sum(nil))
		}
	}
	return false
}

// reply answers with code, adding a Message-Authenticator unless mac says not to.
func reply(w lradius.ResponseWriter, r *lradius.Request, code lradius.Code, mac string) {
	resp := r.Response(code)
	if mac != "none" {
		_ = rfc2869.MessageAuthenticator_Set(resp, make([]byte, 16))
		b, _ := resp.MarshalBinary() // carries the request authenticator
		m := hmac.New(md5.New, []byte(testSecret))
		m.Write(b)
		sum := m.Sum(nil)
		if mac == "wrong" {
			sum[0] ^= 1
		}
		_ = rfc2869.MessageAuthenticator_Set(resp, sum)
	}
	_ = w.Write(resp)
}

func backendFor(t *testing.T, section string) *backend {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(section), &n); err != nil {
		t.Fatal(err)
	}
	p, err := parse(n.Content[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = b.Close(ctx)
	})
	return b.(*backend)
}

func authSection(addr string) string {
	return "auth_server: " + addr + "\nsecret: " + testSecret + "\ntimeout: 500ms\nnas_identifier: gw1\n"
}

func TestAccessRequest(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	addr := fakeServer(t, func(w lradius.ResponseWriter, r *lradius.Request) {
		mu.Lock()
		seen = []string{rfc2865.UserName_GetString(r.Packet), rfc2865.UserPassword_GetString(r.Packet),
			rfc2865.NASIdentifier_GetString(r.Packet), rfc2865.CallingStationID_GetString(r.Packet)}
		mu.Unlock()
		if !validMAC(r.Packet) {
			return
		}
		switch rfc2865.UserPassword_GetString(r.Packet) {
		case "good":
			reply(w, r, lradius.CodeAccessAccept, "")
		case "challenge":
			reply(w, r, lradius.CodeAccessChallenge, "")
		case "nomac":
			reply(w, r, lradius.CodeAccessAccept, "none")
		case "badmac":
			reply(w, r, lradius.CodeAccessAccept, "wrong")
		default:
			reply(w, r, lradius.CodeAccessReject, "")
		}
	})
	b := backendFor(t, authSection(addr))
	check := func(password string) error {
		return b.Authenticate(context.Background(), auth.Request{User: "alice", Secret: password, ClientAddr: "10.1.2.3:4"})
	}

	if err := check("good"); err != nil {
		t.Fatalf("accept: %v", err)
	}
	mu.Lock()
	got := strings.Join(seen, " ")
	mu.Unlock()
	if got != "alice good gw1 10.1.2.3" {
		t.Fatalf("server saw %q", got)
	}
	for password, want := range map[string]error{
		"bad":       auth.ErrRejected,
		"challenge": auth.ErrRejected,
		"nomac":     auth.ErrUnavailable,
		"badmac":    auth.ErrUnavailable,
	} {
		if err := check(password); !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", password, err, want)
		}
	}
}

func TestSilentServerIsUnavailable(t *testing.T) {
	addr := fakeServer(t, func(lradius.ResponseWriter, *lradius.Request) {})
	start := time.Now()
	err := backendFor(t, authSection(addr)).Authenticate(context.Background(), auth.Request{User: "a", Secret: "s"})
	if !errors.Is(err, auth.ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}

func TestOversizedCredentialsAreNotSent(t *testing.T) {
	var asked sync.Map
	addr := fakeServer(t, func(w lradius.ResponseWriter, r *lradius.Request) {
		asked.Store("yes", true)
		reply(w, r, lradius.CodeAccessAccept, "")
	})
	b := backendFor(t, authSection(addr))
	for _, req := range []auth.Request{
		{User: "a", Secret: strings.Repeat("x", 129)},
		{User: strings.Repeat("u", 254), Secret: "s"},
	} {
		if err := b.Authenticate(context.Background(), req); !errors.Is(err, auth.ErrRejected) {
			t.Errorf("err = %v, want ErrRejected", err)
		}
	}
	if _, ok := asked.Load("yes"); ok {
		t.Fatal("an oversized credential reached the server")
	}
}

func TestParseConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("s3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := backendFor(t, "acct_server: 127.0.0.1:1813\nsecret_file: "+file+"\n")
	if string(b.cfg.secret) != "s3" || b.cfg.nas != "wstunnel" || b.cfg.timeout != 3*time.Second || b.cfg.retries != 2 {
		t.Fatalf("defaults: %+v", b.cfg)
	}
	for name, section := range map[string]string{
		"both secrets":  "auth_server: h:1\nsecret: a\nsecret_file: " + file + "\n",
		"no secret":     "auth_server: h:1\n",
		"no server":     "secret: a\n",
		"no port":       "auth_server: host\nsecret: a\n",
		"unknown key":   "auth_server: h:1\nsecret: a\nsercet: b\n",
		"missing file":  "auth_server: h:1\nsecret_file: /does/not/exist\n",
		"bad timeout":   "auth_server: h:1\nsecret: a\ntimeout: soon\n",
		"zero timeout":  "auth_server: h:1\nsecret: a\ntimeout: 0s\n",
		"minus retries": "auth_server: h:1\nsecret: a\nretries: -1\n",
		"empty section": "{}\n",
	} {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(section), &n); err != nil {
			t.Fatal(err)
		}
		if _, err := parse(n.Content[0]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := auth.Lookup("radius"); !ok {
		t.Error("radius is not registered")
	}
}
