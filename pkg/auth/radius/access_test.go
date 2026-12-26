package radius

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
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
func reply(w lradius.ResponseWriter, r *lradius.Request, code lradius.Code, mac string, vsas ...[]byte) {
	resp := r.Response(code)
	for _, v := range vsas {
		resp.Add(rfc2865.VendorSpecific_Type, v)
	}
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
		_, err := b.Authenticate(context.Background(), auth.Request{User: "alice", Secret: password, ClientAddr: "10.1.2.3:4"})
		return err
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
	_, err := backendFor(t, authSection(addr)).Authenticate(context.Background(), auth.Request{User: "a", Secret: "s"})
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
		if _, err := b.Authenticate(context.Background(), req); !errors.Is(err, auth.ErrRejected) {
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
		"vendor 0":      "auth_server: h:1\nsecret: a\nvendor_id: 0\n",
		"vendor 2^24":   "auth_server: h:1\nsecret: a\nvendor_id: 16777216\n",
		"vendor name":   "auth_server: h:1\nsecret: a\nvendor_id: abc\n",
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

// vsa builds a Vendor-Specific value from raw sub-attribute bytes.
func vsa(vendor uint32, subs ...[]byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, vendor)
	for _, s := range subs {
		out = append(out, s...)
	}
	return out
}

func sub(typ byte, value string) []byte {
	return append([]byte{typ, byte(2 + len(value))}, value...)
}

func TestAccessAcceptRules(t *testing.T) {
	const ours = 16080443
	replies := map[string][][]byte{
		"rules": {
			vsa(ours, sub(1, "first")),
			vsa(9, sub(1, "another vendor")),
			vsa(ours, sub(2, "no"), sub(1, "second")), // packed into one attribute
			vsa(ours, sub(3, "tunnel"), sub(4, "tunnel2")),
		},
		"none":      nil,
		"other":     {vsa(9, sub(1, "x"))},
		"reserved":  {vsa(ours, sub(1, "a"), sub(5, "x"))},
		"unknown":   {vsa(ours, sub(9, "x"))},
		"truncated": {vsa(ours, []byte{1, 40, 'x'})},
		"short":     {vsa(ours, []byte{1})},
		"empty":     {vsa(ours)},
	}
	addr := fakeServer(t, func(w lradius.ResponseWriter, r *lradius.Request) {
		reply(w, r, lradius.CodeAccessAccept, "", replies[rfc2865.UserPassword_GetString(r.Packet)]...)
	})
	login := func(section, password string) (auth.Grant, error) {
		return backendFor(t, section).Authenticate(context.Background(), auth.Request{User: "alice", Secret: password})
	}

	got, err := login(authSection(addr), "rules")
	if err != nil || !slices.Equal(got.Allow, []string{"first", "second"}) || !slices.Equal(got.Deny, []string{"no"}) ||
		!slices.Equal(got.Local, []string{"tunnel"}) || !slices.Equal(got.Remote, []string{"tunnel2"}) {
		t.Fatalf("rules = %+v, %v", got, err)
	}
	for _, password := range []string{"none", "other"} {
		if got, err := login(authSection(addr), password); err != nil || len(got.Allow)+len(got.Deny) != 0 {
			t.Errorf("%s = %+v, %v; want no rules", password, got, err)
		}
	}
	for _, password := range []string{"reserved", "unknown", "truncated", "short", "empty"} {
		if got, err := login(authSection(addr), password); !errors.Is(err, auth.ErrRejected) || len(got.Allow) != 0 {
			t.Errorf("%s = %+v, %v; want a refusal", password, got, err)
		}
	}
	if got, err := login(authSection(addr)+"vendor_id: 9\n", "rules"); err != nil || !slices.Equal(got.Allow, []string{"another vendor"}) {
		t.Errorf("vendor 9 = %+v, %v", got, err)
	}
}

// The log says what judges a login, and names another vendor's ID when nothing
// of ours came: the sign of IDs that differ.
func TestAccessAcceptLogsWhoJudges(t *testing.T) {
	const ours = 16080443
	replies := map[string][][]byte{
		"allow":       {vsa(ours, sub(1, "a"), sub(2, "d"))},
		"deny":        {vsa(ours, sub(2, "d"))},
		"other":       {vsa(9, sub(1, "x"))},
		"tunnels":     {vsa(ours, sub(3, "l"))},
		"deny+tunnel": {vsa(ours, sub(2, "d"), sub(4, "r"))},
		"all":         {vsa(ours, sub(1, "a"), sub(3, "l"))},
	}
	addr := fakeServer(t, func(w lradius.ResponseWriter, r *lradius.Request) {
		reply(w, r, lradius.CodeAccessAccept, "", replies[rfc2865.UserPassword_GetString(r.Packet)]...)
	})
	b := backendFor(t, authSection(addr))
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(previous)

	for password, want := range map[string]string{
		"allow":       "rules=radius allow=1 deny=1 local=0 remote=0",
		"deny":        "rules=file+deny allow=0 deny=1 local=0 remote=0",
		"other":       "rules=file allow=0 deny=0 local=0 remote=0 vendor_ids=[9]",
		"tunnels":     "rules=file+tunnels allow=0 deny=0 local=1 remote=0",
		"deny+tunnel": "rules=file+deny+tunnels allow=0 deny=1 local=0 remote=1",
		"all":         "rules=radius allow=1 deny=0 local=1 remote=0",
	} {
		out.Reset()
		if _, err := b.Authenticate(context.Background(), auth.Request{User: "alice", Secret: password}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: log lacks %q: %s", password, want, out.String())
		}
	}
}
