package radiusdebug

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

type buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func start(t *testing.T) (string, *buffer) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	out := &buffer{}
	s := &Server{Secret: []byte("right"), Users: map[string]string{"alice": "pw-of-alice"}, Out: out}
	go func() { _ = s.Serve(pc) }()
	return pc.LocalAddr().String(), out
}

func exchange(addr string, p *radius.Packet) (*radius.Packet, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return radius.Exchange(ctx, p, addr)
}

func login(t *testing.T, addr, secret, user, password string) (*radius.Packet, error) {
	t.Helper()
	p := radius.New(radius.CodeAccessRequest, []byte(secret))
	_ = rfc2865.UserName_SetString(p, user)
	_ = rfc2865.UserPassword_SetString(p, password)
	_ = rfc2869.MessageAuthenticator_Set(p, make([]byte, 16))
	b, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(md5.New, []byte(secret))
	m.Write(b)
	_ = rfc2869.MessageAuthenticator_Set(p, m.Sum(nil))
	return exchange(addr, p)
}

func wantInOutput(t *testing.T, out *buffer, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestLoginsSayWhyTheyFail(t *testing.T) {
	addr, out := start(t)
	for _, c := range []struct {
		user, password string
		code           radius.Code
	}{
		{"alice", "pw-of-alice", radius.CodeAccessAccept},
		{"alice", "guess", radius.CodeAccessReject},
		{"bob", "guess", radius.CodeAccessReject},
	} {
		reply, err := login(t, addr, "right", c.user, c.password)
		if err != nil || reply.Code != c.code {
			t.Fatalf("%s/%s: %v, %v", c.user, c.password, reply, err)
		}
	}
	wantInOutput(t, out, "Access-Accept", "wrong password", "unknown user", `User-Name: "bob"`, "User-Password: 5 bytes")
	if strings.Contains(out.String(), "pw-of-alice") || strings.Contains(out.String(), "guess") {
		t.Errorf("a password was printed:\n%s", out)
	}
}

// A real server stays silent here too, which leaves the user guessing.
func TestWrongSecretIsExplained(t *testing.T) {
	addr, out := start(t)
	if _, err := login(t, addr, "wrong", "alice", "pw-of-alice"); err == nil {
		t.Fatal("answered a login signed with another secret")
	}
	acct := radius.New(radius.CodeAccountingRequest, []byte("wrong"))
	if _, err := exchange(addr, acct); err == nil {
		t.Fatal("answered accounting signed with another secret")
	}
	wantInOutput(t, out, "Message-Authenticator is missing or wrong", "bad secret")
}

func TestAccountingIsPrinted(t *testing.T) {
	addr, out := start(t)
	p := radius.New(radius.CodeAccountingRequest, []byte("right"))
	_ = rfc2866.AcctStatusType_Set(p, rfc2866.AcctStatusType_Value_Stop)
	_ = rfc2865.UserName_SetString(p, "alice")
	_ = rfc2866.AcctInputOctets_Set(p, 1234)
	_ = rfc2866.AcctTerminateCause_Set(p, rfc2866.AcctTerminateCause_Value_AdminReboot)
	_ = rfc2869.EventTimestamp_Set(p, time.Unix(0, 0))
	reply, err := exchange(addr, p)
	if err != nil || reply.Code != radius.CodeAccountingResponse {
		t.Fatalf("%v, %v", reply, err)
	}
	wantInOutput(t, out, "Accounting-Request", "Acct-Status-Type: Stop", `User-Name: "alice"`,
		"Acct-Input-Octets: 1234", "Acct-Terminate-Cause: Admin-Reboot", "Event-Timestamp: 19")
}

func TestAcceptCarriesTheUsersRules(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	s := &Server{Secret: []byte("right"), Users: map[string]string{"alice": "pw", "bob": "pw"}, Out: &buffer{},
		Allow: map[string][]string{"alice": {"tunnel tcp *:22"}}, Deny: map[string][]string{"alice": {"tunnel tcp *:23"}},
		Local: map[string][]string{"alice": {"socks5://1080"}}, Remote: map[string][]string{"alice": {"tcp://1:h:2"}},
		VendorID: 42}
	go func() { _ = s.Serve(pc) }()
	rules := func(user string) (out []string) {
		reply, err := login(t, pc.LocalAddr().String(), "right", user, "pw")
		if err != nil {
			t.Fatal(err)
		}
		for _, avp := range reply.Attributes {
			if avp.Type != rfc2865.VendorSpecific_Type {
				continue
			}
			vendor, v, err := radius.VendorSpecific(avp.Attribute)
			if err != nil || vendor != 42 || len(v) < 2 || int(v[1]) != len(v) {
				t.Fatalf("vendor %d, value %q, %v", vendor, v, err)
			}
			out = append(out, fmt.Sprintf("%d %s", v[0], v[2:]))
		}
		return out
	}
	if got := rules("alice"); !slices.Equal(got, []string{"1 tunnel tcp *:22", "2 tunnel tcp *:23", "3 socks5://1080", "4 tcp://1:h:2"}) {
		t.Errorf("alice = %q", got)
	}
	if got := rules("bob"); got != nil {
		t.Errorf("bob = %q", got)
	}
}
