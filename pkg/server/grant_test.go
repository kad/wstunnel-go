package server

import (
	"net/netip"
	"regexp"
	"testing"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

func mustGrant(t *testing.T, allow, deny []string) *grant {
	t.Helper()
	g, err := parseGrant(allow, deny)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func forward(host string, port uint16) *protocol.JwtTunnelConfig {
	return &protocol.JwtTunnelConfig{Remote: host, Port: port, Protocol: protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}}}
}

func reverse(bind string, port uint16) *protocol.JwtTunnelConfig {
	return &protocol.JwtTunnelConfig{Remote: bind, Port: port, Protocol: protocol.LocalProtocol{ReverseTcp: &struct{}{}}}
}

func unixReverse(path string) *protocol.JwtTunnelConfig {
	return &protocol.JwtTunnelConfig{Protocol: protocol.LocalProtocol{ReverseUnix: &protocol.ReverseUnixProtocol{Path: path}}}
}

var tunRequest = &protocol.JwtTunnelConfig{Protocol: protocol.LocalProtocol{Tun: &protocol.TunProtocol{}}}

func TestParseGrantRefusesWhatItCannotRead(t *testing.T) {
	for _, rule := range []string{
		"", "tunnel", "forward tcp *:*", "tunnel socks5 *:*", "tunnel tcp host", "tunnel tcp *:", "tunnel tcp *:0",
		"tunnel tcp *:65536", "tunnel tcp *:20-10", "tunnel tcp *:22,", "tunnel tcp ::1:22", "tunnel tcp [host]:22",
		"tunnel tcp 10.0.0.0/33:22", "tunnel tcp a*.corp:22", "tunnel tcp *.:22", "tunnel tcp :22",
		"tunnel tun extra", "reverse tun", "reverse tcp localhost:22", "reverse unix run/x", "reverse unix /a /b",
		"tunnel unix /run/x", "tunnel tcp *:22 extra",
		// A mistyped address is not a host name.
		"tunnel tcp 10.0.0:22", "tunnel tcp 010.0.0.1:22", "tunnel tcp 256.0.0.1:22", "tunnel tcp 127.1:22",
		"tunnel tcp 10.0.0.0-8:22", "tunnel tcp *.10:22", "tunnel tcp ..:22", "tunnel tcp a..b:22", "tunnel tcp .corp:22",
	} {
		if _, err := parseGrant([]string{rule}, nil); err == nil {
			t.Errorf("allow %q was accepted", rule)
		}
		if _, err := parseGrant(nil, []string{rule}); err == nil {
			t.Errorf("deny %q was accepted", rule)
		}
	}
	if g, err := parseGrant(nil, nil); g != nil || err != nil {
		t.Errorf("no rules: %v, %v", g, err)
	}
}

func TestGrantAllows(t *testing.T) {
	for _, tc := range []struct {
		allow, deny      []string
		claims           *protocol.JwtTunnelConfig
		allowed, decides bool
	}{
		{allow: []string{"tunnel tcp *.dev.corp:22,8000-8999"}, claims: forward("x.dev.corp", 22), allowed: true, decides: true},
		{allow: []string{"tunnel tcp *.dev.corp:22,8000-8999"}, claims: forward("X.DEV.CORP.", 8500), allowed: true, decides: true},
		{allow: []string{"tunnel tcp *.dev.corp:*"}, claims: forward("dev.corp", 22), decides: true},
		{allow: []string{"tunnel tcp *.dev.corp:*"}, claims: forward("evildev.corp", 22), decides: true},
		{allow: []string{"tunnel tcp db.corp:5432"}, claims: forward("db.corp", 5433), decides: true},
		{allow: []string{"tunnel tcp db.corp:5432"}, claims: forward("10.0.0.1", 5432), decides: true},
		{allow: []string{"tunnel tcp 10.1.0.0/16:22"}, claims: forward("10.1.2.3", 22), allowed: true, decides: true},
		{allow: []string{"tunnel tcp 10.1.0.0/16:22"}, claims: forward("::ffff:10.1.2.3", 22), allowed: true, decides: true},
		{allow: []string{"tunnel tcp 10.1.0.0/16:22"}, claims: forward("db.corp", 22), decides: true},
		{allow: []string{"tunnel tcp [2001:db8::/32]:443"}, claims: forward("2001:db8::1", 443), allowed: true, decides: true},
		{allow: []string{"tunnel udp *:*"}, claims: forward("10.0.0.1", 1), decides: true},
		{allow: []string{"reverse tcp *:*"}, claims: forward("10.0.0.1", 1), decides: true},
		{allow: []string{"tunnel tcp *:*"}, deny: []string{"tunnel tcp 127.0.0.0/8:*"}, claims: forward("127.0.0.1", 22), decides: true},
		{deny: []string{"tunnel tcp 127.0.0.0/8:*"}, claims: forward("10.0.0.1", 22)},
		{deny: []string{"tunnel tcp 127.0.0.0/8:*"}, claims: forward("0.0.0.0", 22), decides: true},
		{deny: []string{"tunnel tcp *.corp:*"}, claims: forward("a.corp", 22), decides: true},
		{allow: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("127.0.0.1", 9000), allowed: true, decides: true},
		{allow: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("0.0.0.0", 9000), decides: true},
		{allow: []string{"reverse tcp *:*"}, claims: reverse("localhost", 9000), allowed: true, decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("127.0.0.1", 9000), decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("0.0.0.0", 9000), decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("::", 9000), decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("localhost", 9000), decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("127.0.0.1", 0), decides: true},
		{deny: []string{"reverse tcp 127.0.0.1:9000"}, claims: reverse("10.0.0.1", 9000)},
		{allow: []string{"reverse unix /run/x*"}, claims: unixReverse("/run/x1"), allowed: true, decides: true},
		{allow: []string{"reverse unix /run/x*"}, claims: unixReverse("/run/x/../y"), decides: true},
		{deny: []string{"reverse unix /run/x*"}, claims: unixReverse("/run/y/../x1"), decides: true},
		{deny: []string{"reverse unix /run/x"}, claims: unixReverse("x"), decides: true},
		{allow: []string{"tunnel tun"}, claims: tunRequest, allowed: true, decides: true},
		{allow: []string{"tunnel tcp *:*"}, claims: tunRequest, decides: true},
		{allow: []string{"tunnel tun"}, deny: []string{"tunnel tun"}, claims: tunRequest, decides: true},
		{deny: []string{"tunnel tcp *:*"}, claims: tunRequest},
	} {
		allowed, decides := mustGrant(t, tc.allow, tc.deny).allows(tc.claims)
		if allowed != tc.allowed || decides != tc.decides {
			t.Errorf("allow %q deny %q on %s %s:%d = %v, %v; want %v, %v", tc.allow, tc.deny,
				getProtoName(tc.claims.Protocol), tc.claims.Remote, tc.claims.Port, allowed, decides, tc.allowed, tc.decides)
		}
	}
}

func TestGrantDeniesResolvedAddresses(t *testing.T) {
	g := mustGrant(t, nil, []string{"tunnel tcp 127.0.0.0/8:*", "tunnel tcp [::1/128]:*"})
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "64:ff9b::7f00:1", "::1%lo"} {
		if !g.Denied("tcp", netip.AddrPortFrom(netip.MustParseAddr(ip), 80)) {
			t.Errorf("%s was not denied", ip)
		}
	}
	if g.Denied("tcp", netip.MustParseAddrPort("10.0.0.1:80")) {
		t.Error("10.0.0.1 was denied")
	}
	if g.Denied("udp", netip.MustParseAddrPort("127.0.0.1:80")) {
		t.Error("a tcp deny refused udp")
	}
	var none *grant
	if none.Denied("tcp", netip.MustParseAddrPort("127.0.0.1:80")) {
		t.Error("no grant denied something")
	}
	if _, decides := none.allows(forward("127.0.0.1", 80)); decides {
		t.Error("no grant decided something")
	}
}

func TestGrantTunFlows(t *testing.T) {
	for _, tc := range []struct {
		allow, deny      []string
		dst              string
		allowed, decides bool
	}{
		{allow: []string{"tunnel tun"}, dst: "10.0.0.1:80", decides: true},
		{allow: []string{"tunnel tun", "tunnel tcp *:*"}, dst: "10.0.0.1:80", allowed: true, decides: true},
		{allow: []string{"tunnel tcp *:*"}, dst: "127.0.0.1:22", decides: true},
		{allow: []string{"tunnel tcp 0.0.0.0/1:*"}, dst: "127.0.0.1:22", decides: true},
		{allow: []string{"tunnel tcp 127.0.0.1/32:22"}, dst: "127.0.0.1:22", allowed: true, decides: true},
		{allow: []string{"tunnel tcp 127.0.0.1:22"}, dst: "127.0.0.1:23", decides: true},
		{allow: []string{"tunnel tcp db.corp:*"}, dst: "10.0.0.1:80", decides: true},
		{allow: []string{"tunnel tcp *:*"}, deny: []string{"tunnel tcp 10.0.0.0/8:*"}, dst: "10.0.0.1:80", decides: true},
		{deny: []string{"tunnel tcp 10.0.0.0/8:*"}, dst: "10.0.0.1:80", decides: true},
		{deny: []string{"tunnel tcp 10.0.0.0/8:*"}, dst: "192.0.2.1:80"},
	} {
		allowed, decides := mustGrant(t, tc.allow, tc.deny).TunFlow("tcp", netip.MustParseAddrPort(tc.dst))
		if allowed != tc.allowed || decides != tc.decides {
			t.Errorf("allow %q deny %q to %s = %v, %v; want %v, %v", tc.allow, tc.deny, tc.dst, allowed, decides, tc.allowed, tc.decides)
		}
	}
}

// The server listens on Remote, and on Path only without one, so that is what
// both kinds of rules must judge.
func TestReverseUnixRulesJudgeThePathOpened(t *testing.T) {
	claim := func(path, remote string) *protocol.JwtTunnelConfig {
		c := unixReverse(path)
		c.Remote = remote
		return c
	}
	for _, tc := range []struct {
		claims  *protocol.JwtTunnelConfig
		allowed bool
	}{
		{claim("/run/ok/a", "/etc/evil.sock"), false},
		{claim("/run/ok/a", ""), true},
		{claim("/home/client.sock", "/run/ok/s"), true},
	} {
		if allowed, _ := mustGrant(t, []string{"reverse unix /run/ok/*"}, nil).allows(tc.claims); allowed != tc.allowed {
			t.Errorf("allow: path %q remote %q = %v", tc.claims.Protocol.ReverseUnix.Path, tc.claims.Remote, allowed)
		}
		file := &AllowReverseTunnelConfig{UnixPath: &Regexp{regexp.MustCompile("^/run/ok/")}}
		if got := file.Allows(tc.claims); got != tc.allowed {
			t.Errorf("file: path %q remote %q = %v", tc.claims.Protocol.ReverseUnix.Path, tc.claims.Remote, got)
		}
	}
	denied, decides := mustGrant(t, nil, []string{"reverse unix /run/secret/*"}).allows(claim("/tmp/x", "/run/secret/s"))
	if denied || !decides {
		t.Error("a denied listen path got past under another Path")
	}
}

func TestUnixPrefixKeepsItsLastPart(t *testing.T) {
	for _, tc := range []struct {
		rule, path string
		allowed    bool
	}{
		{"/run/a/.*", "/run/abc", false},
		{"/run/a/.*", "/run/a/.x", true},
		{"/run/a/..*", "/run/other", false},
		{"/run/a/*", "/run/ab", false},
		{"/run/a/*", "/run/a/b", true},
		{"/run/a*", "/run/ab", true},
		{"/*", "/run/ab", true},
	} {
		if allowed, _ := mustGrant(t, []string{"reverse unix " + tc.rule}, nil).allows(unixReverse(tc.path)); allowed != tc.allowed {
			t.Errorf("%s on %s = %v", tc.rule, tc.path, allowed)
		}
	}
}
