package server

import (
	"net/netip"
	"regexp"
	"slices"
	"testing"

	"github.com/kad/wstunnel-go/pkg/auth"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

func mustGrant(t *testing.T, allow, deny []string) *grant {
	t.Helper()
	g, err := parseGrant(auth.Grant{Allow: allow, Deny: deny})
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
		if _, err := parseGrant(auth.Grant{Allow: []string{rule}}); err == nil {
			t.Errorf("allow %q was accepted", rule)
		}
		if _, err := parseGrant(auth.Grant{Deny: []string{rule}}); err == nil {
			t.Errorf("deny %q was accepted", rule)
		}
	}
	if g, err := parseGrant(auth.Grant{}); g != nil || err != nil {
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

func TestProvisionedTunnel(t *testing.T) {
	s := NewServer(Config{})
	s.rules = hardeningRules(t) // no restriction allows anything
	claim := func(p protocol.LocalProtocol, host string, port uint16) *protocol.JwtTunnelConfig {
		return &protocol.JwtTunnelConfig{Remote: host, Port: port, Protocol: p}
	}
	tcp := protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{}}
	udp := protocol.LocalProtocol{Udp: &protocol.UdpProtocol{}}
	rtcp := protocol.LocalProtocol{ReverseTcp: &struct{}{}}
	rsocks := protocol.LocalProtocol{ReverseSocks5: &protocol.ReverseSocks5Protocol{}}

	for _, tc := range []struct {
		local, remote string
		claim         *protocol.JwtTunnelConfig
		want          bool
	}{
		{local: "tcp://1:db.corp:5432", claim: claim(tcp, "db.corp", 5432), want: true},
		{local: "tcp://1:db.corp:5432", claim: claim(tcp, "DB.corp.", 5432), want: true},
		{local: "tcp://1:db.corp:5432", claim: claim(udp, "db.corp", 5432)},
		{local: "tcp://1:db.corp:5432", claim: claim(tcp, "db.corp", 5433)},
		{local: "tcp://1:db.corp:5432", claim: claim(tcp, "x.db.corp", 5432)},
		{local: "tcp://1:db.corp:5432", claim: claim(tcp, "10.0.0.5", 5432)},
		{local: "udp://1:db.corp:53", claim: claim(udp, "db.corp", 53), want: true},
		{local: "tcp://1:10.0.0.5:22", claim: claim(tcp, "10.0.0.5", 22), want: true},
		{local: "tcp://1:10.0.0.5:22", claim: claim(tcp, "10.0.0.6", 22)},
		{local: "tcp://1:[fd00::1]:22", claim: claim(tcp, "fd00:0::1", 22), want: true},
		{local: "tcp://1:[fe80::1]:22", claim: claim(tcp, "fe80::1%eth1", 22)},
		{remote: "tcp://0.0.0.0:2222:localhost:22", claim: claim(rtcp, "0.0.0.0", 2222), want: true},
		{remote: "tcp://0.0.0.0:2222:localhost:22", claim: claim(rtcp, "127.0.0.1", 2222)},
		{remote: "tcp://0.0.0.0:2222:localhost:22", claim: claim(rtcp, "0.0.0.0", 0)},
		{remote: "tcp://0.0.0.0:2222:localhost:22", claim: claim(tcp, "localhost", 22)},
		{remote: "socks5://[::1]:1080", claim: claim(rsocks, "::1", 1080), want: true},
		{remote: "socks5://[::1]:1080", claim: claim(rtcp, "::1", 1080)},
		{local: "socks5://1080", claim: claim(tcp, "127.0.0.1", 1080)},
		{local: "http://1080", claim: claim(tcp, "127.0.0.1", 1080)},
	} {
		check := func(allow, deny []string, want bool) {
			t.Helper()
			a := auth.Grant{Allow: allow, Deny: deny}
			if tc.local != "" {
				a.Local = []string{tc.local}
			} else {
				a.Remote = []string{tc.remote}
			}
			g, err := parseGrant(a)
			if err != nil {
				t.Fatal(err)
			}
			c := *tc.claim
			if _, got := s.admitRules(&c, g, "/v1", "", "", "alice"); got != want {
				t.Errorf("local %q remote %q allow %q deny %q: %s:%d = %v", tc.local, tc.remote, allow, deny, c.Remote, c.Port, got)
			}
		}
		check(nil, nil, tc.want)
		check([]string{"tunnel tcp other.example:1"}, nil, tc.want)
		if tc.want {
			reverse, proto := claimProtocol(tc.claim.Protocol)
			direction := "tunnel"
			if reverse {
				direction = "reverse"
			}
			check(nil, []string{direction + " " + proto + " *:*"}, false)
		}
	}
}

func TestParseGrantTunnels(t *testing.T) {
	for _, a := range []auth.Grant{{Local: []string{"tcp://nope"}}, {Remote: []string{"unix:///run/s"}}} {
		if _, err := parseGrant(a); err == nil {
			t.Errorf("%+v: accepted", a)
		}
	}
	g, err := parseGrant(auth.Grant{Local: []string{"socks5://2", "socks5://1", "socks5://2"}, Remote: []string{"socks5://3"}})
	if err != nil || !slices.Equal(g.local, []string{"socks5://2", "socks5://1"}) || !slices.Equal(g.remote, []string{"socks5://3"}) {
		t.Fatalf("%+v, %v", g, err)
	}
}
