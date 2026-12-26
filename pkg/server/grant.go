package server

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

// grant is what a login is held to beyond the restrictions file: the WST-Allow
// and WST-Deny rules of its provider. A nil grant changes nothing.
type grant struct{ allow, deny []grantRule }

// grantRule is one parsed rule. Exactly one of any, prefix, name, suffix and
// path says what it matches, except for "tunnel tun", which needs none.
type grantRule struct {
	reverse bool
	proto   string // tcp, udp, socks5, http, unix or tun

	any    bool
	prefix netip.Prefix
	name   string // exact host name
	suffix string // ".dev.corp" for *.dev.corp
	ports  []PortRange

	path       string // unix socket
	pathPrefix bool
}

// parseGrant reads the rules. Any it cannot read is an error: dropping one could
// widen what was written.
func parseGrant(allow, deny []string) (*grant, error) {
	if len(allow)+len(deny) == 0 {
		return nil, nil
	}
	g := &grant{}
	for _, list := range []struct {
		attr  string
		rules []string
		into  *[]grantRule
	}{{"WST-Allow", allow, &g.allow}, {"WST-Deny", deny, &g.deny}} {
		for _, text := range list.rules {
			r, err := parseGrantRule(text)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", list.attr, text, err)
			}
			*list.into = append(*list.into, r)
		}
	}
	return g, nil
}

func parseGrantRule(text string) (grantRule, error) {
	var r grantRule
	f := strings.Fields(text)
	if len(f) < 2 || (f[0] != "tunnel" && f[0] != "reverse") {
		return r, errors.New(`want "tunnel ..." or "reverse ..."`)
	}
	r.reverse, r.proto = f[0] == "reverse", f[1]
	known := []string{"tcp", "udp", "tun"}
	if r.reverse {
		known = []string{"tcp", "udp", "socks5", "http", "unix"}
	}
	if !slices.Contains(known, r.proto) {
		return r, fmt.Errorf("unknown protocol %q, want one of %v", r.proto, known)
	}
	want := 3
	if r.proto == "tun" {
		want = 2
	}
	if len(f) != want {
		return r, fmt.Errorf("want %d words", want)
	}
	switch r.proto {
	case "tun":
		return r, nil
	case "unix":
		p, prefix := strings.CutSuffix(f[2], "*")
		if !path.IsAbs(p) {
			return r, errors.New("want an absolute path")
		}
		r.path, r.pathPrefix = path.Clean(p), prefix
		if prefix {
			// Clean only the directories: the last part is the start of a name,
			// and /run/a/* or /run/a/.* must not match /run/abc.
			dir, last := path.Split(p)
			r.path = strings.TrimSuffix(path.Clean(dir), "/") + "/" + last
		}
		return r, nil
	}

	i := strings.LastIndex(f[2], ":")
	if i < 0 {
		return r, errors.New("want host:ports")
	}
	if err := r.parseHost(f[2][:i]); err != nil {
		return r, err
	}
	return r, r.parsePorts(f[2][i+1:])
}

func (r *grantRule) parseHost(host string) error {
	if host == "*" {
		r.any = true
		return nil
	}
	bracketed := len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']'
	if bracketed {
		host = host[1 : len(host)-1]
	}
	if bracketed != strings.Contains(host, ":") {
		return fmt.Errorf("%q: IPv6 addresses, and only they, go in brackets", host)
	}
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil || p.Addr().Is4In6() {
			return fmt.Errorf("%q is not a network", host)
		}
		r.prefix = p.Masked()
		return nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return fmt.Errorf("%q: a zone cannot be matched", host)
		}
		a = a.Unmap()
		r.prefix = netip.PrefixFrom(a, a.BitLen())
		return nil
	}
	if r.reverse || bracketed {
		return fmt.Errorf("%q is not an address or a network", host)
	}
	name, wildcard := strings.CutPrefix(host, "*.")
	name = hostName(name)
	if !isHostName(name) {
		return fmt.Errorf("%q is not a host name", host)
	}
	if wildcard {
		r.suffix = "." + name
	} else {
		r.name = name
	}
	return nil
}

// isHostName refuses what may be a mistyped address, such as 10.0.0 or
// 10.0.0.0-8: as a name it would match nothing, and a deny would deny nothing.
func isHostName(name string) bool {
	labels := strings.Split(name, ".")
	if slices.Contains(labels, "") || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	letter := false
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z' || c == '_':
			letter = true
		case (c < '0' || c > '9') && c != '-' && c != '.':
			return false
		}
	}
	return letter
}

func (r *grantRule) parsePorts(list string) error {
	if list == "*" {
		r.ports = []PortRange{{Min: 0, Max: 65535}}
		return nil
	}
	for part := range strings.SplitSeq(list, ",") {
		lo, hi, ranged := strings.Cut(part, "-")
		if !ranged {
			hi = lo
		}
		first, err1 := strconv.ParseUint(lo, 10, 16)
		last, err2 := strconv.ParseUint(hi, 10, 16)
		if err1 != nil || err2 != nil || first == 0 || last < first {
			return fmt.Errorf("bad port %q", part)
		}
		r.ports = append(r.ports, PortRange{Min: uint16(first), Max: uint16(last)})
	}
	return nil
}

// hostName is a name as rules compare it: no case, no trailing dot.
func hostName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func (r *grantRule) hasPort(port uint16) bool {
	return slices.ContainsFunc(r.ports, func(p PortRange) bool { return port >= p.Min && port <= p.Max })
}

// destination is the host of a claim: an address, or else a name.
func destination(host string) (netip.Addr, string) {
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.WithZone("").Unmap(), ""
	}
	return netip.Addr{}, hostName(host)
}

// matches is the exact match an allow rule needs.
func (r *grantRule) matches(ip netip.Addr, name string) bool {
	switch {
	case r.any:
		return true
	case r.prefix.IsValid():
		return ip.IsValid() && r.prefix.Contains(ip)
	case r.suffix != "":
		return !ip.IsValid() && strings.HasSuffix(name, r.suffix)
	}
	return !ip.IsValid() && r.name != "" && name == r.name
}

// covers is matches for a deny, which also catches the other ways of writing an
// address: the unspecified one reaches loopback, and an IPv6 address may carry
// an IPv4 one.
func (r *grantRule) covers(ip netip.Addr, name string) bool {
	if r.matches(ip, name) {
		return true
	}
	if !ip.IsValid() || !r.prefix.IsValid() {
		return false
	}
	others := embeddedIPv4s(ip)
	if ip.IsUnspecified() {
		others = append(others, netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback())
	}
	return slices.ContainsFunc(others, r.prefix.Contains)
}

// claimProtocol is the rule word for a claim. The server dials a Socks5 or
// HttpProxy forward claim as tcp. Anything else it cannot name matches no rule.
func claimProtocol(p protocol.LocalProtocol) (reverse bool, proto string) {
	switch {
	case p.Tun != nil:
		return false, "tun"
	case p.Tcp != nil, p.Socks5 != nil, p.HttpProxy != nil:
		return false, "tcp"
	case p.Udp != nil:
		return false, "udp"
	case p.ReverseTcp != nil:
		return true, "tcp"
	case p.ReverseUdp != nil:
		return true, "udp"
	case p.ReverseSocks5 != nil:
		return true, "socks5"
	case p.ReverseHttpProxy != nil:
		return true, "http"
	case p.ReverseUnix != nil:
		return true, "unix"
	}
	return false, ""
}

// allows judges a requested tunnel. decides is false when the restrictions file
// is to judge it.
func (g *grant) allows(claims *protocol.JwtTunnelConfig) (allowed, decides bool) {
	if g == nil {
		return false, false
	}
	reverse, proto := claimProtocol(claims.Protocol)
	ip, name := destination(claims.Remote)
	var socket string
	if claims.Protocol.ReverseUnix != nil {
		socket = reverseUnixPath(claims)
	}
	same := func(r grantRule) bool { return r.reverse == reverse && r.proto == proto }

	for _, r := range g.deny {
		if !same(r) {
			continue
		}
		var denied bool
		switch {
		case proto == "tun":
			denied = true
		case proto == "unix":
			// A relative path cannot be compared.
			denied = !path.IsAbs(socket) || r.hasPath(socket)
		case !reverse:
			denied = r.hasPort(claims.Port) && r.covers(ip, name)
		default:
			// A listener: port 0 may become the denied one, 0.0.0.0 and :: take
			// in the denied address, and a name cannot be compared.
			denied = (claims.Port == 0 || r.hasPort(claims.Port)) &&
				(!ip.IsValid() || ip.IsUnspecified() || r.covers(ip, name))
		}
		if denied {
			return false, true
		}
	}
	if len(g.allow) == 0 {
		return false, false
	}
	return slices.ContainsFunc(g.allow, func(r grantRule) bool {
		switch {
		case !same(r):
			return false
		case proto == "tun":
			return true
		case proto == "unix":
			return path.IsAbs(socket) && r.hasPath(socket)
		}
		return r.hasPort(claims.Port) && r.matches(ip, name)
	}), true
}

func (r *grantRule) hasPath(socket string) bool {
	socket = path.Clean(socket)
	if r.pathPrefix {
		return strings.HasPrefix(socket, r.path)
	}
	return socket == r.path
}

// Denied reports whether a deny rule covers an address the server is about to
// reach. network is "tcp" or "udp".
func (g *grant) Denied(network string, dst netip.AddrPort) bool {
	if g == nil {
		return false
	}
	ip := dst.Addr().WithZone("").Unmap()
	return slices.ContainsFunc(g.deny, func(r grantRule) bool {
		return !r.reverse && r.proto == network && r.hasPort(dst.Port()) && r.covers(ip, "")
	})
}

// TunFlow judges one flow of a tun session. decides is false when the rule that
// admitted the session is to judge it. The built-in deny list stays in force,
// lifted as in the file only by a network inside a denied range.
func (g *grant) TunFlow(network string, dst netip.AddrPort) (allowed, decides bool) {
	if g == nil {
		return false, false
	}
	if g.Denied(network, dst) {
		return false, true
	}
	if len(g.allow) == 0 {
		return false, false
	}
	ip := dst.Addr().WithZone("").Unmap()
	denied := tunDestinationDenied(ip)
	return slices.ContainsFunc(g.allow, func(r grantRule) bool {
		return !r.reverse && r.proto == network && r.hasPort(dst.Port()) && r.matches(ip, "") &&
			(!denied || (r.prefix.IsValid() && liftsDeny(r.prefix, ip)))
	}), true
}
