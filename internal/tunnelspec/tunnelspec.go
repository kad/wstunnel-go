// Package tunnelspec reads the tunnel syntax of -L and -R. The server reads it
// too, for the tunnels a login is provisioned with.
package tunnelspec

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

func parseDurationSec(s string) (*protocol.Duration, error) {
	if s == "" {
		return nil, nil
	}
	d, err := time.ParseDuration(s + "s")
	if err != nil {
		// Try parsing as raw int
		secs, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return nil, err
		}
		return &protocol.Duration{Secs: secs}, nil
	}
	return &protocol.Duration{Secs: uint64(d.Seconds()), Nanos: uint32(d.Nanoseconds() % 1e9)}, nil
}

// Parse reads a tunnel argument as the command line always has: forgiving.
func Parse(arg string, isReverse bool) (*protocol.LocalToRemote, error) {
	parts := strings.SplitN(arg, "://", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid tunnel format, missing ://")
	}
	proto := parts[0]
	info := parts[1]

	if proto == "tun" {
		// tun:// carries device settings that LocalToRemote cannot hold; see
		// ParseTunArg and StartTun.
		return nil, fmt.Errorf("tun:// is a packet tunnel: use it as -L 'tun://...' (the tun path of the client); it is not valid with -R")
	}

	// Split by '?' to get options
	options := make(map[string]string)
	if idx := strings.Index(info, "?"); idx != -1 {
		query := info[idx+1:]
		info = info[:idx]
		values, _ := url.ParseQuery(query)
		for k, v := range values {
			if len(v) > 0 {
				options[k] = v[0]
			}
		}
	}

	// As in Rust: no option or an unreadable one means 30 seconds, and 0 turns
	// the timeout off, which is sent as no timeout at all.
	getTimeout := func() *protocol.Duration {
		if val, ok := options["timeout_sec"]; ok && val != "" {
			if d, err := parseDurationSec(val); err == nil && d != nil {
				if d.Secs == 0 && d.Nanos == 0 {
					return nil
				}
				return d
			}
		}
		return &protocol.Duration{Secs: 30}
	}

	getCredentials := func() *protocol.Credentials {
		login := options["login"]
		pass := options["password"]
		if login != "" && pass != "" {
			return &protocol.Credentials{Username: login, Password: pass}
		}
		return nil
	}

	getProxyProtocol := func() bool {
		_, ok := options["proxy_protocol"]
		return ok
	}

	// For stdio, it is protocol://host:port
	if proto == "stdio" {
		host, portStr, err := net.SplitHostPort(info)
		if err != nil {
			return nil, fmt.Errorf("invalid stdio target: %w", err)
		}
		port, _ := strconv.ParseUint(portStr, 10, 16)
		return &protocol.LocalToRemote{
			Protocol: protocol.LocalProtocol{
				Stdio: &protocol.StdioProtocol{ProxyProtocol: getProxyProtocol()},
			},
			Remote: host,
			Port:   uint16(port),
		}, nil
	}

	if proto == "unix" {
		parts := strings.SplitN(info, ":", 2)
		localPath := parts[0]
		remotePath := ""
		if len(parts) > 1 {
			remotePath = parts[1]
		}

		ltr := &protocol.LocalToRemote{
			Local: localPath,
		}

		if isReverse {
			ltr.Protocol = protocol.LocalProtocol{ReverseUnix: &protocol.ReverseUnixProtocol{Path: localPath}}
			// For reverse unix, format is usually unix://local_path:remote_path
			// but wstunnel (rust) might have different ideas.
			// In our case, we want the server to listen on remotePath and forward to localPath.
			if remotePath != "" {
				ltr.Remote = remotePath // This will be used as the listen path on the server
			}
		} else {
			ltr.Protocol = protocol.LocalProtocol{Unix: &protocol.UnixProtocol{Path: remotePath, ProxyProtocol: getProxyProtocol()}}
			ltr.Remote = remotePath
		}
		return ltr, nil
	}

	// Format is usually [bind:]port[:host:port]
	localBind := "127.0.0.1"
	localPort := ""
	remoteHost := "0.0.0.0"
	var remotePort uint16

	// Robust parsing of [bind:]port[:host:port]
	// If it contains brackets, it has an IPv6 bind or host
	// For simplicity and alignment with Rust, let's look for the first protocol separator '://' (already handled)
	// then split the rest by ':' but being careful about IPv6 brackets.

	partsInfo := splitParts(info)

	switch len(partsInfo) {
	case 1: // port
		localPort = partsInfo[0]
	case 2: // bind:port OR port:host (ambiguous, assume bind:port for dynamic, port:host if we had a way to know)
		// wstunnel usually treats it as bind:port if it's dynamic
		localBind = partsInfo[0]
		localPort = partsInfo[1]
	case 3: // port:host:port
		localPort = partsInfo[0]
		remoteHost = partsInfo[1]
		rp, _ := strconv.ParseUint(partsInfo[2], 10, 16)
		remotePort = uint16(rp)
	case 4: // bind:port:host:port
		localBind = partsInfo[0]
		localPort = partsInfo[1]
		remoteHost = partsInfo[2]
		rp, _ := strconv.ParseUint(partsInfo[3], 10, 16)
		remotePort = uint16(rp)
	default:
		return nil, fmt.Errorf("invalid tunnel format: %s", info)
	}

	ltr := &protocol.LocalToRemote{
		Local:  net.JoinHostPort(strings.Trim(localBind, "[]"), localPort),
		Remote: strings.Trim(remoteHost, "[]"),
		Port:   remotePort,
	}

	switch proto {
	case "tcp":
		if isReverse {
			ltr.Protocol = protocol.LocalProtocol{ReverseTcp: &struct{}{}}
		} else {
			ltr.Protocol = protocol.LocalProtocol{Tcp: &protocol.TcpProtocol{ProxyProtocol: getProxyProtocol()}}
		}
	case "udp":
		if isReverse {
			ltr.Protocol = protocol.LocalProtocol{ReverseUdp: &protocol.ReverseUdpProtocol{Timeout: getTimeout()}}
		} else {
			ltr.Protocol = protocol.LocalProtocol{Udp: &protocol.UdpProtocol{Timeout: getTimeout()}}
		}
	case "socks5":
		if isReverse {
			ltr.Protocol = protocol.LocalProtocol{ReverseSocks5: &protocol.ReverseSocks5Protocol{Timeout: getTimeout(), Credentials: getCredentials()}}
		} else {
			ltr.Protocol = protocol.LocalProtocol{Socks5: &protocol.Socks5Protocol{Timeout: getTimeout(), Credentials: getCredentials()}}
		}
	case "http":
		if isReverse {
			ltr.Protocol = protocol.LocalProtocol{ReverseHttpProxy: &protocol.ReverseHttpProxyProtocol{Timeout: getTimeout(), Credentials: getCredentials()}}
		} else {
			ltr.Protocol = protocol.LocalProtocol{HttpProxy: &protocol.HttpProxyProtocol{Timeout: getTimeout(), Credentials: getCredentials(), ProxyProtocol: getProxyProtocol()}}
		}
	case "tproxy+tcp":
		ltr.Protocol = protocol.LocalProtocol{TProxyTcp: &struct{}{}}
	case "tproxy+udp":
		ltr.Protocol = protocol.LocalProtocol{TProxyUdp: &protocol.TProxyUdpProtocol{Timeout: getTimeout()}}
	default:
		return nil, fmt.Errorf("unsupported protocol: %s", proto)
	}

	return ltr, nil
}

// splitParts splits at the colons that are not inside brackets.
func splitParts(info string) []string {
	var parts []string
	curr := ""
	inBrackets := false
	for _, r := range info {
		switch r {
		case '[':
			inBrackets = true
		case ']':
			inBrackets = false
		}
		if r == ':' && !inBrackets {
			parts = append(parts, curr)
			curr = ""
		} else {
			curr += string(r)
		}
	}
	return append(parts, curr)
}

// ParseServer reads a tunnel a server adds to a login. It takes tcp, udp, socks5
// and http only, and refuses anything Parse would guess at or ignore. Its errors
// quote nothing of arg, which may hold a password.
func ParseServer(arg string, reverse bool) (*protocol.LocalToRemote, error) {
	scheme, rest, found := strings.Cut(arg, "://")
	if !found || !slices.Contains([]string{"tcp", "udp", "socks5", "http"}, scheme) {
		return nil, errors.New("a server tunnel is tcp://, udp://, socks5:// or http://")
	}
	info, query, _ := strings.Cut(rest, "?")
	if err := checkOptions(scheme, query, reverse); err != nil {
		return nil, err
	}
	parts := splitParts(info)
	forward := scheme == "tcp" || scheme == "udp"
	// [bind:]port, followed by :host:port for tcp and udp.
	bind := 1
	if forward {
		bind = 3
	}
	switch len(parts) {
	case bind:
	case bind + 1:
		if !isHost(parts[0]) {
			return nil, errors.New("invalid bind address")
		}
		parts = parts[1:]
	default:
		return nil, errors.New("wrong number of fields")
	}
	if !isPort(parts[0]) || (forward && !isPort(parts[2])) {
		return nil, errors.New("invalid port")
	}
	if forward && !isHost(parts[1]) {
		return nil, errors.New("invalid target host")
	}
	return Parse(arg, reverse)
}

func checkOptions(scheme, query string, reverse bool) error {
	options, err := url.ParseQuery(query)
	if err != nil {
		return errors.New("invalid options")
	}
	var allowed []string
	switch scheme {
	case "tcp":
		if !reverse {
			allowed = []string{"proxy_protocol"}
		}
	case "udp":
		allowed = []string{"timeout_sec"}
	case "socks5":
		allowed = []string{"timeout_sec", "login", "password"}
	case "http":
		allowed = []string{"timeout_sec", "login", "password"}
		if !reverse {
			allowed = append(allowed, "proxy_protocol")
		}
	}
	for name, values := range options {
		if !slices.Contains(allowed, name) || len(values) != 1 {
			return fmt.Errorf("unknown or repeated option for %s://", scheme)
		}
	}
	// Half a credential would leave the listener open to anyone.
	if options.Has("login") != options.Has("password") ||
		(options.Has("login") && (options.Get("login") == "" || options.Get("password") == "")) {
		return errors.New("login and password go together")
	}
	// Parse would read "5m" as 5 milliseconds.
	if options.Has("timeout_sec") {
		if _, err := strconv.ParseUint(options.Get("timeout_sec"), 10, 32); err != nil {
			return errors.New("timeout_sec is a number of seconds")
		}
	}
	// Parse turns it on whatever it says.
	if v := options.Get("proxy_protocol"); options.Has("proxy_protocol") && v != "" && v != "true" {
		return errors.New("proxy_protocol takes no value but true")
	}
	return nil
}

func isPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}

// isHost takes an IPv4 address, a bracketed IPv6 address or a host name.
func isHost(s string) bool {
	if inner, ok := strings.CutPrefix(s, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)
		return ok && err == nil && a.Is6() && a.Zone() == ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is4()
	}
	return IsHostName(strings.TrimSuffix(strings.ToLower(s), "."))
}

// IsHostName reports whether a lower-case name is a host name. It refuses what
// may be a mistyped address, such as 10.0.0 or 10.0.0.0-8: as a name it would
// match nothing, and a deny would deny nothing.
func IsHostName(name string) bool {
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
