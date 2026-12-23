package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/kad/wstunnel-go/pkg/protocol"
	"go.yaml.in/yaml/v3"
)

type RestrictionsRules struct {
	Restrictions []RestrictionConfig `yaml:"restrictions"`
	Users        []UserConfig        `yaml:"users"`

	// usersKeyPresent is set when the file has a users key, even an empty one.
	// That turns authentication on, so an empty list refuses every request.
	usersKeyPresent bool
}

// authEnabled reports whether requests must authenticate against the users
// section.
func (r *RestrictionsRules) authEnabled() bool {
	return r.usersKeyPresent || len(r.Users) > 0
}

type RestrictionConfig struct {
	Name  string        `yaml:"name"`
	Match []MatchConfig `yaml:"match"`
	Allow []AllowConfig `yaml:"allow"`
}

type MatchConfig struct {
	Any              bool
	PathPrefix       *regexp.Regexp
	Authorization    *regexp.Regexp
	ClientCommonName *regexp.Regexp
	User             *regexp.Regexp
}

func (m *MatchConfig) UnmarshalYAML(value *yaml.Node) error {
	if err := checkKeys(value, "PathPrefix", "Authorization", "ClientCommonName", "User"); err != nil {
		return err
	}
	var s string
	if err := value.Decode(&s); err == nil {
		if s == "Any" {
			m.Any = true
			return nil
		}
	}

	var res struct {
		PathPrefix       string `yaml:"PathPrefix"`
		Authorization    string `yaml:"Authorization"`
		ClientCommonName string `yaml:"ClientCommonName"`
		User             string `yaml:"User"`
	}
	if err := value.Decode(&res); err != nil {
		return err
	}
	if res.User != "" {
		re, err := regexp.Compile(res.User)
		if err != nil {
			return err
		}
		m.User = re
	}

	if res.PathPrefix != "" {
		re, err := regexp.Compile(res.PathPrefix)
		if err != nil {
			return err
		}
		m.PathPrefix = re
	}
	if res.Authorization != "" {
		re, err := regexp.Compile(res.Authorization)
		if err != nil {
			return err
		}
		m.Authorization = re
	}
	if res.ClientCommonName != "" {
		re, err := regexp.Compile(res.ClientCommonName)
		if err != nil {
			return err
		}
		m.ClientCommonName = re
	}
	return nil
}

type AllowConfig struct {
	Tunnel        *AllowTunnelConfig
	ReverseTunnel *AllowReverseTunnelConfig
}

func (a *AllowConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!Tunnel" {
		if err := checkKeys(value, "protocol", "port", "host", "cidr"); err != nil {
			return err
		}
	}
	if value.Tag == "!ReverseTunnel" {
		if err := checkKeys(value, "protocol", "port", "port_mapping", "cidr", "unix_path"); err != nil {
			return err
		}
	}
	if value.Tag == "!Tunnel" {
		a.Tunnel = &AllowTunnelConfig{}
		return value.Decode(a.Tunnel)
	}
	if value.Tag == "!ReverseTunnel" {
		a.ReverseTunnel = &AllowReverseTunnelConfig{}
		return value.Decode(a.ReverseTunnel)
	}
	return fmt.Errorf("unknown allow tag: %s", value.Tag)
}

type AllowTunnelConfig struct {
	Protocol []string    `yaml:"protocol"`
	Port     []PortRange `yaml:"port"`
	Host     *Regexp     `yaml:"host"`
	CIDR     []NetCIDR   `yaml:"cidr"`
}

type AllowReverseTunnelConfig struct {
	Protocol    []string          `yaml:"protocol"`
	Port        []PortRange       `yaml:"port"`
	PortMapping map[uint16]uint16 `yaml:"port_mapping"`
	CIDR        []NetCIDR         `yaml:"cidr"`
	UnixPath    *Regexp           `yaml:"unix_path"`
}

type NetCIDR struct {
	*net.IPNet
}

func (n *NetCIDR) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return err
	}
	n.IPNet = ipnet
	return nil
}

type PortRange struct {
	Min uint16
	Max uint16
}

func (p *PortRange) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	if strings.Contains(s, "..") {
		parts := strings.Split(s, "..")
		min, _ := strconv.ParseUint(parts[0], 10, 16)
		max, _ := strconv.ParseUint(parts[1], 10, 16)
		p.Min = uint16(min)
		p.Max = uint16(max)
	} else {
		val, _ := strconv.ParseUint(s, 10, 16)
		p.Min = uint16(val)
		p.Max = uint16(val)
	}
	return nil
}

type Regexp struct {
	*regexp.Regexp
}

func (r *Regexp) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	re, err := regexp.Compile(s)
	if err != nil {
		return err
	}
	r.Regexp = re
	return nil
}

func LoadRestrictions(path string) (*RestrictionsRules, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rules := &RestrictionsRules{}
	// KnownFields makes a misspelled key, such as "user:", an error rather than
	// a silent gap in the policy.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(rules); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := ValidateUsers(rules.Users); err != nil {
		return nil, err
	}
	return rules, nil
}

// ValidateMatchUser returns the restriction which admitted
// the tunnel. The rule is nil when no restrictions are configured and no users
// are configured. A users section without restrictions denies everything: the
// operator asked for per-user policy and wrote none.
func (r *RestrictionsRules) ValidateMatchUser(claims *protocol.JwtTunnelConfig, path string, auth string, commonName string, user string) (*RestrictionConfig, bool) {
	if r == nil || (len(r.Restrictions) == 0 && !r.authEnabled()) {
		return nil, true
	}

	for i := range r.Restrictions {
		restr := &r.Restrictions[i]
		if restr.MatchesUser(path, auth, commonName, user) && restr.Allows(claims) {
			return restr, true
		}
	}
	return nil, false
}

func (rc *RestrictionConfig) MatchesUser(path string, auth string, commonName string, user string) bool {
	for _, m := range rc.Match {
		if m.Any {
			return true
		}
		if m.PathPrefix != nil && m.PathPrefix.MatchString(path) {
			return true
		}
		if m.Authorization != nil && m.Authorization.MatchString(auth) {
			return true
		}
		if m.ClientCommonName != nil && m.ClientCommonName.MatchString(commonName) {
			return true
		}
		if m.User != nil && user != "" && m.User.MatchString(user) {
			return true
		}
	}
	return false
}

func (rc *RestrictionConfig) Allows(claims *protocol.JwtTunnelConfig) bool {
	isReverse := claims.Protocol.ReverseTcp != nil || claims.Protocol.ReverseUdp != nil ||
		claims.Protocol.ReverseSocks5 != nil || claims.Protocol.ReverseHttpProxy != nil ||
		claims.Protocol.ReverseUnix != nil

	for _, a := range rc.Allow {
		if isReverse && a.ReverseTunnel != nil {
			if a.ReverseTunnel.Allows(claims) {
				return true
			}
		} else if !isReverse && a.Tunnel != nil {
			if a.Tunnel.Allows(claims) {
				return true
			}
		}
	}
	return false
}

func (at *AllowTunnelConfig) Allows(claims *protocol.JwtTunnelConfig) bool {
	// Protocol
	if len(at.Protocol) > 0 {
		proto := getProtoName(claims.Protocol)
		found := false
		for _, p := range at.Protocol {
			if strings.EqualFold(p, proto) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Port
	if len(at.Port) > 0 {
		found := false
		for _, pr := range at.Port {
			if claims.Port >= pr.Min && claims.Port <= pr.Max {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Host
	if at.Host != nil && !at.Host.MatchString(claims.Remote) {
		return false
	}

	// CIDR
	if len(at.CIDR) > 0 {
		ip := net.ParseIP(claims.Remote)
		if ip != nil {
			found := false
			for _, c := range at.CIDR {
				if c.Contains(ip) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		} else if at.Host == nil {
			// If not an IP and no host regex, but CIDRs are set, fail
			return false
		}
	}

	return true
}

func (art *AllowReverseTunnelConfig) Allows(claims *protocol.JwtTunnelConfig) bool {
	// Protocol
	if len(art.Protocol) > 0 {
		proto := getProtoName(claims.Protocol)
		found := false
		for _, p := range art.Protocol {
			if strings.EqualFold(p, proto) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Unix path
	if claims.Protocol.ReverseUnix != nil {
		if art.UnixPath != nil && !art.UnixPath.MatchString(claims.Protocol.ReverseUnix.Path) {
			return false
		}
		return true
	}

	// Port
	if len(art.Port) > 0 {
		found := false
		for _, pr := range art.Port {
			if claims.Port >= pr.Min && claims.Port <= pr.Max {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// CIDR
	if len(art.CIDR) > 0 {
		ip := net.ParseIP(claims.Remote)
		if ip != nil {
			found := false
			for _, c := range art.CIDR {
				if c.Contains(ip) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}

	return true
}

func getProtoName(p protocol.LocalProtocol) string {
	if p.Tcp != nil {
		return "Tcp"
	}
	if p.Udp != nil {
		return "Udp"
	}
	if p.Socks5 != nil {
		return "Socks5"
	}
	if p.HttpProxy != nil {
		return "Http"
	}
	if p.Unix != nil {
		return "Unix"
	}
	if p.ReverseTcp != nil {
		return "ReverseTcp"
	}
	if p.ReverseUdp != nil {
		return "ReverseUdp"
	}
	if p.ReverseSocks5 != nil {
		return "ReverseSocks5"
	}
	if p.ReverseHttpProxy != nil {
		return "ReverseHttp"
	}
	if p.ReverseUnix != nil {
		return "ReverseUnix"
	}
	if p.Tun != nil {
		return "Tun"
	}
	return "Unknown"
}

// ValidateMatch is ValidateMatchUser for a request with no authenticated user.
func (r *RestrictionsRules) ValidateMatch(claims *protocol.JwtTunnelConfig, path string, auth string, commonName string) (*RestrictionConfig, bool) {
	return r.ValidateMatchUser(claims, path, auth, commonName, "")
}

// Matches is MatchesUser for a request with no authenticated user.
func (rc *RestrictionConfig) Matches(path string, auth string, commonName string) bool {
	return rc.MatchesUser(path, auth, commonName, "")
}

// Validate reports whether any restriction admits the tunnel.
func (r *RestrictionsRules) Validate(claims *protocol.JwtTunnelConfig, path string, auth string, commonName string) bool {
	_, ok := r.ValidateMatch(claims, path, auth, commonName)
	return ok
}

// checkKeys rejects a mapping key that is not in allowed. Merge keys ("<<")
// are followed, so keys reached through an anchor are checked too. The custom
// decoders below decode through yaml.Node, which does not inherit KnownFields,
// so this is the only place their keys are checked.
func checkKeys(n *yaml.Node, allowed ...string) error {
	return checkKeysOn(n, map[*yaml.Node]bool{}, allowed)
}

// checkKeysOn tracks the mappings being checked, so a merge that leads back to
// one of them is reported instead of recursing forever.
func checkKeysOn(n *yaml.Node, active map[*yaml.Node]bool, allowed []string) error {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	if active[n] {
		return fmt.Errorf("line %d: merge key refers back to itself", n.Line)
	}
	active[n] = true
	defer delete(active, n)
	known := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		known[k] = true
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Tag == "!!merge" {
			sources := []*yaml.Node{v}
			if v = resolveAlias(v); v != nil && v.Kind == yaml.SequenceNode {
				sources = v.Content
			}
			for _, s := range sources {
				if err := checkKeysOn(s, active, allowed); err != nil {
					return err
				}
			}
			continue
		}
		if !known[k.Value] {
			return fmt.Errorf("line %d: unknown key %q", k.Line, k.Value)
		}
	}
	return nil
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// UnmarshalYAML checks the keys of the file and records whether it has a users
// key. A custom decoder does not inherit the KnownFields of LoadRestrictions,
// so the checks run here, and yaml.Unmarshal fails closed the same way.
func (r *RestrictionsRules) UnmarshalYAML(value *yaml.Node) error {
	if err := checkKeys(value, "restrictions", "users"); err != nil {
		return err
	}
	var raw struct {
		Restrictions []yaml.Node `yaml:"restrictions"`
		Users        []yaml.Node `yaml:"users"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	for i := range raw.Restrictions {
		if err := checkKeys(&raw.Restrictions[i], "name", "match", "allow"); err != nil {
			return err
		}
	}
	for i := range raw.Users {
		if err := checkKeys(&raw.Users[i], "name", "password_hash", "token_sha256"); err != nil {
			return err
		}
	}
	var top map[string]any
	if err := value.Decode(&top); err != nil {
		return err
	}
	type plain RestrictionsRules
	var p plain
	if err := value.Decode(&p); err != nil {
		return err
	}
	*r = RestrictionsRules(p)
	_, r.usersKeyPresent = top["users"]
	return nil
}
