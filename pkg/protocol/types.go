package protocol

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const JwtHeaderPrefix = "authorization.bearer."

type LocalProtocol struct {
	Tcp              *TcpProtocol              `json:"Tcp,omitempty"`
	Udp              *UdpProtocol              `json:"Udp,omitempty"`
	Stdio            *StdioProtocol            `json:"Stdio,omitempty"`
	Socks5           *Socks5Protocol           `json:"Socks5,omitempty"`
	TProxyTcp        *struct{}                 `json:"TProxyTcp,omitempty"`
	TProxyUdp        *TProxyUdpProtocol        `json:"TProxyUdp,omitempty"`
	HttpProxy        *HttpProxyProtocol        `json:"HttpProxy,omitempty"`
	ReverseTcp       *struct{}                 `json:"ReverseTcp,omitempty"`
	ReverseUdp       *ReverseUdpProtocol       `json:"ReverseUdp,omitempty"`
	ReverseSocks5    *ReverseSocks5Protocol    `json:"ReverseSocks5,omitempty"`
	ReverseHttpProxy *ReverseHttpProxyProtocol `json:"ReverseHttpProxy,omitempty"`
	ReverseUnix      *ReverseUnixProtocol      `json:"ReverseUnix,omitempty"`
	Unix             *UnixProtocol             `json:"Unix,omitempty"`
	// Tun is a Go-only extension: the connection carries raw IP packets.
	// Rust wstunnel rejects it as an unknown variant.
	Tun *TunProtocol `json:"Tun,omitempty"`
}

// Variants counts the protocols the claim names. A well-formed claim names one;
// the types allow several, but authorization looks at one of them and dispatch
// at another, so a claim with more than one must not be served.
func (p LocalProtocol) Variants() int {
	v := reflect.ValueOf(p)
	n := 0
	for i := 0; i < v.NumField(); i++ {
		if f := v.Field(i); f.Kind() == reflect.Pointer && !f.IsNil() {
			n++
		}
	}
	return n
}

// ReverseDynamic reports whether the protocol is a reverse tunnel whose target is
// named by each visitor, so the server holds the client's request until one asks.
func (p LocalProtocol) ReverseDynamic() bool {
	return p.ReverseSocks5 != nil || p.ReverseHttpProxy != nil
}

// ReverseDynamicCredentials returns the credentials a dynamic reverse listener
// asks its visitors for, or nil.
func (p LocalProtocol) ReverseDynamicCredentials() *Credentials {
	switch {
	case p.ReverseSocks5 != nil:
		return p.ReverseSocks5.Credentials
	case p.ReverseHttpProxy != nil:
		return p.ReverseHttpProxy.Credentials
	}
	return nil
}

// TunProtocol requests a packet-level tun session. Mtu is the client's TUN
// MTU; the server uses the same value for its side of the session.
type TunProtocol struct {
	Mtu uint16 `json:"mtu"`
}

type TcpProtocol struct {
	ProxyProtocol bool `json:"proxy_protocol"`
}

type UdpProtocol struct {
	Timeout *Duration `json:"timeout,omitempty"`
}

type StdioProtocol struct {
	ProxyProtocol bool `json:"proxy_protocol"`
}

type Socks5Protocol struct {
	Timeout     *Duration    `json:"timeout,omitempty"`
	Credentials *Credentials `json:"credentials,omitempty"`
}

type TProxyUdpProtocol struct {
	Timeout *Duration `json:"timeout,omitempty"`
}

type HttpProxyProtocol struct {
	Timeout       *Duration    `json:"timeout,omitempty"`
	Credentials   *Credentials `json:"credentials,omitempty"`
	ProxyProtocol bool         `json:"proxy_protocol"`
}

type ReverseUdpProtocol struct {
	Timeout *Duration `json:"timeout,omitempty"`
}

type ReverseSocks5Protocol struct {
	Timeout     *Duration    `json:"timeout,omitempty"`
	Credentials *Credentials `json:"credentials,omitempty"`
}

type ReverseHttpProxyProtocol struct {
	Timeout     *Duration    `json:"timeout,omitempty"`
	Credentials *Credentials `json:"credentials,omitempty"`
}

type ReverseUnixProtocol struct {
	Path string `json:"path"`
}

type UnixProtocol struct {
	Path          string `json:"path"`
	ProxyProtocol bool   `json:"proxy_protocol"`
}

type Duration struct {
	Secs  uint64 `json:"secs"`
	Nanos uint32 `json:"nanos"`
}

type Credentials struct {
	Username string
	Password string
}

// String redacts the password to prevent credential leakage in logs
// (see upstream wstunnel issue #520)
func (c Credentials) String() string {
	if c.Password != "" {
		return fmt.Sprintf("Credentials{Username: %q, Password: <redacted>}", c.Username)
	}
	return fmt.Sprintf("Credentials{Username: %q}", c.Username)
}

func (c Credentials) MarshalJSON() ([]byte, error) {
	return json.Marshal([]string{c.Username, c.Password})
}

func (c *Credentials) UnmarshalJSON(data []byte) error {
	var arr []string
	if err := json.Unmarshal(data, &arr); err != nil {
		return err
	}
	if len(arr) == 2 {
		c.Username = arr[0]
		c.Password = arr[1]
	}
	return nil
}

type JwtTunnelConfig struct {
	ID       string        `json:"id,omitempty"`
	Protocol LocalProtocol `json:"p"`
	Remote   string        `json:"r"`
	Port     uint16        `json:"rp"`
	// Owner is the authenticated user that opened the tunnel, set by the server
	// after authentication. It is never read from or written to the token.
	Owner string `json:"-"`
	// ClientAddr is the client's network address, set by the server for
	// accounting. It is never read from or written to the token.
	ClientAddr string `json:"-"`
	// Access holds the tunnel to its login's own rules, set by the server after
	// authentication; nil if it has none. It is never read from the token.
	Access        Access `json:"-"`
	jwt.MapClaims `json:"-"`
}

// Access is what a login's own rules say about where its tunnel may go.
type Access interface {
	// Denied reports whether an address about to be reached is forbidden.
	// network is "tcp" or "udp".
	Denied(network string, dst netip.AddrPort) bool
	// TunFlow judges one flow of a tun session. decides is false when the rule
	// that admitted the session is to judge it.
	TunFlow(network string, dst netip.AddrPort) (allowed, decides bool)
}

// Implement jwt.Claims interface manually to avoid extra fields in JSON
func (j JwtTunnelConfig) GetExpirationTime() (*jwt.NumericDate, error) { return nil, nil }
func (j JwtTunnelConfig) GetIssuedAt() (*jwt.NumericDate, error)       { return nil, nil }
func (j JwtTunnelConfig) GetNotBefore() (*jwt.NumericDate, error)      { return nil, nil }
func (j JwtTunnelConfig) GetIssuer() (string, error)                   { return "", nil }
func (j JwtTunnelConfig) GetSubject() (string, error)                  { return "", nil }
func (j JwtTunnelConfig) GetAudience() (jwt.ClaimStrings, error)       { return nil, nil }

type LocalToRemote struct {
	Protocol LocalProtocol
	Local    string // bind address for local, or path for unix
	Remote   string // remote host
	Port     uint16 // remote port
}

func NewDuration(d time.Duration) *Duration {
	return &Duration{
		Secs:  uint64(d.Seconds()),
		Nanos: uint32(d.Nanoseconds() % 1e9),
	}
}

func (d *Duration) ToTimeDuration() time.Duration {
	return time.Duration(d.Secs)*time.Second + time.Duration(d.Nanos)*time.Nanosecond
}

// TunnelListHeader marks a client's GET for the tunnels its login adds, and the
// server's reply to it.
const TunnelListHeader = "X-Wstunnel-Tunnel-List"

// TunnelList is that reply: tunnels as -L and -R take them.
type TunnelList struct {
	Local  []string `json:"local"`
	Remote []string `json:"remote"`
}
