// Package ldap checks logins against an LDAP directory and reads each user's
// rules and server tunnels from their entry. Importing it adds the "ldap"
// provider to the server.
package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/internal/yamlkeys"
	"github.com/kad/wstunnel-go/pkg/auth"
)

func init() { auth.Register("ldap", parse) }

// userPlaceholder is what user_filter has where the name goes.
const userPlaceholder = "{user}"

type config struct {
	addr                 string // host:port
	ldaps, startTLS      bool
	tls                  *tls.Config
	bindDN, bindPassword string
	baseDN               string
	userFilter, nameAttr string
	requireGroup         *goldap.DN // nil: any user
	timeout              time.Duration
}

// parse validates the ldap section. The password and CA files are read here, so
// that a missing one stops the server from starting. No connection is opened.
func parse(n *yaml.Node) (auth.Parsed, error) {
	var none auth.Parsed
	if err := yamlkeys.Check(n, "url", "start_tls", "ca_file", "bind_dn", "bind_password", "bind_password_file",
		"base_dn", "user_filter", "name_attribute", "require_group", "timeout"); err != nil {
		return none, err
	}
	raw := struct {
		URL              string `yaml:"url"`
		StartTLS         bool   `yaml:"start_tls"`
		CAFile           string `yaml:"ca_file"`
		BindDN           string `yaml:"bind_dn"`
		BindPassword     string `yaml:"bind_password"`
		BindPasswordFile string `yaml:"bind_password_file"`
		BaseDN           string `yaml:"base_dn"`
		UserFilter       string `yaml:"user_filter"`
		NameAttribute    string `yaml:"name_attribute"`
		RequireGroup     string `yaml:"require_group"`
		Timeout          string `yaml:"timeout"`
	}{UserFilter: "(uid=" + userPlaceholder + ")", NameAttribute: "uid", Timeout: "3s"}
	if err := n.Decode(&raw); err != nil {
		return none, err
	}
	cfg := config{
		startTLS: raw.StartTLS, bindDN: raw.BindDN, baseDN: raw.BaseDN,
		userFilter: raw.UserFilter, nameAttr: raw.NameAttribute,
	}

	u, err := url.Parse(raw.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return none, fmt.Errorf("url: want ldap://host or ldaps://host, got %q", raw.URL)
	}
	switch {
	case u.Scheme == "ldaps" && raw.StartTLS:
		return none, errors.New("start_tls: ldaps:// is already encrypted")
	case u.Scheme == "ldap" && !raw.StartTLS && !loopback(u.Hostname()):
		return none, errors.New("url: ldap:// sends passwords in cleartext; use ldaps:// or start_tls")
	}
	port := u.Port()
	cfg.ldaps = u.Scheme == "ldaps"
	switch {
	case port != "":
	case cfg.ldaps:
		port = "636"
	default:
		port = "389"
	}
	cfg.addr = net.JoinHostPort(u.Hostname(), port)
	cfg.tls = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if raw.CAFile != "" {
		pem, err := os.ReadFile(raw.CAFile)
		if err != nil {
			return none, fmt.Errorf("ca_file: %w", err)
		}
		cfg.tls.RootCAs = x509.NewCertPool()
		if !cfg.tls.RootCAs.AppendCertsFromPEM(pem) {
			return none, errors.New("ca_file: no certificate in it")
		}
	}

	if cfg.bindDN == "" || cfg.baseDN == "" || cfg.nameAttr == "" {
		return none, errors.New("needs bind_dn, base_dn and name_attribute")
	}
	if (raw.BindPassword == "") == (raw.BindPasswordFile == "") {
		return none, errors.New("needs exactly one of bind_password and bind_password_file")
	}
	cfg.bindPassword = raw.BindPassword
	if raw.BindPasswordFile != "" {
		data, err := os.ReadFile(raw.BindPasswordFile)
		if err != nil {
			return none, fmt.Errorf("bind_password_file: %w", err)
		}
		if cfg.bindPassword = strings.TrimRight(string(data), "\r\n"); cfg.bindPassword == "" {
			return none, errors.New("bind_password_file is empty")
		}
	}

	if !strings.Contains(cfg.userFilter, userPlaceholder) {
		return none, fmt.Errorf("user_filter: needs %s", userPlaceholder)
	}
	if _, err := goldap.CompileFilter(cfg.filter("x")); err != nil {
		return none, fmt.Errorf("user_filter: %w", err)
	}
	if raw.RequireGroup != "" {
		if cfg.requireGroup, err = goldap.ParseDN(raw.RequireGroup); err != nil {
			return none, fmt.Errorf("require_group: %w", err)
		}
	}
	if cfg.timeout, err = time.ParseDuration(raw.Timeout); err != nil || cfg.timeout <= 0 {
		return none, fmt.Errorf("timeout: want a positive duration, got %q", raw.Timeout)
	}

	return auth.Parsed{
		Authenticates: true,
		New:           func() (auth.Backend, error) { return &backend{cfg: cfg}, nil },
	}, nil
}

// filter is user_filter for one name.
func (c config) filter(user string) string {
	return strings.ReplaceAll(c.userFilter, userPlaceholder, goldap.EscapeFilter(user))
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// backend is the running provider.
type backend struct{ cfg config }

// Close has nothing to flush: every login has its own connection.
func (b *backend) Close(context.Context) error { return nil }
