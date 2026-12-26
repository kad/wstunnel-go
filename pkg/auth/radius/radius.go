// Package radius checks logins against a RADIUS server and reports sessions to
// RADIUS accounting. Importing it adds the "radius" provider to the server.
package radius

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/internal/wstvsa"
	"github.com/kad/wstunnel-go/internal/yamlkeys"
	"github.com/kad/wstunnel-go/pkg/auth"
)

func init() { auth.Register("radius", parse) }

type config struct {
	authServer, acctServer string
	secret                 []byte
	nas                    string
	timeout                time.Duration
	retries                int
	vendor                 uint32 // of wstunnel's vendor-specific attributes
}

// resend is how long to wait for a reply before sending the request again.
func (c config) resend() time.Duration { return c.timeout / time.Duration(c.retries+1) }

// acctWait is what each accounting attempt gets, so that all of them together
// take the timeout.
func (c config) acctWait() time.Duration { return c.timeout / acctAttempts }

// parse validates the radius section. The secret file is read here, so that a
// missing one stops the server from starting.
func parse(n *yaml.Node) (auth.Parsed, error) {
	var none auth.Parsed
	if err := yamlkeys.Check(n, "auth_server", "acct_server", "secret", "secret_file", "nas_identifier", "timeout", "retries", "vendor_id"); err != nil {
		return none, err
	}
	raw := struct {
		AuthServer    string  `yaml:"auth_server"`
		AcctServer    string  `yaml:"acct_server"`
		Secret        string  `yaml:"secret"`
		SecretFile    string  `yaml:"secret_file"`
		NASIdentifier string  `yaml:"nas_identifier"`
		Timeout       string  `yaml:"timeout"`
		Retries       *int    `yaml:"retries"`
		VendorID      *uint32 `yaml:"vendor_id"`
	}{NASIdentifier: "wstunnel", Timeout: "3s"}
	if err := n.Decode(&raw); err != nil {
		return none, err
	}

	if len(raw.NASIdentifier) > maxUserName {
		return none, fmt.Errorf("nas_identifier: at most %d bytes", maxUserName)
	}

	cfg := config{authServer: raw.AuthServer, acctServer: raw.AcctServer, nas: raw.NASIdentifier, retries: 2}
	if cfg.authServer == "" && cfg.acctServer == "" {
		return none, errors.New("needs auth_server or acct_server")
	}
	for key, addr := range map[string]string{"auth_server": cfg.authServer, "acct_server": cfg.acctServer} {
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return none, fmt.Errorf("%s: want host:port: %w", key, err)
		}
	}
	if (raw.Secret == "") == (raw.SecretFile == "") {
		return none, errors.New("needs exactly one of secret and secret_file")
	}
	secret := raw.Secret
	if raw.SecretFile != "" {
		data, err := os.ReadFile(raw.SecretFile)
		if err != nil {
			return none, fmt.Errorf("secret_file: %w", err)
		}
		if secret = strings.TrimRight(string(data), "\r\n"); secret == "" {
			return none, errors.New("secret_file is empty")
		}
	}
	cfg.secret = []byte(secret)
	timeout, err := time.ParseDuration(raw.Timeout)
	if err != nil || timeout <= 0 {
		return none, fmt.Errorf("timeout: want a positive duration, got %q", raw.Timeout)
	}
	cfg.timeout = timeout
	if raw.Retries != nil {
		// Each resend shares the timeout, so more of them leave too little time.
		if *raw.Retries < 0 || *raw.Retries > 10 {
			return none, errors.New("retries: want 0 to 10")
		}
		cfg.retries = *raw.Retries
	}

	if raw.VendorID != nil && *raw.VendorID == 0 {
		return none, fmt.Errorf("vendor_id: want 1 to %d", wstvsa.MaxVendorID)
	}
	var configured uint32
	if raw.VendorID != nil {
		configured = *raw.VendorID
	}
	if cfg.vendor, err = wstvsa.VendorID(configured); err != nil {
		return none, fmt.Errorf("vendor_id: %w", err)
	}

	return auth.Parsed{
		Authenticates: cfg.authServer != "",
		Accounts:      cfg.acctServer != "",
		New: func() (auth.Backend, error) {
			b := &backend{cfg: cfg}
			if cfg.acctServer != "" {
				b.startAccounting()
			}
			return b, nil
		},
	}, nil
}

// backend is the running provider.
type backend struct {
	cfg  config
	acct *acctQueue // nil without an accounting server
}
