package ldap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
)

const base = "url: ldaps://dir.example\nbind_dn: uid=svc,dc=example\nbind_password: secret\nbase_dn: dc=example\n"

func parseYAML(t *testing.T, text string) (auth.Parsed, error) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	return parse(doc.Content[0])
}

// replaceLine replaces the line of text that sets the same key, or adds it. A
// value of "-" removes the key.
func replaceLine(text, line string) string {
	key, value, _ := strings.Cut(line, ":")
	var kept []string
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(l, key+":") {
			kept = append(kept, l)
		}
	}
	if strings.TrimSpace(value) != "-" {
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n") + "\n"
}

// with is base with the given lines replaced.
func with(lines ...string) string {
	out := base
	for _, line := range lines {
		out = replaceLine(out, line)
	}
	return out
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	empty := write("empty", "\n")

	for name, text := range map[string]string{
		"minimal":            base,
		"plain to localhost": with("url: ldap://localhost:389"),
		"plain to 127.0.0.1": with("url: ldap://127.0.0.1"),
		"plain to ::1":       with("url: ldap://[::1]:389"),
		"starttls":           with("url: ldap://dir.example", "start_tls: true"),
		"all keys":           with("user_filter: (mail={user})", "name_attribute: mail", "require_group: cn=t,dc=example", "timeout: 1s"),
	} {
		p, err := parseYAML(t, text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !p.Authenticates || p.Accounts {
			t.Errorf("%s: Authenticates %v, Accounts %v", name, p.Authenticates, p.Accounts)
		}
	}

	for name, text := range map[string]string{
		"plain to a remote host": with("url: ldap://dir.example"),
		"ldaps with starttls":    with("start_tls: true"),
		"http":                   with("url: http://dir.example"),
		"no url":                 with("url: -"),
		"url without host":       with("url: ldaps://"),
		"no bind_dn":             with("bind_dn: -"),
		"no base_dn":             with("base_dn: -"),
		"no password":            with("bind_password: -"),
		"both passwords":         with("bind_password_file: " + write("pw", "x")),
		"empty password file":    with("bind_password: -", "bind_password_file: "+empty),
		"filter without user":    with("user_filter: (uid=x)"),
		"filter unparsable":      with("user_filter: (uid={user}"),
		"bad group":              with("require_group: nonsense"),
		"missing ca_file":        with("ca_file: " + filepath.Join(dir, "none")),
		"ca_file without certs":  with("ca_file: " + empty),
		"zero timeout":           with("timeout: 0s"),
		"unknown key":            with("urll: x"),
	} {
		if _, err := parseYAML(t, text); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error shows the password: %v", name, err)
		}
	}
}

func TestParsePasswordFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := parseYAML(t, with("bind_password: -", "bind_password_file: "+path))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.New()
	if err != nil {
		t.Fatal(err)
	}
	if got := b.(*backend).cfg.bindPassword; got != "secret" {
		t.Errorf("bindPassword = %q", got)
	}
}

func TestParseDefaultsPort(t *testing.T) {
	for url, want := range map[string]string{
		"ldap://[::1]":            "[::1]:389",
		"ldaps://[2001:db8::1]":   "[2001:db8::1]:636",
		"ldaps://[2001:db8::1]:7": "[2001:db8::1]:7",
		"ldaps://dir.example":     "dir.example:636",
	} {
		if got := startBackend(t, with("url: "+url)).cfg.addr; got != want {
			t.Errorf("%s: dials %s, want %s", url, got, want)
		}
	}
}
