package ldap

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/kad/wstunnel-go/pkg/auth"
)

// The directories of tests/ldap/run.sh hold the same users; NAME's password is
// NAME-password1.

const (
	testDirectory = "bind_dn: uid=svc,ou=people,dc=example,dc=com\nbind_password: svc-password1\nbase_dn: ou=people,dc=example,dc=com\n"
	requireTunnel = "require_group: cn=tunnel,ou=groups,dc=example,dc=com"
)

func TestDirectory(t *testing.T) {
	ca := os.Getenv("WST_LDAP_CA")
	alice := auth.Grant{
		Allow:  []string{"tunnel tcp 127.0.0.1:18080-18089"},
		Deny:   []string{"tunnel tcp 127.0.0.1:18082"},
		Local:  []string{"tcp://127.0.0.1:18081:127.0.0.1:18080"},
		Remote: []string{"tcp://127.0.0.1:18083:127.0.0.1:18080"},
	}
	for _, dir := range []struct{ name, env string }{{"openldap", "WST_LDAP_OPENLDAP_URL"}, {"lldap", "WST_LDAP_LLDAP_URL"}} {
		t.Run(dir.name, func(t *testing.T) {
			url := os.Getenv(dir.env)
			if url == "" {
				t.Skip("no directory: run 'make test-ldap-interop'")
			}
			config := func(lines ...string) string {
				text := "url: " + url + "\n" + testDirectory
				for _, l := range lines {
					text = replaceLine(text, l)
				}
				return text
			}
			login := func(text, user, password string) (auth.Grant, error) {
				return startBackend(t, text).Authenticate(context.Background(), auth.Request{User: user, Secret: password})
			}

			g, err := login(config(), "alice", "alice-password1")
			if err != nil || !reflect.DeepEqual(g, alice) {
				t.Errorf("alice: grant %+v, err %v", g, err)
			}
			if g, err = login(config(), "bob", "bob-password1"); err != nil || !reflect.DeepEqual(g, auth.Grant{}) {
				t.Errorf("bob: grant %+v, err %v", g, err)
			}
			for name, c := range map[string]struct {
				config, user, password string
				want                   error
			}{
				"wrong password":   {config(), "alice", "wrong-password", auth.ErrRejected},
				"other case":       {config(), "Alice", "alice-password1", auth.ErrRejected},
				"nobody":           {config(), "nobody", "x", auth.ErrUnknownUser},
				"star":             {config(), "*", "x", auth.ErrUnknownUser},
				"injection":        {config(), "a)(uid=*", "x", auth.ErrUnknownUser},
				"not in the group": {config(requireTunnel), "bob", "bob-password1", auth.ErrRejected},
				"in the group":     {config(requireTunnel), "alice", "alice-password1", nil},
				"several entries":  {config("user_filter: (|(uid={user})(uid=bob))"), "alice", "alice-password1", auth.ErrRejected},
				"bad service pw":   {config("bind_password: nope-nope1"), "alice", "alice-password1", auth.ErrUnavailable},
				"nothing there":    {config("url: ldap://127.0.0.1:1"), "alice", "alice-password1", auth.ErrUnavailable},
			} {
				if _, err := login(c.config, c.user, c.password); !errors.Is(err, c.want) {
					t.Errorf("%s: err = %v, want %v", name, err, c.want)
				}
			}
			// lldap answers a search of a base_dn it lacks with no entries.
			want := auth.ErrUnavailable
			if dir.name == "lldap" {
				want = auth.ErrUnknownUser
			}
			if _, err := login(config("base_dn: ou=nowhere,dc=example,dc=com"), "alice", "alice-password1"); !errors.Is(err, want) {
				t.Errorf("bad base_dn: err = %v, want %v", err, want)
			}
			if dir.name == "lldap" {
				// OpenLDAP's schema refuses such an attribute in the first place.
				if _, err := login(config(), "typo", "typo-password1"); !errors.Is(err, auth.ErrRejected) {
					t.Errorf("misspelt attribute: err = %v", err)
				}
			}
		})
	}

	t.Run("tls", func(t *testing.T) {
		ldaps, plain := os.Getenv("WST_LDAP_OPENLDAPS_URL"), os.Getenv("WST_LDAP_OPENLDAP_URL")
		if ldaps == "" || plain == "" || ca == "" {
			t.Skip("no directory: run 'make test-ldap-interop'")
		}
		for name, c := range map[string]struct {
			config string
			want   error
		}{
			"ldaps":                {"url: " + ldaps + "\nca_file: " + ca + "\n", nil},
			"starttls":             {"url: " + plain + "\nstart_tls: true\nca_file: " + ca + "\n", nil},
			"ldaps, unknown CA":    {"url: " + ldaps + "\n", auth.ErrUnavailable},
			"starttls, unknown CA": {"url: " + plain + "\nstart_tls: true\n", auth.ErrUnavailable},
		} {
			_, err := startBackend(t, c.config+testDirectory).Authenticate(context.Background(),
				auth.Request{User: "alice", Secret: "alice-password1"})
			if !errors.Is(err, c.want) {
				t.Errorf("%s: err = %v, want %v", name, err, c.want)
			}
		}
	})
}
