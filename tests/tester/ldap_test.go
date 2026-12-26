package tester

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The LDAP tests run real server and client processes against the directories
// that tests/ldap/run.sh starts. The users there have rules and server tunnels
// on fixed ports, so these tests run one at a time.
const (
	ldapTarget  = 18080 // alice may reach it
	ldapDenied  = 18082 // inside alice's WST-Allow range, but denied
	ldapLocal   = 18081 // alice's server tunnel on the client
	ldapReverse = 18083 // alice's server tunnel on the server
)

var ldapDirectories = []struct{ name, env string }{{"openldap", "WST_LDAP_OPENLDAP_URL"}, {"lldap", "WST_LDAP_LLDAP_URL"}}

// ldapRules writes a rules file that uses the directory, with one local user,
// carol, whose token is "carol-token".
func ldapRules(t *testing.T, url string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	rules := fmt.Sprintf(`auth_providers: [local, ldap]
ldap:
  url: %s
  bind_dn: uid=svc,ou=people,dc=example,dc=com
  bind_password: svc-password1
  base_dn: ou=people,dc=example,dc=com
users:
  - name: carol
    token_sha256: "%x"
restrictions:
  - name: all
    match:
      - User: ".+"
    allow:
      - !Tunnel {}
      - !ReverseTunnel {}
`, url, sha256.Sum256([]byte("carol-token")))
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fixedEcho(t *testing.T, port int) {
	t.Helper()
	stop, err := runEchoServer(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(stop) })
}

func TestLDAP(t *testing.T) {
	if os.Getenv(ldapDirectories[0].env) == "" {
		t.Skip("no directory: run 'make test-ldap-interop'")
	}
	bin := filepath.Join(t.TempDir(), "wstunnel-go")
	if out, err := exec.Command("go", "build", "-tags", "ldap", "-o", bin, "../../cmd/wstunnel-go").CombinedOutput(); err != nil {
		t.Fatalf("build with LDAP: %v\n%s", err, out)
	}
	fixedEcho(t, ldapTarget)
	fixedEcho(t, ldapDenied)
	outside := echoPort(t)
	t.Run("caddy", func(t *testing.T) { testLDAPCaddy(t, os.Getenv(ldapDirectories[0].env)) })

	for _, dir := range ldapDirectories {
		for _, scheme := range []string{"ws", "http"} {
			t.Run(dir.name+"/"+scheme, func(t *testing.T) {
				port := freePort(t)
				url := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
				startDaemon(t, bin, "server", "--restrict-config", ldapRules(t, os.Getenv(dir.env)), url)
				if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
					t.Fatal(err)
				}

				for _, c := range []struct {
					name, prefix, credential string
					target                   int
					want                     bool
				}{
					{"alice", "v1", basic("alice", "alice-password1"), ldapTarget, true},
					{"alice, denied port", "v1", basic("alice", "alice-password1"), ldapDenied, false},
					{"alice, port not allowed", "v1", basic("alice", "alice-password1"), outside, false},
					{"alice, token", "v1/alice", "Bearer alice-password1", ldapTarget, true},
					{"alice, wrong password", "v1", basic("alice", "wrong-password"), ldapTarget, false},
					{"bob, file rules", "v1", basic("bob", "bob-password1"), outside, true},
					{"nobody", "v1", basic("nobody", "guess"), ldapTarget, false},
					{"carol, local", "v1/carol", "Bearer carol-token", ldapTarget, true},
				} {
					if got := echoes(forward(t, bin, url, c.prefix, c.credential, c.target)); got != c.want {
						t.Errorf("%s: tunnel works: %v, want %v", c.name, got, c.want)
					}
				}

				startDaemon(t, bin, "client", "--accept-server-tunnels", "--http-upgrade-path-prefix", "v1",
					"--http-upgrade-credentials", basic("alice", "alice-password1"), url)
				for name, tunnel := range map[string]int{"local": ldapLocal, "reverse": ldapReverse} {
					if !echoes(dialRetry(t, tunnel)) {
						t.Errorf("the %s server tunnel carries nothing", name)
					}
				}
			})
		}
	}
}

// testLDAPCaddy is one login through the Caddy module, with alice's target
// already listening.
func testLDAPCaddy(t *testing.T, url string) {
	caddy := caddyBinary()
	if info, err := exec.Command("go", "version", "-m", caddy).Output(); err != nil || !bytes.Contains(info, []byte("go-ldap")) {
		t.Skip("no Caddy built with LDAP: run 'make build-caddy-ldap'")
	}
	bin := filepath.Join(t.TempDir(), "wstunnel-go")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/wstunnel-go").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	port := freePort(t)
	path := filepath.Join(t.TempDir(), "Caddyfile")
	content := fmt.Sprintf("{\n\tadmin off\n\tauto_https off\n}\n\nhttp://127.0.0.1:%d {\n\twstunnel {\n\t\trestrict_config %s\n\t}\n}\n",
		port, ldapRules(t, url))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	startDaemon(t, caddy, "run", "--config", path)
	if err := waitForPort("127.0.0.1", port, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	server := fmt.Sprintf("ws://127.0.0.1:%d", port)
	if !echoes(forward(t, bin, server, "v1", basic("alice", "alice-password1"), ldapTarget)) {
		t.Error("no tunnel through Caddy")
	}
	if echoes(forward(t, bin, server, "v1", basic("alice", "wrong-password"), ldapTarget)) {
		t.Error("a wrong password got a tunnel through Caddy")
	}
}
