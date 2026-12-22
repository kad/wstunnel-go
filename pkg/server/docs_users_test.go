package server

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
)

// The per-user example in docs/CONFIG.md must load and validate, so a copied
// example cannot quietly stop working. The example carries placeholders, not
// real hashes, so secret scanners do not flag the docs; the test fills them in.
func TestDocumentedUsersExampleLoads(t *testing.T) {
	raw, err := os.ReadFile("../../docs/CONFIG.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	const heading = "### Per-user authentication"
	start := strings.Index(doc, heading)
	if start < 0 {
		t.Fatal("docs/CONFIG.md has no per-user authentication section")
	}
	section := doc[start:]
	open := strings.Index(section, "```yaml\n")
	if open < 0 {
		t.Fatal("per-user section has no yaml example")
	}
	body := section[open+len("```yaml\n"):]
	end := strings.Index(body, "```")
	if end < 0 {
		t.Fatal("per-user yaml example is not closed")
	}

	pass, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	example := strings.NewReplacer(
		"<output of hash-password>", string(pass),
		"<output of hash-token>", TokenSHA256("example-token"),
	).Replace(body[:end])

	var rules RestrictionsRules
	if err := yaml.Unmarshal([]byte(example), &rules); err != nil {
		t.Fatalf("example does not parse: %v", err)
	}
	if err := ValidateUsers(rules.Users); err != nil {
		t.Fatalf("example users do not validate: %v", err)
	}
	if len(rules.Users) == 0 || len(rules.Restrictions) == 0 {
		t.Fatalf("example has %d users and %d restrictions; want both", len(rules.Users), len(rules.Restrictions))
	}
}
