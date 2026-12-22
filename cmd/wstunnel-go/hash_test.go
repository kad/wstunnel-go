package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashPasswordFromStdin(t *testing.T) {
	var out bytes.Buffer
	if err := hashPassword(strings.NewReader("secret\n"), &out, false, nil); err != nil {
		t.Fatal(err)
	}
	hash := strings.TrimSpace(out.String())
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("secret")); err != nil {
		t.Fatalf("hash does not verify: %v", err)
	}
}

func TestHashPasswordStripsCRLF(t *testing.T) {
	var out bytes.Buffer
	if err := hashPassword(strings.NewReader("secret\r\n"), &out, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(out.String())), []byte("secret")); err != nil {
		t.Fatalf("CRLF was kept in the password: %v", err)
	}
}

func TestHashPasswordFromTerminal(t *testing.T) {
	var out bytes.Buffer
	read := func() ([]byte, error) { return []byte("typed"), nil }
	if err := hashPassword(strings.NewReader("ignored\n"), &out, true, read); err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(out.String())), []byte("typed")); err != nil {
		t.Fatalf("terminal input not used: %v", err)
	}
}

func TestHashPasswordRejectsEmpty(t *testing.T) {
	var out bytes.Buffer
	if err := hashPassword(strings.NewReader("\n"), &out, false, nil); err == nil {
		t.Fatal("empty password: want error")
	}
}

func TestHashTokenGivenPrintsOnlyHash(t *testing.T) {
	var out bytes.Buffer
	if err := hashToken([]string{"abc"}, &out, nil); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("abc"))
	if got := strings.TrimSpace(out.String()); got != hex.EncodeToString(want[:]) {
		t.Fatalf("hash = %q; want %x", got, want)
	}
}

func TestHashTokenGeneratesToken(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, 32)
	var out bytes.Buffer
	if err := hashToken(nil, &out, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(tok))
	want := "token: " + tok + "\ntoken_sha256: " + hex.EncodeToString(sum[:]) + "\n"
	if out.String() != want {
		t.Fatalf("output = %q; want %q", out.String(), want)
	}
}

func TestHashTokenRejectsTwoArgs(t *testing.T) {
	var out bytes.Buffer
	if err := hashToken([]string{"a", "b"}, &out, nil); err == nil {
		t.Fatal("two tokens: want error")
	}
}

func TestBasicCredentialFromStdin(t *testing.T) {
	var out bytes.Buffer
	if err := basicCredential("fkzl", strings.NewReader("secret\n"), &out, false, nil); err != nil {
		t.Fatal(err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkzl:secret")) + "\n"
	if out.String() != want {
		t.Fatalf("output = %q; want %q", out.String(), want)
	}
}

func TestBasicCredentialFromTerminal(t *testing.T) {
	var out bytes.Buffer
	read := func() ([]byte, error) { return []byte("typed"), nil }
	if err := basicCredential("fkzl", strings.NewReader("ignored\n"), &out, true, read); err != nil {
		t.Fatal(err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("fkzl:typed")) + "\n"
	if out.String() != want {
		t.Fatalf("output = %q; want %q", out.String(), want)
	}
}

func TestBasicCredentialRejectsBadInput(t *testing.T) {
	cases := map[string]struct{ user, pass string }{
		"empty user":    {"", "secret"},
		"colon in user": {"fk:zl", "secret"},
		"empty pass":    {"fkzl", ""},
	}
	for name, tc := range cases {
		var out bytes.Buffer
		if err := basicCredential(tc.user, strings.NewReader(tc.pass+"\n"), &out, false, nil); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// Trailing whitespace from echo or a file is not part of the password, on
// either input path, so hash-password and basic-header agree on the value.
func TestReadPasswordTrimsTrailingWhitespace(t *testing.T) {
	pw, err := readPassword(strings.NewReader("pass  \t\r\n"), false, nil)
	if err != nil || string(pw) != "pass" {
		t.Fatalf("piped: readPassword = %q, %v; want \"pass\"", pw, err)
	}
	typed := func() ([]byte, error) { return []byte("typed \t"), nil }
	pw, err = readPassword(strings.NewReader(""), true, typed)
	if err != nil || string(pw) != "typed" {
		t.Fatalf("terminal: readPassword = %q, %v; want \"typed\"", pw, err)
	}
	if _, err := readPassword(strings.NewReader("  \t\n"), false, nil); err == nil {
		t.Fatal("whitespace-only password: want error")
	}
}

func TestHashTokenRejectsEmpty(t *testing.T) {
	for _, tok := range []string{"", "   "} {
		var out bytes.Buffer
		if err := hashToken([]string{tok}, &out, nil); err == nil {
			t.Errorf("token %q: want error; an empty token would be a credential anyone can reproduce", tok)
		}
	}
}
