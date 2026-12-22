package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

	"github.com/kad/wstunnel-go/pkg/server"
)

// stdinIsTerminal reports whether a password should be read with echo off.
func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// readTerminalPassword prompts on stderr, so stdout stays clean for the output.
func readTerminalPassword() ([]byte, error) {
	fmt.Fprint(os.Stderr, "Password: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return b, err
}

// readPassword returns the password: from readSecret (echo off) on a terminal,
// otherwise the first line of in. An empty password is an error.
func readPassword(in io.Reader, isTerminal bool, readSecret func() ([]byte, error)) ([]byte, error) {
	var pw []byte
	if isTerminal {
		b, err := readSecret()
		if err != nil {
			return nil, err
		}
		pw = b
	} else {
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		pw = []byte(strings.TrimRight(line, "\r\n"))
	}
	// Trailing whitespace is not part of the password, on either input path.
	pw = []byte(strings.TrimRight(string(pw), " \t\r\n"))
	if len(pw) == 0 {
		return nil, errors.New("empty password")
	}
	return pw, nil
}

// hashPassword prints the bcrypt hash of a password for the password_hash field.
func hashPassword(in io.Reader, out io.Writer, isTerminal bool, readSecret func() ([]byte, error)) error {
	pw, err := readPassword(in, isTerminal, readSecret)
	if err != nil {
		return err
	}
	h, err := bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(h))
	return err
}

// basicCredential prints a Basic Authorization header value for user and the
// password, ready to paste into http_upgrade_credentials. The user name cannot
// contain a colon, because the colon separates it from the password.
func basicCredential(user string, in io.Reader, out io.Writer, isTerminal bool, readSecret func() ([]byte, error)) error {
	if user == "" || strings.Contains(user, ":") {
		return errors.New("user name must not be empty or contain a colon")
	}
	pw, err := readPassword(in, isTerminal, readSecret)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+string(pw))))
	return err
}

// hashToken prints the token_sha256 value for a token. With no argument it
// generates a token from random and prints both the token and its hash; the
// token is shown once and not stored.
func hashToken(args []string, out io.Writer, random io.Reader) error {
	switch len(args) {
	case 0:
		raw := make([]byte, 32)
		if _, err := io.ReadFull(random, raw); err != nil {
			return err
		}
		tok := base64.RawURLEncoding.EncodeToString(raw)
		_, err := fmt.Fprintf(out, "token: %s\ntoken_sha256: %s\n", tok, server.TokenSHA256(tok))
		return err
	case 1:
		if strings.TrimSpace(args[0]) == "" {
			return errors.New("token must not be empty: an empty token is a credential anyone can reproduce")
		}
		_, err := fmt.Fprintln(out, server.TokenSHA256(args[0]))
		return err
	default:
		return errors.New("hash-token takes at most one token")
	}
}
