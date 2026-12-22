package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// UserConfig is one local user. A user needs at least one secret: PasswordHash
// (bcrypt, checked for Basic) or TokenSHA256 (hex SHA-256 of the token, checked
// for Bearer).
type UserConfig struct {
	Name         string `yaml:"name"`
	PasswordHash string `yaml:"password_hash"`
	TokenSHA256  string `yaml:"token_sha256"`
}

// TokenDigest is the SHA-256 that token_sha256 holds for a token. The server
// and hash-token both use it, so a token hashes the same on each side, and
// surrounding whitespace is ignored on both.
func TokenDigest(token string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return sum[:]
}

// TokenSHA256 is TokenDigest in the hex form stored in token_sha256.
func TokenSHA256(token string) string {
	return hex.EncodeToString(TokenDigest(token))
}

var userNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidateUsers checks the users section at load time, so a bad hash is an
// error at startup and not a failed login later.
func ValidateUsers(users []UserConfig) error {
	seen := make(map[string]bool, len(users))
	for _, u := range users {
		// "." and ".." are path segments the mux normalizes away, so no Bearer
		// login under them could ever reach the server.
		if !userNameRe.MatchString(u.Name) || u.Name == "." || u.Name == ".." {
			return fmt.Errorf("user %q: name must match [A-Za-z0-9._-]+ and must not be %q or %q", u.Name, ".", "..")
		}
		if seen[u.Name] {
			return fmt.Errorf("user %q: duplicate name", u.Name)
		}
		seen[u.Name] = true
		if u.PasswordHash == "" && u.TokenSHA256 == "" {
			return fmt.Errorf("user %q: needs password_hash or token_sha256", u.Name)
		}
		if u.PasswordHash != "" {
			cost, err := bcrypt.Cost([]byte(u.PasswordHash))
			if err != nil {
				return fmt.Errorf("user %q: password_hash is not a bcrypt hash: %w", u.Name, err)
			}
			// Unknown names are checked against a dummy hash at the default cost.
			// Any other cost makes failed logins for known names take a different
			// time, which would reveal which names exist.
			if cost != bcrypt.DefaultCost {
				return fmt.Errorf("user %q: password_hash must use bcrypt cost %d, as hash-password writes", u.Name, bcrypt.DefaultCost)
			}
			// bcrypt.Cost reads only the header, so a bad salt passes it. A compare
			// tells a malformed hash from a password mismatch. A match on the empty
			// password would let "name:" log in, so that is refused too.
			err = bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), nil)
			switch {
			case err == nil:
				return fmt.Errorf("user %q: password_hash is for an empty password", u.Name)
			case !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
				return fmt.Errorf("user %q: password_hash is not usable: %w", u.Name, err)
			}
		}
		if u.TokenSHA256 != "" {
			if len(u.TokenSHA256) != sha256.Size*2 {
				return fmt.Errorf("user %q: token_sha256 must be %d hex characters", u.Name, sha256.Size*2)
			}
			if _, err := hex.DecodeString(u.TokenSHA256); err != nil {
				return fmt.Errorf("user %q: token_sha256 is not hex: %w", u.Name, err)
			}
		}
	}
	return nil
}
