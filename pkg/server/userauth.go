package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// dummyBcryptHash is compared when the user does not exist, so a failed Basic
// login costs the same time whether or not the name is known. The cost must
// match the cost of real password hashes.
var dummyBcryptHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("wstunnel-dummy"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
}()

// AuthenticateRequest checks the request's credentials against the users
// section. Basic takes the user name from the header. Bearer takes it from the
// last non-empty path segment. With no users configured there is nothing to
// check and the request passes with an empty name.
func (r *RestrictionsRules) AuthenticateRequest(authHeader, path string) (string, bool) {
	if r == nil || len(r.Users) == 0 {
		return "", true
	}

	scheme, value, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
	switch {
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, nil)
			return "", false
		}
		name, password, found := strings.Cut(string(raw), ":")
		u := r.findUser(name)
		if !found || u == nil || u.PasswordHash == "" {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
			return "", false
		}
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
			return "", false
		}
		return u.Name, true

	case strings.EqualFold(scheme, "Bearer"):
		u := r.findUser(lastPathSegment(path))
		if u == nil || u.TokenSHA256 == "" {
			return "", false
		}
		want, err := hex.DecodeString(u.TokenSHA256)
		if err != nil {
			return "", false
		}
		sum := sha256.Sum256([]byte(value))
		if !hmac.Equal(sum[:], want) {
			return "", false
		}
		return u.Name, true
	}
	return "", false
}

func (r *RestrictionsRules) findUser(name string) *UserConfig {
	if name == "" {
		return nil
	}
	for i := range r.Users {
		if r.Users[i].Name == name {
			return &r.Users[i]
		}
	}
	return nil
}

// lastPathSegment returns the last non-empty segment of a URL path, so
// "/xyz/fkzl/" names "fkzl".
func lastPathSegment(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	return segs[len(segs)-1]
}
