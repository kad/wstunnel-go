package server

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// bcryptSlots bounds concurrent bcrypt compares. Each costs tens of milliseconds
// of CPU, so an unauthenticated flood of Basic headers would otherwise saturate
// every core. Excess requests wait for a slot.
var bcryptSlots = make(chan struct{}, runtime.NumCPU())

func compareBcrypt(hash, password []byte) error {
	bcryptSlots <- struct{}{}
	defer func() { <-bcryptSlots }()
	return bcrypt.CompareHashAndPassword(hash, password)
}

// dummyBcrypt returns the hash compared when the user does not exist, so a
// failed Basic login costs the same time whether or not the name is known. It
// is built on first use, not at process start. The cost must match the cost of
// real password hashes; hash-password writes DefaultCost.
var (
	dummyOnce sync.Once
	dummyHash []byte
)

func dummyBcrypt() []byte {
	dummyOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("wstunnel-dummy"), bcrypt.DefaultCost)
		if err != nil {
			panic(err)
		}
		dummyHash = h
	})
	return dummyHash
}

// AuthenticateRequest checks the request's credentials against the users
// section. Basic takes the user name from the header. Bearer takes it from the
// last non-empty path segment. With no users configured there is nothing to
// check and the request passes with an empty name.
func (r *RestrictionsRules) AuthenticateRequest(authHeader, path string) (string, bool) {
	if r == nil || !r.authEnabled() {
		return "", true
	}

	scheme, value, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
	switch {
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			_ = compareBcrypt(dummyBcrypt(), nil)
			return "", false
		}
		name, password, found := strings.Cut(string(raw), ":")
		u := r.findUser(name)
		hash := dummyBcrypt()
		known := found && u != nil && u.PasswordHash != ""
		if known {
			hash = []byte(u.PasswordHash)
		}
		// The compare runs for unknown names too, so timing does not reveal them.
		err = compareBcrypt(hash, []byte(password))
		if !known || err != nil {
			return "", false
		}
		return u.Name, true

	case strings.EqualFold(scheme, "Bearer"):
		u := r.findUser(lastPathSegment(path))
		if u == nil || u.TokenSHA256 == "" {
			return "", false
		}
		want, err := hex.DecodeString(u.TokenSHA256)
		if err != nil || !hmac.Equal(TokenDigest(value), want) {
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

// lastPathSegment returns the user name carried in a URL path. The name is the
// last non-empty segment, after dropping a trailing "events": the Go client
// always requests "/<prefix>/events", so "/xyz/fkzl/events" names "fkzl".
func lastPathSegment(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) > 1 && segs[len(segs)-1] == "events" {
		segs = segs[:len(segs)-1]
	}
	return segs[len(segs)-1]
}
