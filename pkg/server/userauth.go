package server

import (
	"context"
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
// every core. Requests beyond the limit wait for a slot, and stop waiting when
// their request is canceled.
var bcryptSlots = make(chan struct{}, runtime.NumCPU())

func compareBcrypt(ctx context.Context, hash, password []byte) error {
	select {
	case bcryptSlots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-bcryptSlots }()
	return bcrypt.CompareHashAndPassword(hash, password)
}

// dummyBcrypt returns the hash compared when the user does not exist, so a
// failed Basic login costs the same time whether or not the name is known. It
// is built on first use, not at process start. ValidateUsers requires every
// password hash to use DefaultCost, which is the cost of this dummy.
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
// check and the request passes with an empty name. A canceled ctx fails the
// request without running a compare.
func (r *RestrictionsRules) AuthenticateRequest(ctx context.Context, authHeader, path string) (string, bool) {
	if r == nil || !r.authEnabled() {
		return "", true
	}

	scheme, value, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
	switch {
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			_ = compareBcrypt(ctx, dummyBcrypt(), nil)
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
		err = compareBcrypt(ctx, hash, []byte(password))
		if !known || err != nil {
			return "", false
		}
		return u.Name, true

	case strings.EqualFold(scheme, "Bearer"):
		// An empty token is never a credential, even if its digest is stored.
		if value == "" {
			return "", false
		}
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

// lastPathSegment returns the user name carried in a URL path. Empty segments
// are skipped, so "/xyz/fkzl//events" and "/xyz/fkzl/" both name "fkzl". The
// last segment "events" is dropped first: the Go client always requests
// "/<prefix>/events".
func lastPathSegment(path string) string {
	var segs []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) > 1 && segs[len(segs)-1] == "events" {
		segs = segs[:len(segs)-1]
	}
	if len(segs) == 0 {
		return ""
	}
	return segs[len(segs)-1]
}
