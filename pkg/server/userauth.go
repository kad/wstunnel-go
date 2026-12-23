package server

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ErrAuthFailed means the credentials were absent or wrong.
var ErrAuthFailed = errors.New("authentication failed")

// ErrAuthBusy means the server is too busy to check a password now. The request
// may be retried; its credentials were not judged.
var ErrAuthBusy = errors.New("authentication busy")

// bcryptSlots bounds concurrent bcrypt compares. Each costs tens of milliseconds
// of CPU, so an unauthenticated flood of Basic headers would otherwise saturate
// every core it can use. GOMAXPROCS, not NumCPU, because it is the count the Go
// runtime actually schedules on, and it honors container CPU limits.
var bcryptSlots = make(chan struct{}, runtime.GOMAXPROCS(0))

// bcryptAdmit bounds compares in flight, running or waiting for a slot. A request
// that finds it full is refused at once, so a flood cannot queue handlers.
var bcryptAdmit = make(chan struct{}, runtime.GOMAXPROCS(0)+bcryptQueueLen)

// bcryptQueueLen is how many requests may wait for a slot beyond the slots.
var bcryptQueueLen = 64

// bcryptWaitLimit bounds how long an admitted request waits for a slot.
var bcryptWaitLimit = 10 * time.Second

// compareBcrypt returns ErrAuthBusy when the server is at capacity, and the
// context's error when the request is canceled. Only a bcrypt mismatch or a
// malformed hash is reported as a compare failure.
func compareBcrypt(ctx context.Context, hash, password []byte) error {
	select {
	case bcryptAdmit <- struct{}{}:
	default:
		return ErrAuthBusy
	}
	defer func() { <-bcryptAdmit }()

	wait, cancel := context.WithTimeout(ctx, bcryptWaitLimit)
	defer cancel()
	select {
	case bcryptSlots <- struct{}{}:
	case <-wait.Done():
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrAuthBusy
	}
	defer func() { <-bcryptSlots }()
	// A request canceled while it waited for the slot must not spend CPU.
	if err := ctx.Err(); err != nil {
		return err
	}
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

// AuthenticateRequest reports whether the request's credentials are valid. Use
// Authenticate to tell a failed login from a busy server or a canceled request.
func (r *RestrictionsRules) AuthenticateRequest(ctx context.Context, authHeader, path string) (string, bool) {
	user, err := r.Authenticate(ctx, authHeader, path)
	return user, err == nil
}

// Authenticate checks the request's credentials against the users section.
// Basic takes the user name from the header. Bearer takes it from the last
// non-empty path segment. With no users configured there is nothing to check
// and the request passes with an empty name. It returns ErrAuthFailed for bad
// credentials, ErrAuthBusy when overloaded, or the context's error when the
// request is canceled.
func (r *RestrictionsRules) Authenticate(ctx context.Context, authHeader, path string) (string, error) {
	if r == nil || !r.authEnabled() {
		return "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	scheme, value, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
	switch {
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			if err := compareBcrypt(ctx, dummyBcrypt(), nil); errors.Is(err, ErrAuthBusy) || ctx.Err() != nil {
				return "", err
			}
			return "", ErrAuthFailed
		}
		name, password, found := strings.Cut(string(raw), ":")
		u := r.findUser(name)
		hash := dummyBcrypt()
		// An empty password is never a credential, even if a hash of it is stored.
		known := found && password != "" && u != nil && u.PasswordHash != ""
		if known {
			hash = []byte(u.PasswordHash)
		}
		// The compare runs for unknown names too, so timing does not reveal them.
		if err := compareBcrypt(ctx, hash, []byte(password)); err != nil {
			if errors.Is(err, ErrAuthBusy) || ctx.Err() != nil {
				return "", err
			}
			return "", ErrAuthFailed
		}
		if !known {
			return "", ErrAuthFailed
		}
		return u.Name, nil

	case strings.EqualFold(scheme, "Bearer"):
		// An empty token is never a credential, even if its digest is stored.
		if value == "" {
			return "", ErrAuthFailed
		}
		u := r.findUser(lastPathSegment(path))
		if u == nil || u.TokenSHA256 == "" {
			return "", ErrAuthFailed
		}
		want, err := hex.DecodeString(u.TokenSHA256)
		if err != nil || !hmac.Equal(TokenDigest(value), want) {
			return "", ErrAuthFailed
		}
		return u.Name, nil
	}
	return "", ErrAuthFailed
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
