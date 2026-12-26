package server

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/kad/wstunnel-go/pkg/auth"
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

// Authenticate is AuthenticateClient for a caller that has no client address.
func (r *RestrictionsRules) Authenticate(ctx context.Context, authHeader, path string) (string, error) {
	return r.AuthenticateClient(ctx, authHeader, path, "")
}

// AuthenticateClient checks the request's credentials. Basic takes the user name
// from the header. Bearer takes it from the last non-empty path segment. A name
// defined in the users section is checked there only; any other name goes to the
// external providers in order. With authentication off there is nothing to check
// and the request passes with an empty name. It returns ErrAuthFailed for bad
// credentials, ErrAuthBusy when overloaded or a provider cannot answer, or the
// context's error when the request is canceled.
func (r *RestrictionsRules) AuthenticateClient(ctx context.Context, authHeader, path, clientAddr string) (string, error) {
	user, _, err := r.authenticateGrant(ctx, authHeader, path, clientAddr)
	return user, err
}

// authenticateGrant is AuthenticateClient that also returns what the login is
// held to, nil for a local user or a provider that sets no rules.
func (r *RestrictionsRules) authenticateGrant(ctx context.Context, authHeader, path, clientAddr string) (string, *grant, error) {
	if r == nil || !r.authEnabled() {
		return "", nil, nil
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}

	scheme, value, _ := strings.Cut(strings.TrimSpace(authHeader), " ")
	switch {
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			if err := compareBcrypt(ctx, dummyBcrypt(), nil); errors.Is(err, ErrAuthBusy) || ctx.Err() != nil {
				return "", nil, err
			}
			return "", nil, ErrAuthFailed
		}
		name, password, found := strings.Cut(string(raw), ":")
		if found && r.external(name) {
			return r.askProviders(ctx, auth.Request{User: name, Secret: password, ClientAddr: clientAddr})
		}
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
				return "", nil, err
			}
			return "", nil, ErrAuthFailed
		}
		if !known {
			return "", nil, ErrAuthFailed
		}
		return u.Name, nil, nil

	case strings.EqualFold(scheme, "Bearer"):
		// An empty token is never a credential, even if its digest is stored.
		if value == "" {
			return "", nil, ErrAuthFailed
		}
		name := lastPathSegment(path)
		if r.external(name) {
			return r.askProviders(ctx, auth.Request{User: name, Secret: value, ClientAddr: clientAddr})
		}
		u := r.findUser(name)
		if u == nil || u.TokenSHA256 == "" {
			return "", nil, ErrAuthFailed
		}
		want, err := hex.DecodeString(u.TokenSHA256)
		if err != nil || !hmac.Equal(TokenDigest(value), want) {
			return "", nil, ErrAuthFailed
		}
		return u.Name, nil, nil
	}
	return "", nil, ErrAuthFailed
}

// external reports whether name is for the external providers to judge. A name
// defined locally is not, in any letter case: many directories treat "Alice" and
// "alice" as one person, and a mistyped local password must not leave the server.
func (r *RestrictionsRules) external(name string) bool {
	if name == "" || !slices.ContainsFunc(r.providers, func(p namedProvider) bool { return p.listed }) {
		return false
	}
	return !slices.ContainsFunc(r.Users, func(u UserConfig) bool { return strings.EqualFold(u.Name, name) })
}

// externalSlots bounds requests in flight to external providers. One that finds
// it full is refused at once, so a slow provider cannot queue handlers.
var externalSlots = make(chan struct{}, 256)

func (r *RestrictionsRules) askProviders(ctx context.Context, req auth.Request) (string, *grant, error) {
	if req.Secret == "" {
		return "", nil, ErrAuthFailed
	}
	// Providers that were listed but never started must not be skipped.
	listed := 0
	for _, p := range r.providers {
		if p.listed {
			listed++
		}
	}
	if len(r.backends) != listed {
		return "", nil, ErrAuthBusy
	}
	select {
	case externalSlots <- struct{}{}:
	default:
		return "", nil, ErrAuthBusy
	}
	defer func() { <-externalSlots }()

	for _, p := range r.backends {
		rules, err := p.Authenticate(ctx, req)
		switch {
		case err == nil:
			g, err := parseGrant(rules.Allow, rules.Deny)
			if err != nil {
				slog.Warn("Login refused: unreadable rule", "user", req.User, "err", err)
				return "", nil, ErrAuthFailed
			}
			return req.User, g, nil
		case errors.Is(err, auth.ErrUnknownUser):
			continue
		case errors.Is(err, auth.ErrRejected):
			return "", nil, ErrAuthFailed
		case ctx.Err() != nil:
			return "", nil, ctx.Err()
		default:
			slog.Warn("Authentication provider unavailable", "err", err)
			return "", nil, ErrAuthBusy
		}
	}
	return "", nil, ErrAuthFailed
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
