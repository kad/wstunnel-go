// Package auth holds the interfaces of external login and accounting providers,
// and the registry they add themselves to. The server knows providers only
// through this package, so a binary contains one only if it imports it.
package auth

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

var (
	// ErrRejected means the provider judged the credentials and refused them.
	ErrRejected = errors.New("credentials rejected")
	// ErrUnknownUser means the provider does not know the user, so the next
	// provider may be asked. A provider that cannot tell returns ErrRejected.
	ErrUnknownUser = errors.New("unknown user")
	// ErrUnavailable means the provider could not judge the credentials.
	ErrUnavailable = errors.New("provider unavailable")
)

// Request is one login to check. Secret is the Basic password or the Bearer
// token.
type Request struct{ User, Secret, ClientAddr string }

// Grant holds a login to rules of its own, as written in the provider; the
// server reads them. See docs/RADIUS.md. The zero value changes nothing.
type Grant struct {
	Allow, Deny []string
	// Local and Remote are tunnels added to the login, as -L and -R take them.
	Local, Remote []string
}

// Source says, for logs, what judges a login with this grant: the provider's
// rules, or the file with whatever the provider adds to it.
func (g Grant) Source(provider string) string {
	source := "file"
	switch {
	case len(g.Allow) > 0:
		return provider
	case len(g.Deny) > 0:
		source = "file+deny"
	}
	// Server tunnels are permitted on top of the file.
	if len(g.Local)+len(g.Remote) > 0 {
		source += "+tunnels"
	}
	return source
}

// Provider checks logins. With an error the Grant is empty.
type Provider interface {
	Authenticate(context.Context, Request) (Grant, error)
}

// Cause is why a session ended.
type Cause int

const (
	CauseUserRequest Cause = iota
	CauseAdminReboot
)

// Record describes one tunnel session. InOctets were received from the client
// and OutOctets sent to it, payload only. Duration, the counters and Cause are
// set only when the session stops.
type Record struct {
	SessionID, User, ClientAddr, Destination, VisitorAddr string
	Start                                                 time.Time
	Duration                                              time.Duration
	InOctets, OutOctets                                   uint64
	Cause                                                 Cause
}

// Accounter records sessions. Neither call may block.
type Accounter interface {
	Start(Record)
	Stop(Record)
}

// Backend is a running provider. It may also implement Provider, Accounter or
// both. Close flushes what is queued, until ctx ends.
type Backend interface {
	Close(context.Context) error
}

// Parsed is a provider's validated configuration section. New starts it; parsing
// alone starts nothing.
type Parsed struct {
	New                     func() (Backend, error)
	Authenticates, Accounts bool
}

// Parser validates a provider's section of the restrictions file.
type Parser func(*yaml.Node) (Parsed, error)

// Optional names the providers that exist but are linked in only on request, so
// that a binary without one can say so instead of reporting an unknown key.
var Optional = []string{"ldap", "radius"}

var parsers = map[string]Parser{}

// Register adds a provider, from the init function of its package.
func Register(name string, p Parser) {
	if _, dup := parsers[name]; dup {
		panic("auth: provider registered twice: " + name)
	}
	parsers[name] = p
}

// Lookup returns the parser of a provider that is built into this binary.
func Lookup(name string) (Parser, bool) {
	p, ok := parsers[name]
	return p, ok
}

// Registered returns the names of the providers built into this binary.
func Registered() []string {
	return slices.Sorted(maps.Keys(parsers))
}
