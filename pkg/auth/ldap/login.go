package ldap

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
)

// Authenticate finds the user's entry with the service account, then binds as
// that entry with the secret.
func (b *backend) Authenticate(ctx context.Context, req auth.Request) (auth.Grant, error) {
	var none auth.Grant
	// A bind with an empty password is anonymous, and succeeds.
	if req.Secret == "" {
		return none, auth.ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, b.cfg.timeout)
	defer cancel()

	conn, closeConn, err := b.connect(ctx)
	if err != nil {
		return none, unavailable(err)
	}
	defer closeConn()

	entry, err := b.find(conn, req.User)
	if err != nil {
		return none, err
	}
	// Directories match names loosely (case, spaces, Unicode forms). Only the
	// stored spelling is one identity, and it is checked before the password is
	// sent.
	if !exactName(entry, b.cfg.nameAttr, req.User) {
		return refused(req.User, "the name is not written as in the directory")
	}

	res, err := conn.SimpleBind(goldap.NewSimpleBindRequest(entry.DN, req.Secret,
		[]goldap.Control{goldap.NewControlBeheraPasswordPolicy()}))
	if err != nil {
		return none, bindError(err)
	}
	if mustChange(res.Controls) {
		return refused(req.User, "the password must be changed first")
	}
	warnExpiry(req.User, res.Controls)
	if b.cfg.requireGroup != nil && !inGroup(entry, b.cfg.requireGroup) {
		return refused(req.User, "not in the required group")
	}
	g, err := grantFrom(entry)
	if err != nil {
		slog.Warn("LDAP login refused", "user", req.User, "err", err)
		return none, err
	}
	slog.Info("LDAP login", "user", req.User, "rules", g.Source("ldap"),
		"allow", len(g.Allow), "deny", len(g.Deny), "local", len(g.Local), "remote", len(g.Remote))
	return g, nil
}

// connect returns a connection bound to the service account. Everything done on
// it ends with ctx, which has a deadline.
func (b *backend) connect(ctx context.Context) (*goldap.Conn, func(), error) {
	// Dialed here, not by go-ldap, which takes no context: a canceled request
	// must also end the TCP connect and the TLS handshake.
	var dialer interface {
		DialContext(context.Context, string, string) (net.Conn, error)
	} = &net.Dialer{}
	if b.cfg.ldaps {
		dialer = &tls.Dialer{Config: b.cfg.tls}
	}
	// shortcut: no pooling, add it if login latency or directory load matters.
	raw, err := dialer.DialContext(ctx, "tcp", b.cfg.addr)
	if err != nil {
		return nil, nil, err
	}
	conn := goldap.NewConn(raw, b.cfg.ldaps)
	conn.Start()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeConn := func() {
		stop()
		_ = conn.Close()
	}
	if b.cfg.startTLS {
		if err := conn.StartTLS(b.cfg.tls); err != nil {
			closeConn()
			return nil, nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	// Set only now: go-ldap's request timer on the StartTLS request makes the
	// close wait for a second timeout.
	deadline, _ := ctx.Deadline()
	conn.SetTimeout(time.Until(deadline))
	if err := conn.Bind(b.cfg.bindDN, b.cfg.bindPassword); err != nil {
		closeConn()
		return nil, nil, fmt.Errorf("bind as %s: %w", b.cfg.bindDN, err)
	}
	return conn, closeConn, nil
}

// find returns the one entry user_filter matches for the name.
func (b *backend) find(conn *goldap.Conn, user string) (*goldap.Entry, error) {
	res, err := conn.Search(goldap.NewSearchRequest(b.cfg.baseDN, goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 2, 0, false, b.cfg.filter(user), []string{"*", "memberOf"}, nil))
	switch {
	case goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded), err == nil && len(res.Entries) > 1:
		_, err = refused(user, "user_filter matches more than one entry")
		return nil, err
	case err != nil:
		// A missing base_dn lands here: it is not an unknown user.
		return nil, unavailable(fmt.Errorf("search: %w", err))
	case len(res.Entries) == 0:
		return nil, auth.ErrUnknownUser
	}
	return res.Entries[0], nil
}

// grantFrom reads wstunnel's attributes. Another one beginning with "wst" is
// taken for a misspelling, which may be what would have limited the user.
func grantFrom(e *goldap.Entry) (auth.Grant, error) {
	var g auth.Grant
	for _, a := range e.Attributes {
		switch name := strings.ToLower(a.Name); name {
		case "wstallow":
			g.Allow = append(g.Allow, a.Values...)
		case "wstdeny":
			g.Deny = append(g.Deny, a.Values...)
		case "wsttunnellocal":
			g.Local = append(g.Local, a.Values...)
		case "wsttunnelremote":
			g.Remote = append(g.Remote, a.Values...)
		default:
			if strings.HasPrefix(name, "wst") {
				return auth.Grant{}, fmt.Errorf("ldap: %w: unknown attribute %s", auth.ErrRejected, a.Name)
			}
		}
	}
	return g, nil
}

// exactName reports whether name is byte for byte a value of the attribute.
func exactName(e *goldap.Entry, attr, name string) bool {
	return slices.Contains(e.GetEqualFoldAttributeValues(attr), name)
}

func inGroup(e *goldap.Entry, group *goldap.DN) bool {
	return slices.ContainsFunc(e.GetEqualFoldAttributeValues("memberOf"), func(value string) bool {
		dn, err := goldap.ParseDN(value)
		return err == nil && dn.EqualFold(group)
	})
}

// bindError tells a refused password or account from a directory that cannot
// judge.
func bindError(err error) error {
	if goldap.IsErrorAnyOf(err, goldap.LDAPResultInvalidCredentials, goldap.LDAPResultInappropriateAuthentication,
		goldap.LDAPResultConstraintViolation, goldap.LDAPResultUnwillingToPerform) {
		return fmt.Errorf("ldap: %w: %w", auth.ErrRejected, err)
	}
	return unavailable(err)
}

func passwordPolicy(controls []goldap.Control) (*goldap.ControlBeheraPasswordPolicy, bool) {
	c, ok := goldap.FindControl(controls, goldap.ControlTypeBeheraPasswordPolicy).(*goldap.ControlBeheraPasswordPolicy)
	return c, ok
}

func mustChange(controls []goldap.Control) bool {
	p, ok := passwordPolicy(controls)
	return ok && p.Error == goldap.BeheraChangeAfterReset
}

func warnExpiry(user string, controls []goldap.Control) {
	if p, ok := passwordPolicy(controls); ok && (p.Grace >= 0 || p.Expire >= 0) {
		slog.Warn("LDAP password is expiring", "user", user, "grace_logins", p.Grace, "seconds_left", p.Expire)
	}
}

func refused(user, why string) (auth.Grant, error) {
	slog.Warn("LDAP login refused", "user", user, "err", why)
	return auth.Grant{}, fmt.Errorf("ldap: %w: %s", auth.ErrRejected, why)
}

func unavailable(err error) error {
	return fmt.Errorf("ldap: %w: %w", auth.ErrUnavailable, err)
}
