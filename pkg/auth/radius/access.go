package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/internal/wstvsa"
	"github.com/kad/wstunnel-go/pkg/auth"
)

const (
	// maxPassword and maxUserName are what User-Password and User-Name hold.
	maxPassword = 128
	maxUserName = 253

	messageAuthenticatorType = 80
)

// Authenticate sends a PAP Access-Request. Every request and reply carries a
// Message-Authenticator: without it a reply over UDP can be forged
// (CVE-2024-3596).
func (b *backend) Authenticate(ctx context.Context, req auth.Request) (auth.Grant, error) {
	var none auth.Grant
	if len(req.Secret) > maxPassword || len(req.User) > maxUserName {
		slog.Warn("RADIUS cannot carry these credentials", "user_bytes", len(req.User), "password_bytes", len(req.Secret))
		return none, auth.ErrRejected
	}
	packet, err := b.accessRequest(req)
	if err != nil {
		return none, unavailable(err)
	}

	ctx, cancel := context.WithTimeout(ctx, b.cfg.timeout)
	defer cancel()
	client := radius.Client{Retry: b.cfg.resend(), MaxPacketErrors: 10}
	reply, err := client.Exchange(ctx, packet, b.cfg.authServer)
	if err != nil {
		return none, unavailable(err)
	}
	if !replyAuthentic(reply, packet.Authenticator, b.cfg.secret) {
		return none, unavailable(fmt.Errorf("reply from %s lacks a valid Message-Authenticator", b.cfg.authServer))
	}
	if reply.Code != radius.CodeAccessAccept {
		return none, auth.ErrRejected
	}
	return b.grant(req.User, reply)
}

// grant reads wstunnel's attributes from an Access-Accept. One under our vendor
// ID that cannot be read refuses the login: it may be what would have limited it.
func (b *backend) grant(user string, reply *radius.Packet) (auth.Grant, error) {
	var g auth.Grant
	var others []uint32
	ours := false
	for _, avp := range reply.Attributes {
		if avp.Type != rfc2865.VendorSpecific_Type {
			continue
		}
		vendor, subs, err := radius.VendorSpecific(avp.Attribute)
		if err != nil {
			// The library wants a byte after the vendor ID, so ours with
			// nothing in it lands here too.
			if v := avp.Attribute; len(v) == 4 && binary.BigEndian.Uint32(v) == b.cfg.vendor {
				return refused(user, "an empty vendor attribute")
			}
			continue
		}
		if vendor != b.cfg.vendor {
			others = append(others, vendor)
			continue
		}
		ours = true
		for first := true; first || len(subs) > 0; first = false {
			if len(subs) < 2 || subs[1] < 2 || int(subs[1]) > len(subs) {
				return refused(user, "a malformed vendor attribute")
			}
			value := string(subs[2:subs[1]])
			switch subs[0] {
			case wstvsa.Allow:
				g.Allow = append(g.Allow, value)
			case wstvsa.Deny:
				g.Deny = append(g.Deny, value)
			case wstvsa.TunnelLocal:
				g.Local = append(g.Local, value)
			case wstvsa.TunnelRemote:
				g.Remote = append(g.Remote, value)
			default:
				return refused(user, fmt.Sprintf("unknown vendor attribute %d", subs[0]))
			}
			subs = subs[subs[1]:]
		}
	}
	// Who says what the user may do; denies of RADIUS apply on top of the file.
	source := "file"
	switch {
	case len(g.Allow) > 0:
		source = "radius"
	case len(g.Deny) > 0:
		source = "file+deny"
	}
	// Server tunnels are permitted on top of the file; WST-Allow says it all.
	if len(g.Allow) == 0 && len(g.Local)+len(g.Remote) > 0 {
		source += "+tunnels"
	}
	log := slog.With("user", user, "rules", source, "allow", len(g.Allow), "deny", len(g.Deny), "local", len(g.Local), "remote", len(g.Remote))
	if !ours && len(others) > 0 {
		// The usual sign of a vendor ID that differs from the RADIUS server's.
		log = log.With("vendor_ids", others)
	}
	log.Info("RADIUS login")
	return g, nil
}

func refused(user, why string) (auth.Grant, error) {
	slog.Warn("RADIUS login refused", "user", user, "err", why)
	return auth.Grant{}, fmt.Errorf("radius: %w: %s", auth.ErrRejected, why)
}

func unavailable(err error) error {
	return fmt.Errorf("radius: %w: %w", auth.ErrUnavailable, err)
}

func (b *backend) accessRequest(req auth.Request) (*radius.Packet, error) {
	p := radius.New(radius.CodeAccessRequest, b.cfg.secret)
	if err := rfc2865.UserName_SetString(p, req.User); err != nil {
		return nil, err
	}
	if err := rfc2865.UserPassword_SetString(p, req.Secret); err != nil {
		return nil, err
	}
	if err := rfc2865.NASIdentifier_SetString(p, b.cfg.nas); err != nil {
		return nil, err
	}
	if host := clientHost(req.ClientAddr); host != "" {
		if err := rfc2865.CallingStationID_SetString(p, host); err != nil {
			return nil, err
		}
	}
	// The HMAC covers the packet with the attribute present and zeroed.
	if err := rfc2869.MessageAuthenticator_Set(p, make([]byte, md5.Size)); err != nil {
		return nil, err
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return p, rfc2869.MessageAuthenticator_Set(p, hmacMD5(b.cfg.secret, wire))
}

// replyAuthentic checks a reply's Message-Authenticator, which is computed with
// the request's authenticator in the header and the attribute zeroed.
func replyAuthentic(reply *radius.Packet, request [16]byte, secret []byte) bool {
	wire, err := reply.MarshalBinary()
	if err != nil {
		return false
	}
	copy(wire[4:20], request[:])
	for i := 20; i+2 <= len(wire) && wire[i+1] >= 2; i += int(wire[i+1]) {
		if wire[i] != messageAuthenticatorType || wire[i+1] != 2+md5.Size || i+2+md5.Size > len(wire) {
			continue
		}
		got := append([]byte(nil), wire[i+2:i+2+md5.Size]...)
		clear(wire[i+2 : i+2+md5.Size])
		return hmac.Equal(got, hmacMD5(secret, wire))
	}
	return false
}

func hmacMD5(secret, data []byte) []byte {
	m := hmac.New(md5.New, secret)
	m.Write(data)
	return m.Sum(nil)
}

// clientHost is the address without its port.
func clientHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
