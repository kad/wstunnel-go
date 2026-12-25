package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"fmt"
	"log/slog"
	"net"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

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
func (b *backend) Authenticate(ctx context.Context, req auth.Request) error {
	if len(req.Secret) > maxPassword || len(req.User) > maxUserName {
		slog.Warn("RADIUS cannot carry these credentials", "user_bytes", len(req.User), "password_bytes", len(req.Secret))
		return auth.ErrRejected
	}
	packet, err := b.accessRequest(req)
	if err != nil {
		return unavailable(err)
	}

	ctx, cancel := context.WithTimeout(ctx, b.cfg.timeout)
	defer cancel()
	client := radius.Client{Retry: b.cfg.resend(), MaxPacketErrors: 10}
	reply, err := client.Exchange(ctx, packet, b.cfg.authServer)
	if err != nil {
		return unavailable(err)
	}
	if !replyAuthentic(reply, packet.Authenticator, b.cfg.secret) {
		return unavailable(fmt.Errorf("reply from %s lacks a valid Message-Authenticator", b.cfg.authServer))
	}
	if reply.Code != radius.CodeAccessAccept {
		return auth.ErrRejected
	}
	return nil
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
