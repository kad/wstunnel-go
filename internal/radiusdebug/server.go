// Package radiusdebug is a RADIUS server for trying out wstunnel-go, not for
// production: it knows a few users with cleartext passwords, accepts every
// accounting record and prints what it receives.
package radiusdebug

import (
	"crypto/hmac"
	"crypto/md5"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/internal/wstvsa"
)

// Server answers Access-Request and Accounting-Request on one socket.
type Server struct {
	Secret []byte
	Users  map[string]string // name to cleartext password
	Out    io.Writer
	// Allow and Deny are the WST-Allow and WST-Deny rules sent with a user's
	// Access-Accept, under VendorID, or the built-in one if it is 0.
	Allow, Deny map[string][]string
	// Local and Remote are sent as WST-Tunnel-Local and WST-Tunnel-Remote.
	Local, Remote map[string][]string
	VendorID      uint32
	// Seen, if set, is called with each request that was answered, before the
	// answer is sent.
	Seen func(*radius.Packet)

	mu sync.Mutex // serializes Out
}

// Serve answers requests on pc until it is closed.
func (s *Server) Serve(pc net.PacketConn) error {
	srv := &radius.PacketServer{
		SecretSource: radius.StaticSecretSource(s.Secret),
		Handler:      radius.HandlerFunc(s.serve),
		// The library drops an accounting request signed with another secret,
		// and says so here.
		ErrorLog: log.New(writerFunc(s.write), "", log.Ltime),
	}
	return srv.Serve(pc)
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func (s *Server) write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Out.Write(p)
}

func (s *Server) serve(w radius.ResponseWriter, r *radius.Request) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %v from %v\n", time.Now().Format("15:04:05.000"), r.Code, r.RemoteAddr)
	describe(&b, r.Packet)

	var reply *radius.Packet
	var verdict string
	switch r.Code {
	case radius.CodeAccessRequest:
		reply, verdict = s.access(r.Packet)
	case radius.CodeAccountingRequest:
		reply, verdict = r.Response(radius.CodeAccountingResponse), "Accounting-Response"
	default:
		verdict = "ignored: not a request this server answers"
	}
	fmt.Fprintf(&b, "  -> %s\n", verdict)
	_, _ = s.write([]byte(b.String()))

	if reply != nil {
		if s.Seen != nil {
			s.Seen(r.Packet)
		}
		_ = w.Write(reply)
	}
}

// access judges a login, and returns no reply for a request that must not be
// answered.
func (s *Server) access(p *radius.Packet) (*radius.Packet, string) {
	got := rfc2869.MessageAuthenticator_Get(p)
	if want, err := s.messageAuthenticator(p); err != nil || !hmac.Equal(got, want) {
		return nil, "ignored: Message-Authenticator is missing or wrong (is the shared secret the same on both sides?)"
	}

	code, why := radius.CodeAccessReject, "unknown user"
	if password, ok := s.Users[rfc2865.UserName_GetString(p)]; ok {
		why = "wrong password"
		if rfc2865.UserPassword_GetString(p) == password {
			code, why = radius.CodeAccessAccept, "password matches"
		}
	}
	reply := p.Response(code)
	if code == radius.CodeAccessAccept {
		name := rfc2865.UserName_GetString(p)
		if err := s.addRules(reply, name); err != nil {
			return nil, "ignored: " + err.Error()
		}
	}
	sum, err := s.messageAuthenticator(reply)
	if err == nil {
		err = rfc2869.MessageAuthenticator_Set(reply, sum)
	}
	if err != nil {
		return nil, "ignored: " + err.Error()
	}
	return reply, fmt.Sprintf("%v: %s", code, why)
}

// addRules puts each of the user's rules in a Vendor-Specific attribute.
func (s *Server) addRules(reply *radius.Packet, user string) error {
	vendor, err := wstvsa.VendorID(s.VendorID)
	if err != nil {
		return err
	}
	for _, list := range []struct {
		typ   byte
		rules []string
	}{{wstvsa.Allow, s.Allow[user]}, {wstvsa.Deny, s.Deny[user]},
		{wstvsa.TunnelLocal, s.Local[user]}, {wstvsa.TunnelRemote, s.Remote[user]}} {
		for _, rule := range list.rules {
			// 253 octets hold the vendor ID, the two sub-attribute octets and the text.
			if len(rule) > 247 {
				return fmt.Errorf("rule of %d bytes is too long for one attribute", len(rule))
			}
			vsa, err := radius.NewVendorSpecific(vendor, append([]byte{list.typ, byte(2 + len(rule))}, rule...))
			if err != nil {
				return err
			}
			reply.Add(rfc2865.VendorSpecific_Type, vsa)
		}
	}
	return nil
}

// messageAuthenticator is the HMAC over the packet with that attribute zeroed
// (RFC 3579). The packet is left carrying the zeros.
func (s *Server) messageAuthenticator(p *radius.Packet) ([]byte, error) {
	if err := rfc2869.MessageAuthenticator_Set(p, make([]byte, 16)); err != nil {
		return nil, err
	}
	b, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	// For a reply, MarshalBinary has put the response authenticator in bytes
	// 4..20; the HMAC is over the request's.
	copy(b[4:20], p.Authenticator[:])
	m := hmac.New(md5.New, s.Secret)
	m.Write(b)
	return m.Sum(nil), nil
}

// describe writes one line per attribute. A password is only measured: it is a
// real secret, even here.
func describe(w io.Writer, p *radius.Packet) {
	text := func(a radius.Attribute) string { return fmt.Sprintf("%q", radius.String(a)) }
	number := func(a radius.Attribute) string {
		n, err := radius.Integer(a)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprint(n)
	}
	for _, avp := range p.Attributes {
		var name, value string
		a := avp.Attribute
		switch avp.Type {
		case rfc2865.UserName_Type:
			name, value = "User-Name", text(a)
		case rfc2865.UserPassword_Type:
			password, err := radius.UserPassword(a, p.Secret, p.Authenticator[:])
			name, value = "User-Password", fmt.Sprintf("%d bytes", len(password))
			if err != nil {
				value = err.Error()
			}
		case rfc2865.NASIdentifier_Type:
			name, value = "NAS-Identifier", text(a)
		case rfc2865.CallingStationID_Type:
			name, value = "Calling-Station-Id", text(a)
		case rfc2865.CalledStationID_Type:
			name, value = "Called-Station-Id", text(a)
		case rfc2869.ConnectInfo_Type:
			name, value = "Connect-Info", text(a)
		case rfc2866.AcctStatusType_Type:
			n, _ := radius.Integer(a)
			name, value = "Acct-Status-Type", rfc2866.AcctStatusType(n).String()
		case rfc2866.AcctSessionID_Type:
			name, value = "Acct-Session-Id", text(a)
		case rfc2866.AcctInputOctets_Type:
			name, value = "Acct-Input-Octets", number(a)
		case rfc2866.AcctOutputOctets_Type:
			name, value = "Acct-Output-Octets", number(a)
		case rfc2869.AcctInputGigawords_Type:
			name, value = "Acct-Input-Gigawords", number(a)
		case rfc2869.AcctOutputGigawords_Type:
			name, value = "Acct-Output-Gigawords", number(a)
		case rfc2866.AcctSessionTime_Type:
			name, value = "Acct-Session-Time", number(a)
		case rfc2866.AcctTerminateCause_Type:
			n, _ := radius.Integer(a)
			name, value = "Acct-Terminate-Cause", rfc2866.AcctTerminateCause(n).String()
		case rfc2869.EventTimestamp_Type:
			t, err := radius.Date(a)
			name, value = "Event-Timestamp", t.Format(time.RFC3339)
			if err != nil {
				value = err.Error()
			}
		case rfc2869.MessageAuthenticator_Type:
			continue // checked, and of no use to a reader
		default:
			name, value = fmt.Sprintf("Attribute %d", avp.Type), fmt.Sprintf("%d bytes", len(a))
		}
		_, _ = fmt.Fprintf(w, "  %s: %s\n", name, value)
	}
}
