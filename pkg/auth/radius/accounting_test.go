package radius

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	lradius "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/pkg/auth"
)

type acctLog struct {
	mu      sync.Mutex
	packets []*lradius.Packet
}

func (l *acctLog) handle(w lradius.ResponseWriter, r *lradius.Request) {
	l.mu.Lock()
	l.packets = append(l.packets, r.Packet)
	l.mu.Unlock()
	_ = w.Write(r.Response(lradius.CodeAccountingResponse))
}

func (l *acctLog) wait(t *testing.T, n int) []*lradius.Packet {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		got := append([]*lradius.Packet(nil), l.packets...)
		l.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d accounting requests, want %d", len(got), n)
		}
	}
}

func acctSection(addr string) string {
	return "acct_server: " + addr + "\nsecret: " + testSecret + "\ntimeout: 300ms\nnas_identifier: gw1\n"
}

func TestAccountingStartAndStop(t *testing.T) {
	var log acctLog
	b := backendFor(t, acctSection(fakeServer(t, log.handle)))
	rec := auth.Record{SessionID: "abc", User: "alice", ClientAddr: "10.1.2.3:4", Destination: "db:5432", VisitorAddr: "10.9.9.9:80"}
	b.Start(rec)
	rec.Duration, rec.InOctets, rec.OutOctets, rec.Cause = 90*time.Second, 5<<32+7, 9, auth.CauseAdminReboot
	b.Stop(rec)

	got := log.wait(t, 2)
	start, stop := got[0], got[1]
	if rfc2866.AcctStatusType_Get(start) != rfc2866.AcctStatusType_Value_Start || rfc2866.AcctStatusType_Get(stop) != rfc2866.AcctStatusType_Value_Stop {
		t.Fatal("want a Start followed by a Stop")
	}
	for _, p := range got {
		if s := rfc2866.AcctSessionID_GetString(p); s != "abc" {
			t.Errorf("session id %q", s)
		}
		if rfc2865.UserName_GetString(p) != "alice" || rfc2865.NASIdentifier_GetString(p) != "gw1" ||
			rfc2865.CallingStationID_GetString(p) != "10.1.2.3" || rfc2865.CalledStationID_GetString(p) != "db:5432" ||
			rfc2869.ConnectInfo_GetString(p) != "10.9.9.9:80" {
			t.Errorf("identity attributes wrong: %v", p.Attributes)
		}
	}
	if in, giga := rfc2866.AcctInputOctets_Get(stop), rfc2869.AcctInputGigawords_Get(stop); in != 7 || giga != 5 {
		t.Errorf("input octets %d, gigawords %d; want 7, 5", in, giga)
	}
	if rfc2866.AcctOutputOctets_Get(stop) != 9 || rfc2866.AcctSessionTime_Get(stop) != 90 ||
		rfc2866.AcctTerminateCause_Get(stop) != rfc2866.AcctTerminateCause_Value_AdminReboot {
		t.Errorf("stop attributes wrong: %v", stop.Attributes)
	}
}

func TestAccountingOmitsEmptyAttributes(t *testing.T) {
	var log acctLog
	b := backendFor(t, acctSection(fakeServer(t, log.handle)))
	b.Stop(auth.Record{SessionID: "x", Destination: "tun"})
	p := log.wait(t, 1)[0]
	if _, err := rfc2865.UserName_Lookup(p); err == nil {
		t.Error("User-Name sent for a session with no user")
	}
	if _, err := rfc2869.ConnectInfo_LookupString(p); err == nil {
		t.Error("Connect-Info sent with no visitor")
	}
	if rfc2866.AcctTerminateCause_Get(p) != rfc2866.AcctTerminateCause_Value_UserRequest {
		t.Error("want User-Request")
	}
}

func TestAccountingRetriesALostReply(t *testing.T) {
	var n atomic.Int32
	b := backendFor(t, acctSection(fakeServer(t, func(w lradius.ResponseWriter, r *lradius.Request) {
		if n.Add(1) > 1 {
			_ = w.Write(r.Response(lradius.CodeAccountingResponse))
		}
	})))
	b.Start(auth.Record{SessionID: "x"})
	for deadline := time.Now().Add(3 * time.Second); n.Load() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not retried")
		}
	}
}

func TestAccountingNeverBlocksAndCloseIsBounded(t *testing.T) {
	b := backendFor(t, acctSection(fakeServer(t, func(lradius.ResponseWriter, *lradius.Request) {})))
	start := time.Now()
	for range 5000 {
		b.Start(auth.Record{SessionID: "same"})
		b.Stop(auth.Record{SessionID: "same"})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Start and Stop blocked for %v", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	if err := b.Close(ctx); err == nil {
		t.Error("Close reported success with records unsent")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v", d)
	}
	b.Start(auth.Record{SessionID: "late"}) // must not panic
	if err := b.Close(ctx); err != nil && ctx.Err() == nil {
		t.Errorf("second Close: %v", err)
	}
}

// A closed port fails at once, so the attempts have to be spaced out or a
// restarting server loses every record.
func TestAccountingSpacesAttemptsToAClosedPort(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	b := backendFor(t, acctSection(addr)) // timeout 300ms, two resends

	start := time.Now()
	b.Start(auth.Record{SessionID: "x"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("three attempts took %v, want them spread over the timeout", d)
	}
}

// The server would otherwise date a record that waited in the queue on arrival.
func TestAccountingSendsTheTimeOfTheEvent(t *testing.T) {
	var log acctLog
	b := backendFor(t, acctSection(fakeServer(t, log.handle)))
	rec := auth.Record{SessionID: "x", Start: time.Unix(1000000, 0)}
	b.Start(rec)
	rec.Duration = 90 * time.Second
	b.Stop(rec)
	got := log.wait(t, 2)
	if start, stop := rfc2869.EventTimestamp_Get(got[0]).Unix(), rfc2869.EventTimestamp_Get(got[1]).Unix(); start != 1000000 || stop != 1000090 {
		t.Fatalf("Event-Timestamp %d and %d, want 1000000 and 1000090", start, stop)
	}
}

func TestAccountingCutsLongStringsBetweenCharacters(t *testing.T) {
	var log acctLog
	b := backendFor(t, acctSection(fakeServer(t, log.handle)))
	b.Start(auth.Record{SessionID: "x", Destination: strings.Repeat("é", 200)})
	got := rfc2865.CalledStationID_GetString(log.wait(t, 1)[0])
	if want := strings.Repeat("é", 126); got != want {
		t.Fatalf("Called-Station-Id is %d bytes, valid UTF-8: %v; want %d", len(got), utf8.ValidString(got), len(want))
	}
}

func TestParseRefusesTooManyRetries(t *testing.T) {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("auth_server: h:1812\nsecret: s\nretries: 11\n"), &n); err != nil {
		t.Fatal(err)
	}
	if _, err := parse(n.Content[0]); err == nil || !strings.Contains(err.Error(), "retries") {
		t.Fatalf("err = %v, want a retries error", err)
	}
}

// Accounting makes its own number of attempts, so the login's retries must not
// stretch or shrink them.
func TestAccountingAttemptsIgnoreLoginRetries(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	b := backendFor(t, acctSection(addr)+"retries: 0\n") // timeout 300ms

	start := time.Now()
	b.Start(auth.Record{SessionID: "x"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 450*time.Millisecond {
		t.Fatalf("three attempts took %v, want about the 300ms timeout", d)
	}
}

func TestParseRefusesALongNASIdentifier(t *testing.T) {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("auth_server: h:1812\nsecret: s\nnas_identifier: "+strings.Repeat("n", 254)+"\n"), &n); err != nil {
		t.Fatal(err)
	}
	if _, err := parse(n.Content[0]); err == nil || !strings.Contains(err.Error(), "nas_identifier") {
		t.Fatalf("err = %v, want a nas_identifier error", err)
	}
}
