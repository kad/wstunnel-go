package radius

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"github.com/kad/wstunnel-go/pkg/auth"
)

const (
	// A session always goes to the same worker, so its Start is sent before its
	// Stop. Records beyond a full queue are dropped.
	acctWorkers  = 4
	acctQueueLen = 256
	acctAttempts = 3
)

type acctRecord struct {
	status rfc2866.AcctStatusType
	auth.Record
}

// acctQueue sends accounting records in the background.
type acctQueue struct {
	mu     sync.RWMutex
	closed bool
	queues [acctWorkers]chan acctRecord

	// ctx ends the sends in progress when Close runs out of time.
	ctx    context.Context
	cancel context.CancelFunc
	done   sync.WaitGroup
}

func (b *backend) startAccounting() {
	q := &acctQueue{}
	q.ctx, q.cancel = context.WithCancel(context.Background())
	for i := range q.queues {
		q.queues[i] = make(chan acctRecord, acctQueueLen)
		q.done.Add(1)
		go func(records <-chan acctRecord) {
			defer q.done.Done()
			for rec := range records {
				b.send(q.ctx, rec)
			}
		}(q.queues[i])
	}
	b.acct = q
}

// Start queues an Accounting-Request with Acct-Status-Type Start.
func (b *backend) Start(r auth.Record) { b.enqueue(rfc2866.AcctStatusType_Value_Start, r) }

// Stop queues an Accounting-Request with Acct-Status-Type Stop.
func (b *backend) Stop(r auth.Record) { b.enqueue(rfc2866.AcctStatusType_Value_Stop, r) }

func (b *backend) enqueue(status rfc2866.AcctStatusType, r auth.Record) {
	q := b.acct
	if q == nil {
		return
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(r.SessionID))

	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		slog.Warn("RADIUS accounting is closed, record dropped", "session", r.SessionID)
		return
	}
	select {
	case q.queues[h.Sum32()%acctWorkers] <- acctRecord{status, r}:
	default:
		slog.Warn("RADIUS accounting queue is full, record dropped", "session", r.SessionID)
	}
}

// Close sends what is queued, until ctx ends.
func (b *backend) Close(ctx context.Context) error {
	q := b.acct
	if q == nil {
		return nil
	}
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		for _, c := range q.queues {
			close(c)
		}
	}
	q.mu.Unlock()

	sent := make(chan struct{})
	go func() {
		q.done.Wait()
		close(sent)
	}()
	select {
	case <-sent:
		return nil
	case <-ctx.Done():
		q.cancel() // the rest fail at once
		<-sent
		return fmt.Errorf("radius: accounting records left unsent: %w", ctx.Err())
	}
}

func (b *backend) send(ctx context.Context, rec acctRecord) {
	err := ctx.Err()
	if err == nil {
		var packet *radius.Packet
		if packet, err = b.accountingRequest(rec); err == nil {
			for attempt := 1; ; attempt++ {
				next := time.After(b.cfg.acctWait())
				if err = b.exchangeAccounting(ctx, packet); err == nil {
					return
				}
				if attempt == acctAttempts || ctx.Err() != nil {
					break
				}
				// A closed port fails at once: give the server time to come back.
				select {
				case <-next:
				case <-ctx.Done():
				}
			}
		}
	}
	slog.Warn("RADIUS accounting record not sent", "session", rec.SessionID, "user", rec.User, "status", rec.status, "err", err)
}

func (b *backend) exchangeAccounting(ctx context.Context, packet *radius.Packet) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.acctWait())
	defer cancel()
	client := radius.Client{MaxPacketErrors: 10}
	reply, err := client.Exchange(ctx, packet, b.cfg.acctServer)
	if err != nil {
		return err
	}
	if reply.Code != radius.CodeAccountingResponse {
		return fmt.Errorf("unexpected reply %v", reply.Code)
	}
	return nil
}

func (b *backend) accountingRequest(rec acctRecord) (*radius.Packet, error) {
	p := radius.New(radius.CodeAccountingRequest, b.cfg.secret)
	errs := []error{
		rfc2866.AcctStatusType_Set(p, rec.status),
		rfc2866.AcctSessionID_SetString(p, rec.SessionID),
		rfc2865.NASIdentifier_SetString(p, b.cfg.nas),
	}
	// An attribute cannot be empty, so absent values are left out.
	text := func(value string, set func(*radius.Packet, string) error) {
		if value != "" {
			errs = append(errs, set(p, truncate(value, maxUserName)))
		}
	}
	text(rec.User, rfc2865.UserName_SetString)
	text(clientHost(rec.ClientAddr), rfc2865.CallingStationID_SetString)
	text(rec.Destination, rfc2865.CalledStationID_SetString)
	text(rec.VisitorAddr, rfc2869.ConnectInfo_SetString)

	// When it happened: the record may have waited in the queue.
	if !rec.Start.IsZero() {
		at := rec.Start
		if rec.status == rfc2866.AcctStatusType_Value_Stop {
			at = at.Add(rec.Duration)
		}
		errs = append(errs, rfc2869.EventTimestamp_Set(p, at))
	}

	if rec.status == rfc2866.AcctStatusType_Value_Stop {
		cause := rfc2866.AcctTerminateCause_Value_UserRequest
		if rec.Cause == auth.CauseAdminReboot {
			cause = rfc2866.AcctTerminateCause_Value_AdminReboot
		}
		errs = append(errs,
			rfc2866.AcctInputOctets_Set(p, rfc2866.AcctInputOctets(uint32(rec.InOctets))),
			rfc2866.AcctOutputOctets_Set(p, rfc2866.AcctOutputOctets(uint32(rec.OutOctets))),
			rfc2869.AcctInputGigawords_Set(p, rfc2869.AcctInputGigawords(rec.InOctets>>32)),
			rfc2869.AcctOutputGigawords_Set(p, rfc2869.AcctOutputGigawords(rec.OutOctets>>32)),
			rfc2866.AcctSessionTime_Set(p, rfc2866.AcctSessionTime(rec.Duration/time.Second)),
			rfc2866.AcctTerminateCause_Set(p, cause),
		)
	}
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// truncate cuts s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
