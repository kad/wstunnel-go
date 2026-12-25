package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestServeUntilShutsDownOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	block := make(chan struct{})
	defer close(block)
	var bounded bool
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	err := serveUntil(ctx,
		func() error { <-block; return nil },
		func(c context.Context) error { _, bounded = c.Deadline(); return nil })
	if err != nil || !bounded {
		t.Fatalf("err = %v, shutdown had a deadline: %v", err, bounded)
	}
}

func TestServeUntilReportsAStartError(t *testing.T) {
	boom := errors.New("port in use")
	shut := false
	err := serveUntil(context.Background(),
		func() error { return boom },
		func(context.Context) error { shut = true; return nil })
	if !errors.Is(err, boom) || !shut {
		t.Fatalf("err = %v, shutdown ran: %v", err, shut)
	}
}
