package accept

import (
	"context"
	"errors"
	"testing"
	"time"
)

type tempError struct{}

func (tempError) Error() string   { return "temporary" }
func (tempError) Timeout() bool   { return false }
func (tempError) Temporary() bool { return true }

func TestTemporary(t *testing.T) {
	if Temporary(errors.New("fatal")) {
		t.Fatal("Temporary = true for an error that is not temporary")
	}
	if !Temporary(tempError{}) {
		t.Fatal("Temporary = false for a temporary error")
	}
}

func TestWaitTemporary(t *testing.T) {
	var b Backoff
	start := time.Now()
	if !b.Wait(context.Background(), nil, tempError{}) {
		t.Fatal("Wait = false for a temporary error")
	}
	if !b.Wait(context.Background(), nil, tempError{}) {
		t.Fatal("Wait = false for a temporary error")
	}
	if d := time.Since(start); d < 15*time.Millisecond {
		t.Fatalf("waited %v, want at least 5ms+10ms", d)
	}
	if b.delay != 10*time.Millisecond {
		t.Fatalf("delay = %v, want 10ms", b.delay)
	}
	b.Reset()
	if b.delay != 0 {
		t.Fatalf("delay after Reset = %v, want 0", b.delay)
	}
}

func TestWaitCapped(t *testing.T) {
	b := Backoff{delay: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.Wait(ctx, nil, tempError{})
	if b.delay != time.Second {
		t.Fatalf("delay = %v, want it capped at 1s", b.delay)
	}
}

func TestWaitContextDone(t *testing.T) {
	var b Backoff
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b.Wait(ctx, nil, tempError{}) {
		t.Fatal("Wait = true with ctx done")
	}
}
