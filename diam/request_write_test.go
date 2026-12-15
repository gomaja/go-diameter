package diam

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict"
)

func TestCompletedRequestWaitingForWriteGate(t *testing.T) {
	for _, retries := range []uint{0, 1} {
		t.Run(fmt.Sprintf("retries=%d", retries), func(t *testing.T) {
			local, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			c := (&Server{}).newConn(local)
			defer c.writer.Close()
			requests := c.writer.PendingRequests()
			request := NewRequest(999, 42, dict.Default)
			reservation := requests.PrepareWrite(request.Header)
			if err := c.writer.lockWrite(); err != nil {
				t.Fatal(err)
			}
			wrapped := pendingAdmissionConn{c.writer, make(chan struct{})}
			result := make(chan error, 1)
			go func() { _, err := request.WriteToWithRetry(wrapped, retries); result <- err }()
			<-wrapped.entered
			reservation.Cancel()
			select {
			case err := <-result:
				if !errors.Is(err, ErrRequestCompleted) {
					t.Errorf("completed gate waiter=%v", err)
				}
			case <-time.After(time.Second):
				c.writer.unlockWrite()
				t.Fatal("completion did not release the queued writer")
			}
			reservation.Release()
			c.writer.unlockWrite()
			requests.mu.Lock()
			pending, reserved := len(requests.pending), len(requests.reserved)
			requests.mu.Unlock()
			if pending != 0 || reserved != 0 {
				t.Fatalf("completed request leaked trackers: pending=%d reserved=%d", pending, reserved)
			}
			if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if n, err := peer.Read(b[:]); n != 0 {
				t.Fatalf("completed request reached transport: n=%d error=%v", n, err)
			}
		})
	}
}

func TestRequestWriteCompletionAfterGateAcquisition(t *testing.T) {
	local, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	c := (&Server{}).newConn(local)
	defer c.writer.Close()
	p := c.writer.PendingRequests()
	request := NewRequest(999, 42, dict.Default)
	r := p.PrepareWrite(request.Header)
	frame, err := request.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.writer.lockWriteRequestContext(context.Background(), time.Time{}, false, frame); err != nil {
		t.Fatal(err)
	}
	if !p.HasPending() {
		t.Error("gate acquisition failed to register answer ownership")
	}
	r.Release() // Writer completion must leave ownership available for the answer.
	if !p.HasPending() {
		t.Error("release removed live answer ownership")
	}
	r.Cancel()
	c.writer.unlockWrite()
	if p.HasPending() || len(p.reserved) != 0 {
		t.Fatal("completion after selection release leaked ownership")
	}
}

func TestRequestWriteCancelCannotBeRestoredByFailedOverlap(t *testing.T) {
	p := new(PendingRequests)
	request := NewRequest(999, 42, dict.Default)
	frame, err := request.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	selected := p.PrepareWrite(request.Header)
	p.BeginWrite(frame)(true)
	selected.Release()
	failed := p.BeginWrite(frame)
	selected.Cancel()
	failed(false)
	if p.HasPending() {
		t.Fatal("failed overlapping write restored completed request ownership")
	}
}

func TestRequestWriteCancelIfUnsentStates(t *testing.T) {
	p := new(PendingRequests)

	// 1. Pre-admission: returns true and prevents later admission.
	req1 := NewRequest(999, 42, dict.Default)
	req1.Header.HopByHopID = 101
	r1 := p.PrepareWrite(req1.Header)
	if !r1.CancelIfUnsent() {
		t.Fatal("CancelIfUnsent before admission = false, want true")
	}
	if _, err := r1.admitTicket(func() {}); !errors.Is(err, ErrRequestCompleted) {
		t.Fatalf("admitTicket after CancelIfUnsent = %v, want ErrRequestCompleted", err)
	}
	r1.Release()

	// 2. Admitted and in-flight: returns false without disturbing pending ownership.
	req2 := NewRequest(999, 42, dict.Default)
	req2.Header.HopByHopID = 102
	r2 := p.PrepareWrite(req2.Header)
	t2, err := r2.admitTicket(func() {})
	if err != nil {
		t.Fatalf("admitTicket req2: %v", err)
	}
	if r2.CancelIfUnsent() {
		t.Fatal("CancelIfUnsent while admitted in-flight = true, want false")
	}
	if !p.HasPending() {
		t.Fatal("CancelIfUnsent disturbed in-flight pending ownership")
	}

	// 3. Admitted and settled NotSent: returns true and cancels future admission.
	t2.finish(NotSent)
	if p.HasPending() {
		t.Fatal("finish(NotSent) did not remove pending ownership")
	}
	if !r2.CancelIfUnsent() {
		t.Fatal("CancelIfUnsent after settled NotSent = false, want true")
	}
	if _, err := r2.admitTicket(func() {}); !errors.Is(err, ErrRequestCompleted) {
		t.Fatalf("admitTicket after settled NotSent CancelIfUnsent = %v, want ErrRequestCompleted", err)
	}
	r2.Release()

	// 4. Admitted and settled Sent / DeliveryUnknown: returns false, preserves ownership.
	for i, state := range []DeliveryState{Sent, DeliveryUnknown} {
		req := NewRequest(999, 42, dict.Default)
		req.Header.HopByHopID = uint32(103 + i)
		r := p.PrepareWrite(req.Header)
		tk, err := r.admitTicket(func() {})
		if err != nil {
			t.Fatalf("admitTicket state %v: %v", state, err)
		}
		tk.finish(state)
		if r.CancelIfUnsent() {
			t.Fatalf("CancelIfUnsent after settled %v = true, want false", state)
		}
		if !p.HasPending() {
			t.Fatalf("CancelIfUnsent removed pending ownership for settled %v", state)
		}
		// A later NotSent finish on an already-sent RequestWrite must not override sent.
		tk2 := &pendingTicket{tracker: p, req: r}
		tk2.finish(NotSent)
		if r.CancelIfUnsent() {
			t.Fatalf("CancelIfUnsent after prior %v + later NotSent = true, want false", state)
		}
		r.Cancel()
		r.Release()
	}
}
