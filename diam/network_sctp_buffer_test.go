package diam

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

type parkedSCTPReceiver struct {
	calls   atomic.Int32
	parked  chan struct{}
	release chan struct{}
	once    sync.Once
	restart bool
}

func (r *parkedSCTPReceiver) resume() { r.once.Do(func() { close(r.release) }) }
func (r *parkedSCTPReceiver) RecvMsg(b []byte) (int, sctp.MsgInfo, error) {
	switch r.calls.Add(1) {
	case 1:
		return copy(b, "buffered-stream-one"), sctp.MsgInfo{Rcv: sctp.RcvInfo{Stream: 1, PPID: 46}, EOR: false}, nil
	case 2:
		close(r.parked)
		<-r.release
		if r.restart {
			return copy(b, restartNotification(sctp.AssocRestart, 20)), sctp.MsgInfo{Notification: true, EOR: true}, nil
		}
		return copy(b, "waiting-stream-zero"), sctp.MsgInfo{Rcv: sctp.RcvInfo{Stream: 0}, EOR: true}, nil
	default:
		return 0, sctp.MsgInfo{}, io.EOF
	}
}

func TestSCTPRestartConcurrentReadersFenceBeforeReset(t *testing.T) {
	r := &parkedSCTPReceiver{parked: make(chan struct{}), release: make(chan struct{}), restart: true}
	c := newRestartSCTPConn(nil)
	c.receiver = r

	results := make(chan error, 2)
	read := func(stream uint) {
		n, _, err := c.ReadMessage(make([]byte, 64))
		if n != 0 {
			err = fmt.Errorf("reader %d delivered %d bytes across restart", stream, n)
		}
		results <- err
	}
	go read(0)
	<-r.parked
	secondStarted := make(chan struct{})
	go func() { close(secondStarted); read(2) }()
	<-secondStarted
	r.resume()
	for range 2 {
		select {
		case err := <-results:
			var restart *TransportRestartError
			if !errors.As(err, &restart) {
				t.Errorf("concurrent reader lost the restart boundary: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent reader entered a receive beyond the restart marker")
		}
	}
	if calls := r.calls.Load(); calls != 2 {
		t.Fatalf("readers consumed %d records, want DATA and restart only", calls)
	}
	reset := make(chan struct{})
	go func() { c.ResetForRestart(); close(reset) }()
	select {
	case <-reset:
	case <-time.After(time.Second):
		t.Fatal("reset waited for a reader receiving beyond the restart boundary")
	}
	if c.Streams() != (StreamInfo{Inbound: 9, Outbound: 7}) {
		t.Fatal("restart lost negotiated streams")
	}
}
