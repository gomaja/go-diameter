//go:build linux && !386

package diam

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func newSCTPBufferPair(t *testing.T, accepted bool) (*SCTPConn, *SCTPConn) {
	t.Helper()
	listener, err := MultistreamListen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	incoming := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		incoming <- c
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialed, err := (sctpDialer{}).DialContext(ctx, "sctp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	var peer net.Conn
	select {
	case peer = <-incoming:
	case err := <-acceptErr:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Cleanup(func() { _ = peer.Close() })
	receiver, sender := dialed.(*SCTPConn), peer.(*SCTPConn)
	if accepted {
		receiver, sender = sender, receiver
	}
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return receiver, sender
}

func TestSCTPRecordMetadataOnWire(t *testing.T) {
	requireSCTP(t)
	for _, accepted := range []bool{false, true} {
		r, w := newSCTPBufferPair(t, accepted)
		for _, stream := range []uint16{1, 3, 0} {
			want := MessageInfo{Stream: stream, Unordered: stream != 0, PPID: DiameterSCTPPPID}
			if _, err := w.WriteMessage(t.Context(), testMessage, want); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len(testMessage))
			n, info, err := r.ReadMessage(b)
			if err != nil || info != want || !bytes.Equal(b[:n], testMessage) {
				t.Fatalf("received %d %+v %v", n, info, err)
			}
		}
	}
}
