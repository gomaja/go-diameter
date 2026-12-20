//go:build linux

package peer

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-sctp"
)

func TestDuplicateSCTPStream(t *testing.T) {
	t.Run("symmetric", func(t *testing.T) { testDuplicateSCTPStream(t, 4, 2) })
	t.Run("asymmetric", func(t *testing.T) { testDuplicateSCTPStream(t, 2, 3) })
}

func testDuplicateSCTPStream(t *testing.T, inbound uint16, retryStream uint) {
	var calls atomic.Int32
	m := duplicateManager(t, &DuplicateSuppressionConfig{}, duplicateCounter(t, &calls))
	listener, err := diam.MultistreamListen("sctp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- m.server.Serve(listener) }()
	t.Cleanup(func() {
		_ = m.server.Close()
		if err := staticResult(t, done); err != nil && !errors.Is(err, diam.ErrServerClosed) {
			t.Error(err)
		}
	})
	addr, err := sctp.ResolveAddr("sctp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// RFC 9260 §5.1.1: the client inbound limit caps the server's outbound
	// streams. Check the negotiated association before testing the mapping.
	cfg := sctp.Config{InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: inbound}}
	raw, err := cfg.Dial(ctx, "sctp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	status, err := raw.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.OutStreams != 4 || status.InStreams != inbound {
		t.Fatalf("negotiated out=%d in=%d", status.OutStreams, status.InStreams)
	}
	c, err := diam.NewSCTPConn(raw)
	if err != nil {
		t.Fatal(err)
	}
	duplicateHandshake(t, m, c, duplicateClient)
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, stream := range []uint{0, retryStream, retryStream} {
		hop := uint32(i + 1)
		result := uint32(diam.Success)
		req := duplicateRequest(hop, 123, duplicateClient)
		if i == 2 {
			req.AVP = req.AVP[1:]
			result = diam.MissingAVP
		}
		if i > 0 {
			req.Header.CommandFlags |= diam.RetransmittedFlag
		}
		if _, err := req.WriteToStream(c, stream); err != nil {
			t.Fatal(err)
		}
		var buf [1024]byte
		n, got, err := c.ReadAny(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		if want := stream % uint(inbound); got != want {
			t.Fatalf("answer stream=%d, want %d", got, want)
		}
		ans, err := diam.ReadMessage(bytes.NewReader(buf[:n]), m.dictionary())
		if err != nil {
			t.Fatal(err)
		}
		checkDuplicateAnswer(t, ans, hop, 123, result)
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls=%d", calls.Load())
	}
}
