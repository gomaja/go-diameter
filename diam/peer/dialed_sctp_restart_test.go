package peer

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/sm"
)

// dialedRestartMultistreamConn simulates a dialed SCTP association that
// exchanges normal frames until restart() is called, then delivers a
// TransportRestartError on the next ReadAny/ReadAtLeast call.
type dialedRestartMultistreamConn struct {
	net.Conn
	restartCh chan struct{}
	once      sync.Once
	restarted atomic.Bool
	aborted   atomic.Bool
	reset     atomic.Bool
	errH      atomic.Pointer[diam.MutistreamConnErrorHandler]
}

func newDialedRestartMultistreamConn(nc net.Conn) *dialedRestartMultistreamConn {
	return &dialedRestartMultistreamConn{Conn: nc, restartCh: make(chan struct{})}
}

func (c *dialedRestartMultistreamConn) triggerRestart() {
	c.once.Do(func() {
		c.restarted.Store(true)
		close(c.restartCh)
		_ = c.SetReadDeadline(time.Now())
	})
}

func (c *dialedRestartMultistreamConn) ReadAny(b []byte) (int, uint, error) {
	if c.restarted.Load() {
		return 0, 0, &diam.TransportRestartError{AssociationID: 77, InboundStreams: 4, OutboundStreams: 4}
	}
	n, err := c.Read(b)
	if err != nil && c.restarted.Load() {
		return 0, 0, &diam.TransportRestartError{AssociationID: 77, InboundStreams: 4, OutboundStreams: 4}
	}
	return n, 0, err
}

func (c *dialedRestartMultistreamConn) ReadStream(b []byte, _ uint) (int, error) {
	n, _, err := c.ReadAny(b)
	return n, err
}

func (c *dialedRestartMultistreamConn) ReadAtLeast(b []byte, min int, _ uint) (int, uint, error) {
	if c.restarted.Load() {
		return 0, 0, &diam.TransportRestartError{AssociationID: 77, InboundStreams: 4, OutboundStreams: 4}
	}
	n, err := io.ReadAtLeast(c, b, min)
	if err != nil && c.restarted.Load() {
		return 0, 0, &diam.TransportRestartError{AssociationID: 77, InboundStreams: 4, OutboundStreams: 4}
	}
	return n, 0, err
}

func (*dialedRestartMultistreamConn) CurrentStream() uint        { return diam.InvalidStreamID }
func (*dialedRestartMultistreamConn) ResetCurrentStream()        {}
func (*dialedRestartMultistreamConn) SetCurrentStream(uint) uint { return diam.InvalidStreamID }
func (c *dialedRestartMultistreamConn) WriteStream(b []byte, _ uint) (int, error) {
	return c.Write(b)
}
func (*dialedRestartMultistreamConn) CurrentWriterStream() uint { return diam.InvalidStreamID }
func (*dialedRestartMultistreamConn) ResetWriterStream()        {}
func (*dialedRestartMultistreamConn) SetWriterStream(uint) uint { return diam.InvalidStreamID }
func (c *dialedRestartMultistreamConn) SetErrorHandler(h diam.MutistreamConnErrorHandler) {
	c.errH.Store(&h)
}
func (c *dialedRestartMultistreamConn) ResetForRestart() { c.reset.Store(true) }
func (c *dialedRestartMultistreamConn) Abort() error     { c.aborted.Store(true); return c.Close() }

// TestManagerDialedSCTPRestartReconnectsWithoutLeak verifies that when a dialed
// SCTP connection observes a peer restart notification, Server closes/aborts it
// without setting accepted-renewal RetirementReason, so Manager takes the
// normal initiator transport-loss path, does not leak retiredSessions, and
// reconnects cleanly.
func TestManagerDialedSCTPRestartReconnectsWithoutLeak(t *testing.T) {
	testDict := newTestDictionary(dict.Base())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	peerSettings := testSettings("remote.example.net", testDict)
	peerSM, err := sm.New(&peerSettings)
	if err != nil {
		t.Fatal(err)
	}
	peerSrv := &diam.Server{Handler: peerSM, Dict: testDict}
	go func() { _ = peerSrv.Serve(ln) }()
	defer func() { _ = peerSrv.Close() }()

	var (
		mu       sync.Mutex
		dialed   []*dialedRestartMultistreamConn
		dialedCh = make(chan int, 4)
	)
	m, err := New(Config{
		Settings: testSettings("local.example.net", testDict),
		Timers: Timers{
			Tc:      30 * time.Millisecond,
			Connect: 2 * time.Second,
			CER:     2 * time.Second,
			Closing: 500 * time.Millisecond,
			TwInit:  6 * time.Second,
		},
		Dial: func(ctx context.Context, _ Endpoint) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			wrapped := newDialedRestartMultistreamConn(raw)
			mu.Lock()
			dialed = append(dialed, wrapped)
			count := len(dialed)
			mu.Unlock()
			dialedCh <- count
			return wrapped, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = m.Close(ctx, sm.DisconnectRebooting)
	}()

	if err := m.AddPeer(PeerConfig{
		Host:      "remote.example.net",
		Endpoints: []Endpoint{{Network: "tcp", Address: ln.Addr().String()}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Wait for first dialed session to open.
	if n := <-dialedCh; n != 1 {
		t.Fatalf("first dial count = %d, want 1", n)
	}
	waitPeerOpen := func(minGen uint64) {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if peers := m.Peers(); len(peers) == 1 && peers[0].State == IOpen && peers[0].Generation >= minGen {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("peer did not reach IOpen (minGen=%d): %+v", minGen, m.Peers())
	}
	waitPeerOpen(1)

	// Trigger SCTP restart on the first dialed connection.
	mu.Lock()
	first := dialed[0]
	mu.Unlock()
	first.triggerRestart()

	// Manager MUST reconnect on a second dialed connection!
	select {
	case n := <-dialedCh:
		if n != 2 {
			t.Fatalf("reconnect dial count = %d, want 2", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Manager did not reconnect after dialed SCTP restart (peers=%+v)", m.Peers())
	}
	waitPeerOpen(2)

	if !first.aborted.Load() {
		t.Fatal("restarted dialed SCTP transport was not aborted")
	}
	m.mu.Lock()
	leakedRetired := len(m.retiredSessions)
	m.mu.Unlock()
	if leakedRetired != 0 {
		t.Fatalf("dialed SCTP restart leaked %d retiredSessions", leakedRetired)
	}
}
