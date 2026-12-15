// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package sm

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/diamtest"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
)

// These tests use dictionary, settings and functions from sm_test.go.

// newLivenessClient returns a watchdog-enabled client for the acct
// application the shared test dictionary declares.
func newLivenessClient(t *testing.T) *Client {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	clientSettings := cloneTestSettings(clientSettings,
		testDict)

	return &Client{
		Dict:               testDict,
		Handler:            mustNewStateMachine(t, clientSettings, testDict),
		MaxRetransmits:     0,
		RetransmitInterval: 50 * time.Millisecond,
		EnableWatchdog:     true,
		WatchdogInterval:   50 * time.Millisecond,
		watchdogTiming:     &watchdogTiming{floor: time.Millisecond},
		AcctApplicationID: []*diam.AVP{
			diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(1001)),
		},
	}
}

// TestCleanEOFWakesSupervisor covers the supervisor pattern an sm.Client user
// writes: wait on CloseNotify and reconnect when it fires. A peer that completes the handshake and then closes cleanly before
// sending anything else must wake one of them. EOF is deliberately not
// reported as an error, so the wake-up has to come from CloseNotify.
func TestCleanEOFWakesSupervisor(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	serverSettings := cloneTestSettings(serverSettings,
		testDict)

	ssm := mustNewStateMachine(t, serverSettings, testDict)
	ssmHandshakes := testHandshakeNotifications(ssm)
	ssm.mux.HandleFunc("ALL", func(diam.Conn, *diam.Message) {})
	handshake := ssmHandshakes

	srv := diamtest.NewServer(ssm, testDict)
	defer srv.Close()

	cli := newLivenessClient(t)
	conn, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var peer diam.Conn
	select {
	case peer = <-handshake:
	case <-time.After(5 * time.Second):
		t.Fatal("no server-side handshake")
	}

	// Peer closes cleanly, before any further message is exchanged.
	peer.Close()

	notifier, ok := diam.ConnAs[diam.CloseNotifier](conn)
	if !ok {
		t.Fatal("conn does not implement diam.CloseNotifier")
	}

	select {
	case <-notifier.CloseNotify():
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor stalled: CloseNotify never fired on clean peer FIN")
	}
}

// TestCloseNotifyAfterPeerGone covers the same failure from the other side of
// the race: a CloseNotify registration that lands after the connection is
// already gone must still fire. The sleep lets the read loop finish before
// the first registration, which is what the watchdog goroutine risks doing
// when it is scheduled late.
func TestCloseNotifyAfterPeerGone(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	serverSettings := cloneTestSettings(serverSettings,
		testDict)

	ssm := mustNewStateMachine(t, serverSettings, testDict)
	ssmHandshakes := testHandshakeNotifications(ssm)
	ssm.mux.HandleFunc("ALL", func(diam.Conn, *diam.Message) {})
	handshake := ssmHandshakes

	srv := diamtest.NewServer(ssm, testDict)
	defer srv.Close()

	// Watchdog disabled so nothing registers CloseNotify before we do.
	cli := newLivenessClient(t)
	cli.EnableWatchdog = false

	conn, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case peer := <-handshake:
		peer.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("no server-side handshake")
	}

	// Let the client's read loop observe the FIN and run its exit path
	// before anything registers for notification.
	time.Sleep(200 * time.Millisecond)

	select {
	case <-mustConnAs[diam.CloseNotifier](t, conn).CloseNotify():
	case <-time.After(5 * time.Second):
		t.Fatal("CloseNotify registered after the peer was gone never fired")
	}
}

// errWriteConn is a diam.Conn whose writes always fail and whose read side
// stays silent, standing in for a transport that accepted the handshake and
// then broke in the send direction only. A real conn is unsuitable here:
// breaking its socket also trips the read loop, which reports and notifies on
// its own and would mask what dwr did.
type errWriteConn struct {
	dictionary *dict.Parser
	mu         sync.Mutex
	writes     int
	closed     bool
	closec     chan struct{}
	writeErr   error
	logger     *slog.Logger
}

func newErrWriteConn(dictionaries ...*dict.Parser) *errWriteConn {
	parser := newTestDictionary(dict.Base())
	if len(dictionaries) != 0 {
		parser = dictionaries[0]
	}
	return &errWriteConn{dictionary: parser, closec: make(chan struct{}), writeErr: errors.New("broken pipe")}
}

func (c *errWriteConn) Write(b []byte) (int, error) {
	return c.WriteStream(b, 0)
}

func (c *errWriteConn) WriteStream([]byte, uint) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes++
	return 0, c.writeErr
}

func (c *errWriteConn) WriteContext(_ context.Context, b []byte) (int, error) {
	return c.Write(b)
}

func (c *errWriteConn) WriteStreamContext(_ context.Context, b []byte, s uint) (int, error) {
	return c.WriteStream(b, s)
}

func (c *errWriteConn) Closed() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed }
func (c *errWriteConn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.closec)
	}
}

func (c *errWriteConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

func (c *errWriteConn) CloseNotify() <-chan struct{} { return c.closec }
func (c *errWriteConn) LocalAddr() net.Addr          { return nil }
func (c *errWriteConn) RemoteAddr() net.Addr         { return nil }
func (c *errWriteConn) TLS() *tls.ConnectionState    { return nil }
func (c *errWriteConn) Dictionary() *dict.Parser     { return c.dictionary }
func (c *errWriteConn) Context() context.Context     { return context.Background() }
func (c *errWriteConn) SetContext(context.Context)   {}
func (c *errWriteConn) Connection() net.Conn         { return nil }

// TestWatchdogReportsWriteError verifies that a DWR which cannot be written
// disconnects and reports, instead of returning silently and leaving the
// outer watchdog loop to retry the failed send on every interval forever.
func TestWatchdogReportsWriteError(t *testing.T) {
	records := logtest.New()
	cli := newLivenessClient(t)
	events := make(chan WatchdogEvent, 2)
	cli.OnWatchdogEvent = func(event WatchdogEvent) { events <- event }
	c := newErrWriteConn()
	c.logger = records.Logger()
	connEvents := make(chan diam.Conn, 1)
	cli.OnWatchdogConnEvent = func(conn diam.Conn, event WatchdogEvent) {
		if event == WatchdogWriteFailed {
			connEvents <- conn
		}
	}

	expireClientTestWatchdog(primeClientTestCore(t, cli, c))

	if got := records.Records(); len(got) != 1 || logError(got[0]) == nil {
		t.Fatalf("watchdog failure records = %v", got)
	}

	select {
	case <-c.CloseNotify():
	default:
		t.Fatal("watchdog write failure did not close the connection")
	}

	select {
	case got := <-events:
		if got != WatchdogWriteFailed {
			t.Fatalf("watchdog event = %q, want %q", got, WatchdogWriteFailed)
		}
	default:
		t.Fatal("watchdog write failure event was not reported")
	}
	select {
	case got := <-connEvents:
		if got != c {
			t.Fatalf("write failure attributed to %v, want %v", got, c)
		}
	default:
		t.Fatal("watchdog write failure had no connection event")
	}
	select {
	case got := <-events:
		t.Fatalf("unexpected second watchdog event %q", got)
	default:
	}
}

// TestWatchdogWriteErrorStopsRetrying verifies the watchdog loop terminates
// on a write error rather than spinning failed sends indefinitely. Without a
// disconnect, watchdog re-arms its interval timer and tries again forever.
func TestWatchdogWriteErrorStopsRetrying(t *testing.T) {
	cli := newLivenessClient(t)
	c := newErrWriteConn()

	state := primeClientTestCore(t, cli, c)
	expireClientTestWatchdog(state)
	for range 3 {
		expireClientTestWatchdog(state)
	}
	if !c.Closed() {
		t.Fatal("watchdog kept running after a write failure")
	}

	// RFC 3539 §3.4.1: a failed DWR is never retransmitted.
	if n, want := c.writeCount(), 1; n != want {
		t.Fatalf("watchdog wrote %d DWRs, want %d", n, want)
	}
}

// TestClientTimeoutsArePlumbed verifies sm.Client's ReadTimeout and
// WriteTimeout reach the connection, so a client can bound its I/O the way a
// raw diam.Server dialer already can.
func TestClientTimeoutsArePlumbed(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	serverSettings := cloneTestSettings(serverSettings,
		testDict)

	records := logtest.New()
	ssm := mustNewStateMachine(t, serverSettings, testDict)
	ssm.mux.HandleFunc("ALL", func(diam.Conn, *diam.Message) {})
	srv := diamtest.NewServer(ssm, testDict)
	defer srv.Close()

	cli := newLivenessClient(t)
	cli.Logger = records.Logger()
	cli.EnableWatchdog = false
	// A short read deadline on an otherwise idle connection is directly
	// observable: once it reaches the socket the read loop times out and
	// reports the error. Without the plumbing the read blocks forever and
	// nothing is ever reported.
	cli.ReadTimeout = 150 * time.Millisecond

	conn, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	err = logError(waitLog(t, records, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("got %v, want read timeout", err)
	}

}

// TestClientWithoutTimeoutsIsUnbounded is the control for the test above:
// with no timeouts configured an idle connection must stay open, so the
// timeout test above cannot pass for some unrelated reason.
func TestClientWithoutTimeoutsIsUnbounded(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	serverSettings := cloneTestSettings(serverSettings,
		testDict)
	clientSettings := cloneTestSettings(clientSettings,
		testDict)

	records := logtest.New()
	ssm := mustNewStateMachine(t, serverSettings, testDict)
	ssm.mux.HandleFunc("ALL", func(diam.Conn, *diam.Message) {})
	srv := diamtest.NewServer(ssm, testDict)
	defer srv.Close()

	cli := newLivenessClient(t)
	cli.Logger = records.Logger()
	cli.EnableWatchdog = false

	conn, err := cli.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	time.Sleep(500 * time.Millisecond)
	if got := records.Records(); len(got) != 0 {
		t.Fatalf("idle conn logged %v", got)
	}

	m := diam.NewRequest(diam.DeviceWatchdog, 0, testDict)
	mustSMClientAVP(t, m, avp.OriginHost, avp.Mbit, 0, clientSettings.OriginHost)
	mustSMClientAVP(t, m, avp.OriginRealm, avp.Mbit, 0, clientSettings.OriginRealm)
	if _, err := m.WriteTo(conn); err != nil {
		t.Fatalf("write without timeouts: %v", err)
	}
}

func (c *errWriteConn) Logger() *slog.Logger {
	if c.logger != nil {
		return c.logger
	}
	return slog.Default()
}
