package diam

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/internal/transport"
	"github.com/gomaja/go-sctp"
)

// stalledMultistreamConn reproduces issue #182: WriteStream blocks until
// SetWriteDeadline expires or Close is called, returning context.DeadlineExceeded
// when the transport deadline fires while the caller's context is still live.
type stalledMultistreamConn struct {
	MultistreamConn
	mu          sync.Mutex
	deadline    time.Time
	deadlineCh  chan struct{}
	closed      bool
	closedCh    chan struct{}
	writes      atomic.Int32
	deadlineErr error
}

func newStalledMultistreamConn(deadlineErr error) *stalledMultistreamConn {
	return &stalledMultistreamConn{
		deadlineCh:  make(chan struct{}),
		closedCh:    make(chan struct{}),
		deadlineErr: deadlineErr,
	}
}

func (c *stalledMultistreamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *stalledMultistreamConn) Write(b []byte) (int, error) {
	return c.WriteStream(b, 0)
}

func (c *stalledMultistreamConn) WriteStream(_ []byte, _ uint) (int, error) {
	c.writes.Add(1)
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		d := c.deadline
		dch := c.deadlineCh
		cch := c.closedCh
		c.mu.Unlock()

		var timer *time.Timer
		var tch <-chan time.Time
		if !d.IsZero() {
			wait := time.Until(d)
			if wait <= 0 {
				return 0, c.deadlineErr
			}
			timer = time.NewTimer(wait)
			tch = timer.C
		}
		select {
		case <-cch:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-tch:
			return 0, c.deadlineErr
		case <-dch:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *stalledMultistreamConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *stalledMultistreamConn) SetDeadline(t time.Time) error {
	return c.SetWriteDeadline(t)
}

func (c *stalledMultistreamConn) Abort() error {
	return c.Close()
}

func (c *stalledMultistreamConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}
func (c *stalledMultistreamConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3868}
}

// TestIssue182StalledMultistreamWriteTimeout verifies that concurrent writers
// on a stalled MultistreamConn share a bounded WriteTimeout budget instead of
// blocking for N * WriteTimeout, and that the default SCTPWriteTimeoutClose
// policy retires/closes the stalled association while SCTPWriteTimeoutKeep
// keeps it open and rolls back unsent PendingRequests.
func TestIssue182StalledMultistreamWriteTimeout(t *testing.T) {
	const writeTimeout = 80 * time.Millisecond
	const writers = 5

	t.Run("default_close_policy", func(t *testing.T) {
		rwc := newStalledMultistreamConn(context.DeadlineExceeded)
		srv := &Server{WriteTimeout: writeTimeout}
		c := srv.newConn(rwc)
		reqs := c.writer.PendingRequests()

		start := time.Now()
		errs := make([]error, writers)
		var wg sync.WaitGroup
		wg.Add(writers)
		for i := range writers {
			go func(idx int) {
				defer wg.Done()
				m := NewRequest(DeviceWatchdog, 0, dict.Default)
				_, errs[idx] = m.WriteTo(c.writer)
			}(i)
		}
		wg.Wait()
		elapsed := time.Since(start)

		// Must finish in ~1 * WriteTimeout, nowhere near writers * WriteTimeout (400ms).
		if elapsed > 3*writeTimeout {
			t.Fatalf("%d concurrent writes took %v (WriteTimeout=%v); expected ~1x WriteTimeout, not Nx", writers, elapsed, writeTimeout)
		}
		if !c.writer.Closed() {
			t.Fatal("stalled MultistreamConn was not closed under default SCTPWriteTimeoutClose policy")
		}
		if got := rwc.writes.Load(); got != 1 {
			t.Fatalf("transport WriteStream called %d times, want 1 (subsequent writers must be fenced before unlock)", got)
		}
		if reqs.HasPending() {
			t.Fatal("confirmed zero-byte unsent requests remained in PendingRequests")
		}
		for i, err := range errs {
			if err == nil {
				t.Fatalf("writer %d unexpectedly succeeded", i)
			}
			var we *WriteError
			if !errors.As(err, &we) || we.Delivery != NotSent {
				t.Fatalf("writer %d err = %v, want *WriteError with Delivery=NotSent", i, err)
			}
		}
	})

	t.Run("keep_policy_bounds_gate_wait", func(t *testing.T) {
		rwc := newStalledMultistreamConn(os.ErrDeadlineExceeded)
		srv := &Server{
			WriteTimeout:           writeTimeout,
			SCTPWriteTimeoutPolicy: SCTPWriteTimeoutKeep,
		}
		c := srv.newConn(rwc)
		reqs := c.writer.PendingRequests()

		start := time.Now()
		errs := make([]error, writers)
		var wg sync.WaitGroup
		wg.Add(writers)
		for i := range writers {
			go func(idx int) {
				defer wg.Done()
				m := NewRequest(DeviceWatchdog, 0, dict.Default)
				_, errs[idx] = m.WriteTo(c.writer)
			}(i)
		}
		wg.Wait()
		elapsed := time.Since(start)

		if elapsed > 3*writeTimeout {
			t.Fatalf("%d concurrent writes under Keep policy took %v (WriteTimeout=%v); gate wait was not bounded", writers, elapsed, writeTimeout)
		}
		if c.writer.Closed() {
			t.Fatal("SCTPWriteTimeoutKeep unexpectedly closed association on confirmed zero-byte timeout")
		}
		if reqs.HasPending() {
			t.Fatal("unsent requests remained in PendingRequests under SCTPWriteTimeoutKeep")
		}
		for i, err := range errs {
			var we *WriteError
			if !errors.As(err, &we) || we.Delivery != NotSent || !we.Timeout() {
				t.Fatalf("writer %d err = %v, want timeout *WriteError with Delivery=NotSent", i, err)
			}
		}
	})
}

type orderedPanicTransport struct {
	net.Conn
	mu        sync.Mutex
	order     []string
	panicNext atomic.Bool
}

func (c *orderedPanicTransport) Write(b []byte) (int, error) {
	if c.panicNext.CompareAndSwap(true, false) {
		panic("synthetic transport panic")
	}
	c.mu.Lock()
	c.order = append(c.order, string(b))
	c.mu.Unlock()
	return len(b), nil
}

// TestWriteGateFIFOCancellationAndPanicSafety verifies strict FIFO ordering,
// mid-queue context cancellation, defer-based unlock on transport panic, and
// immediate write fencing while WriteCloseDefer defers physical closure.
func TestWriteGateFIFOCancellationAndPanicSafety(t *testing.T) {
	t.Run("fifo_and_midqueue_cancel", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer func() { _ = raw.Close(); _ = peer.Close() }()
		tr := &orderedPanicTransport{Conn: raw}
		c := (&Server{}).newConn(tr)

		// Hold gate directly so waiters queue in deterministic order.
		if err := c.writer.lockWrite(); err != nil {
			t.Fatal(err)
		}
		ctxCancel, cancel := context.WithCancel(context.Background())
		defer cancel()

		waitUntilQueued := func(want int) {
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				c.owner.writeGate.mu.Lock()
				n := 0
				for w := c.owner.writeGate.head; w != nil; w = w.next {
					n++
				}
				c.owner.writeGate.mu.Unlock()
				if n == want {
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatalf("did not observe %d queued waiters", want)
		}

		err1 := make(chan error, 1)
		err2 := make(chan error, 1)
		err3 := make(chan error, 1)
		go func() { _, err := c.writer.WriteContext(context.Background(), []byte("first")); err1 <- err }()
		waitUntilQueued(1)
		go func() { _, err := c.writer.WriteContext(ctxCancel, []byte("canceled")); err2 <- err }()
		waitUntilQueued(2)
		go func() { _, err := c.writer.WriteContext(context.Background(), []byte("third")); err3 <- err }()
		waitUntilQueued(3)

		// Cancel the middle waiter before unlocking.
		cancel()
		got2 := <-err2
		var we *WriteError
		if !errors.As(got2, &we) || we.Stage != WriteGate || we.Delivery != NotSent || !errors.Is(got2, context.Canceled) {
			t.Fatalf("canceled waiter err = %v, want WriteGate NotSent context.Canceled", got2)
		}

		c.writer.unlockWrite()
		if err := <-err1; err != nil {
			t.Fatalf("first waiter failed: %v", err)
		}
		if err := <-err3; err != nil {
			t.Fatalf("third waiter failed: %v", err)
		}

		tr.mu.Lock()
		gotOrder := append([]string(nil), tr.order...)
		tr.mu.Unlock()
		if len(gotOrder) != 2 || gotOrder[0] != "first" || gotOrder[1] != "third" {
			t.Fatalf("FIFO order = %v, want [first third]", gotOrder)
		}
	})

	t.Run("transport_panic_unlocks_gate", func(t *testing.T) {
		// Byte-stream transport panic must unlock the gate AND fence/close the
		// poisoned byte stream so buffered bytes can never replay.
		raw, peer := net.Pipe()
		defer func() { _ = raw.Close(); _ = peer.Close() }()
		tr := &orderedPanicTransport{Conn: raw}
		tr.panicNext.Store(true)
		c := (&Server{}).newConn(tr)

		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = c.writer.Write([]byte("boom"))
		}()
		if !panicked {
			t.Fatal("expected transport panic to propagate")
		}
		if !c.writer.Closed() {
			t.Fatal("byte-stream panic did not fence/close poisoned connection")
		}
		// Gate must NOT be stranded; next write fails immediately with net.ErrClosed.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if _, err := c.writer.WriteContext(ctx, []byte("after-panic")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("byte-stream write after panic = %v, want net.ErrClosed", err)
		}
		tr.mu.Lock()
		gotByteStream := append([]string(nil), tr.order...)
		tr.mu.Unlock()
		if len(gotByteStream) != 0 {
			t.Fatalf("poisoned byte stream replayed bytes after panic: %v", gotByteStream)
		}

		// Multistream transport panic unlocks gate, cleans up AfterFunc, and
		// delivers only the clean subsequent message.
		msc := &panicMultistreamConn{}
		msc.panicNext.Store(true)
		mc := (&Server{}).newConn(msc)
		wctx, wcancel := context.WithCancel(context.Background())
		panicked = false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = mc.writer.WriteContext(wctx, []byte("boom"))
		}()
		if !panicked {
			t.Fatal("expected multistream transport panic to propagate")
		}
		// Canceling the panicked call's context must NOT alter deadlines on later writes.
		wcancel()
		if _, err := mc.writer.WriteContext(context.Background(), []byte("clean")); err != nil {
			t.Fatalf("multistream write after panic failed: %v", err)
		}
		if msc.deadlineCallsAfterPanic.Load() != 0 {
			t.Fatalf("leaked AfterFunc called SetWriteDeadline %d times after panic", msc.deadlineCallsAfterPanic.Load())
		}
		msc.mu.Lock()
		gotMulti := append([]string(nil), msc.writes...)
		msc.mu.Unlock()
		if len(gotMulti) != 1 || gotMulti[0] != "clean" {
			t.Fatalf("multistream writes after panic = %v, want [clean]", gotMulti)
		}
	})

	t.Run("terminal_failure_fences_writers_while_close_deferred", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		var calls atomic.Int32
		rwc := &countingFailByteConn{Conn: raw, calls: &calls, err: errors.New("write boom")}
		c := (&Server{}).newConn(rwc)

		guard, ok := transport.DeferWriteClose(c.writer)
		if !ok {
			t.Fatal("missing DeferWriteClose")
		}
		if _, err := c.writer.Write([]byte("first")); err == nil {
			t.Fatal("first write unexpectedly succeeded")
		}
		if c.writer.Closed() {
			t.Fatal("deferred close closed early")
		}
		// Second write must be fenced immediately even while close is deferred.
		if _, err := c.writer.Write([]byte("second")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second write while deferred = %v, want net.ErrClosed", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("underlying Write called %d times, want 1", calls.Load())
		}
		guard.Release()
		if !c.writer.Closed() {
			t.Fatal("releasing DeferWriteClose did not close connection")
		}
	})
}

type countingFailByteConn struct {
	net.Conn
	calls *atomic.Int32
	err   error
}

func (c *countingFailByteConn) Write([]byte) (int, error) {
	c.calls.Add(1)
	return 0, c.err
}

type failDeadlineConn struct {
	net.Conn
	failDeadline bool
}

func (c *failDeadlineConn) SetWriteDeadline(t time.Time) error {
	if c.failDeadline {
		return errors.New("set write deadline failed")
	}
	return c.Conn.SetWriteDeadline(t)
}

type perMessageSCTPConn struct {
	MultistreamConn
	err    error
	closed atomic.Bool
}

func (c *perMessageSCTPConn) Write([]byte) (int, error)             { return 0, c.err }
func (c *perMessageSCTPConn) WriteStream([]byte, uint) (int, error) { return 0, c.err }
func (c *perMessageSCTPConn) SetDeadline(time.Time) error           { return nil }
func (c *perMessageSCTPConn) SetWriteDeadline(time.Time) error      { return nil }
func (c *perMessageSCTPConn) Close() error                          { c.closed.Store(true); return nil }
func (c *perMessageSCTPConn) Abort() error                          { c.closed.Store(true); return nil }
func (c *perMessageSCTPConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}
func (c *perMessageSCTPConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3868}
}

// TestPendingRequestsRollbackOnUnsentFailures verifies that definitely-unsent
// writes roll back PendingRequests (restoring any prior live owner), while
// byte-stream failures keep ownership per RFC 6733 §5.4.
func TestPendingRequestsRollbackOnUnsentFailures(t *testing.T) {
	t.Run("set_write_deadline_failure_rolls_back", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer func() { _ = raw.Close(); _ = peer.Close() }()
		tr := &failDeadlineConn{Conn: raw, failDeadline: true}
		c := (&Server{WriteTimeout: time.Second}).newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		_, err := req.WriteTo(c.writer)
		var we *WriteError
		if !errors.As(err, &we) || we.Stage != WriteTransport || we.Delivery != NotSent {
			t.Fatalf("SetWriteDeadline err = %v, want WriteTransport NotSent", err)
		}
		if reqs.HasPending() {
			t.Fatal("failed SetWriteDeadline left unsent request in PendingRequests")
		}
	})

	t.Run("atomic_sctp_emsgsize_rolls_back_and_keeps_assoc_open", func(t *testing.T) {
		tr := &perMessageSCTPConn{err: syscall.EMSGSIZE}
		c := (&Server{}).newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		_, err := req.WriteTo(c.writer)
		var we *WriteError
		if !errors.As(err, &we) || we.Stage != WriteTransport || we.Delivery != NotSent || !errors.Is(err, syscall.EMSGSIZE) {
			t.Fatalf("EMSGSIZE err = %v, want WriteTransport NotSent EMSGSIZE", err)
		}
		if reqs.HasPending() {
			t.Fatal("EMSGSIZE left unsent request in PendingRequests")
		}
		if c.writer.Closed() || tr.closed.Load() {
			t.Fatal("EMSGSIZE closed SCTP association")
		}
	})

	t.Run("sctp_epipe_closes_assoc_and_rolls_back_zero_byte", func(t *testing.T) {
		tr := &perMessageSCTPConn{err: syscall.EPIPE}
		c := (&Server{}).newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		_, err := req.WriteTo(c.writer)
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != NotSent || !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("EPIPE err = %v, want NotSent EPIPE", err)
		}
		if !c.writer.Closed() || !tr.closed.Load() {
			t.Fatal("EPIPE did not close SCTP association")
		}
		if reqs.HasPending() {
			t.Fatal("zero-byte EPIPE left unsent request in PendingRequests")
		}
	})
}

type partialAndShortWriter struct {
	calls int
	mode  string
}

func (w *partialAndShortWriter) Write(p []byte) (int, error) {
	w.calls++
	switch w.mode {
	case "partial_timeout":
		return 4, &net.OpError{Op: "write", Err: os.ErrDeadlineExceeded}
	case "nil_short":
		return len(p) - 1, nil
	case "wrapped_zero_timeout":
		if w.calls == 1 {
			return 0, &WriteError{Stage: WriteTransport, Delivery: NotSent, Err: os.ErrDeadlineExceeded}
		}
		return len(p), nil
	default:
		return len(p), nil
	}
}

func (w *partialAndShortWriter) WriteStream(p []byte, _ uint) (int, error) { return w.Write(p) }
func (*partialAndShortWriter) CurrentWriterStream() uint                   { return 0 }
func (*partialAndShortWriter) ResetWriterStream()                          {}
func (*partialAndShortWriter) SetWriterStream(uint) uint                   { return 0 }

// TestWriteToRetryNoPartialSuffixAndShortWrite verifies P2-11 and Audit 4 §2.6.
func TestWriteToRetryNoPartialSuffixAndShortWrite(t *testing.T) {
	m := NewRequest(DeviceWatchdog, 0, dict.Default)

	wPartial := &partialAndShortWriter{mode: "partial_timeout"}
	if n, err := m.WriteToStreamWithRetry(wPartial, 0, 3); n != 4 || err == nil || wPartial.calls != 1 {
		t.Fatalf("partial timeout write = (%d, %v) calls=%d, want (4, timeout) calls=1 (no suffix retry)", n, err, wPartial.calls)
	}

	wShort := &partialAndShortWriter{mode: "nil_short"}
	if _, err := m.WriteToStreamWithRetry(wShort, 0, 2); !errors.Is(err, io.ErrShortWrite) || wShort.calls != 1 {
		t.Fatalf("nil-error short write = %v calls=%d, want io.ErrShortWrite calls=1", err, wShort.calls)
	}

	wWrapped := &partialAndShortWriter{mode: "wrapped_zero_timeout"}
	if n, err := m.WriteToStreamWithRetry(wWrapped, 0, 1); err != nil || n != m.Len() || wWrapped.calls != 2 {
		t.Fatalf("wrapped zero-byte timeout retry = (%d, %v) calls=%d, want (%d, nil) calls=2", n, err, wWrapped.calls, m.Len())
	}
}

func newSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestDialTLSStateRaceAndSynchronousErrors verifies P1-04, P1-05, and P3-18.
func TestDialTLSStateRaceAndSynchronousErrors(t *testing.T) {
	t.Run("tls_state_populated_synchronously_and_copied", func(t *testing.T) {
		cert := newSelfSignedCert(t)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		srv := &Server{Handler: NewServeMux()}
		go func() { _ = srv.Serve(tlsLn) }()
		defer func() { _ = srv.Close(); _ = tlsLn.Close() }()

		c, err := DialTLSConfig(rawLn.Addr().String(), "", "", NewServeMux(), nil, &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 -- local test certificate
			MinVersion:         tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("DialTLSConfig failed: %v", err)
		}
		defer c.Close()

		// Must be non-nil immediately upon return (no race with c.serve()).
		st := c.TLS()
		if st == nil || !st.HandshakeComplete {
			t.Fatalf("immediate c.TLS() = %+v, want HandshakeComplete=true", st)
		}
		// Mutating caller's snapshot must not affect concurrent/subsequent calls.
		st.ServerName = "mutated.example"
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got := c.TLS()
				if got == nil || !got.HandshakeComplete || got.ServerName == "mutated.example" {
					t.Errorf("concurrent c.TLS() = %+v", got)
				}
			}()
		}
		wg.Wait()
	})

	t.Run("dial_tls_timeout_bounds_hanging_handshake", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				// Hold socket open without speaking TLS.
				go func(nc net.Conn) {
					_, _ = io.Copy(io.Discard, nc)
					_ = nc.Close()
				}(conn)
			}
		}()

		start := time.Now()
		c, err := DialTLSTimeout(ln.Addr().String(), "", "", NewServeMux(), nil, 80*time.Millisecond)
		elapsed := time.Since(start)
		if c != nil {
			c.Close()
		}
		if err == nil {
			t.Fatal("DialTLSTimeout succeeded against silent peer")
		}
		if elapsed > time.Second {
			t.Fatalf("DialTLSTimeout took %v, want bounded by 80ms", elapsed)
		}
	})

	t.Run("accepted_tls_handshake_failure_logged_with_stage", func(t *testing.T) {
		cert := newSelfSignedCert(t)
		records := logtest.New()
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		srv := &Server{
			Handler:             NewServeMux(),
			TLSHandshakeTimeout: 60 * time.Millisecond,
			Logger:              records.Logger(),
		}
		go func() { _ = srv.Serve(tlsLn) }()
		defer func() { _ = srv.Close(); _ = tlsLn.Close() }()

		raw, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = raw.Close() }()
		_, _ = raw.Read(make([]byte, 1))

		found := false
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			for _, rec := range records.Records() {
				if rec.Message == "diam: TLS handshake failed; closing connection" &&
					logtest.Attr(rec, "stage").String() == "handshake" &&
					logtest.Attr(rec, logKeyError).Any() != nil {
					found = true
					break
				}
			}
			if found {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !found {
			t.Fatalf("expected structured TLS handshake failure log with stage=handshake, got %+v", records.Records())
		}
	})
}

type dataWithEOFReader struct {
	reads []struct {
		data []byte
		err  error
	}
	idx int
}

func (r *dataWithEOFReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.reads) {
		return 0, io.EOF
	}
	cur := r.reads[r.idx]
	r.idx++
	n := copy(p, cur.data)
	return n, cur.err
}

// TestOrderedReaderFinalDataWithEOFDoesNotHang verifies P1-08: when a source
// (such as crypto/tls) returns the final frame's bytes together with io.EOF,
// io.ReadFull consumes the bytes and discards io.EOF, and the next Read returns
// the latched io.EOF immediately instead of blocking forever.
func TestOrderedReaderFinalDataWithEOFDoesNotHang(t *testing.T) {
	closed := make(chan struct{})
	defer close(closed)
	bridge := &orderedReader{events: make(chan restartReadEvent), closed: closed}
	src := &dataWithEOFReader{
		reads: []struct {
			data []byte
			err  error
		}{
			{data: []byte("0123456789abcdefghij"), err: io.EOF},
		},
	}
	var gone atomic.Bool
	go bridge.copy(src, func() { gone.Store(true) })

	buf := make([]byte, 20)
	if _, err := io.ReadFull(bridge, buf); err != nil {
		t.Fatalf("io.ReadFull = %v, want nil", err)
	}
	if string(buf) != "0123456789abcdefghij" {
		t.Fatalf("got %q", buf)
	}

	nextErr := make(chan error, 1)
	go func() {
		_, err := bridge.Read(make([]byte, 20))
		nextErr <- err
	}()
	select {
	case err := <-nextErr:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("second Read = %v, want io.EOF", err)
		}
	case <-time.After(time.Second):
		t.Fatal("orderedReader hung after io.ReadFull consumed data+EOF")
	}
	if !gone.Load() {
		t.Fatal("gone callback not invoked")
	}
}

func partialDeliveryNotification(stream uint32) []byte {
	// struct sctp_pdapi_event (RFC 6458 §6.1.7): 16 bytes + 8 bytes I-DATA tail = 24 bytes
	b := make([]byte, 24)
	binary.NativeEndian.PutUint16(b[0:], uint16(sctp.EventPartialDelivery))
	binary.NativeEndian.PutUint32(b[4:], uint32(len(b)))
	binary.NativeEndian.PutUint32(b[8:], 0) // SCTP_PARTIAL_DELIVERY_ABORTED
	binary.NativeEndian.PutUint32(b[12:], 42)
	binary.NativeEndian.PutUint32(b[16:], stream)
	binary.NativeEndian.PutUint32(b[20:], 1)
	return b
}

// TestSCTPConnLimitsPartialDeliveryStreamValidationAndReadLock verifies:
//   - DecodeLimits.MaxBufferedStreamBytes and MaxBufferedStreams
//   - P3-11 empty stream buffer reclamation
//   - P2-07 explicit PartialDelivery -> sctp.ErrMessageInterrupted
//   - P2-08 uint > math.MaxUint16 -> ErrInvalidStream
//   - P1-06 ReadStream errorHandler invocation
//   - P2-06 Read does not hold mu over blocking ReadAny/ReadStream
//   - P2-10 incompatible LocalAddr rejected on SCTP dial
//   - Audit 4 §6.4 dialed SCTP restart closes and fences stale generation
func TestSCTPConnLimitsPartialDeliveryStreamValidationAndReadLock(t *testing.T) {
	t.Run("stream_buffer_byte_and_count_limits_and_cleanup", func(t *testing.T) {
		msc := newRestartSCTPConn(nil)
		msc.SetStreamBufferLimits(10, 2)

		msc.streamBuffMu.Lock()
		if err := msc.bufferStreamDataLocked([]byte("12345"), 1); err != nil {
			t.Fatalf("buffer stream 1: %v", err)
		}
		if err := msc.bufferStreamDataLocked([]byte("67890"), 2); err != nil {
			t.Fatalf("buffer stream 2: %v", err)
		}
		// Exceeding MaxBufferedStreams (2) must fail before allocating stream 3.
		if err := msc.bufferStreamDataLocked([]byte("a"), 3); !errors.Is(err, ErrDecodeLimit) {
			t.Fatalf("3rd stream err = %v, want ErrDecodeLimit", err)
		}
		// Exceeding MaxBufferedStreamBytes (10) on an existing stream must fail.
		if err := msc.bufferStreamDataLocked([]byte("x"), 1); !errors.Is(err, ErrDecodeLimit) {
			t.Fatalf("11th byte err = %v, want ErrDecodeLimit", err)
		}
		// Draining stream 1 drops its empty buffer (P3-11) and frees 5 bytes + 1 stream slot.
		buf := make([]byte, 5)
		n, strm, err, ready := msc.readBufferedLocked(buf, 1)
		if !ready || err != nil || n != 5 || strm != 1 {
			t.Fatalf("drain stream 1 = (%d, %d, %v, %v)", n, strm, err, ready)
		}
		if _, exists := msc.s.streamMap[1]; exists {
			t.Fatal("empty drained stream buffer was retained in streamMap")
		}
		if msc.bufferedBytes != 5 {
			t.Fatalf("bufferedBytes = %d, want 5", msc.bufferedBytes)
		}
		// Now buffering stream 3 with 5 bytes fits cleanly within both limits.
		if err := msc.bufferStreamDataLocked([]byte("abcde"), 3); err != nil {
			t.Fatalf("buffer stream 3 after drain: %v", err)
		}
		msc.streamBuffMu.Unlock()
	})

	t.Run("partial_delivery_notification_aborts_read", func(t *testing.T) {
		r := restartReceiver(notificationRead(partialDeliveryNotification(7), true))
		n, _, err := recvSCTPData(r, make([]byte, 64), true)
		if n != 0 || !errors.Is(err, sctp.ErrMessageInterrupted) {
			t.Fatalf("PartialDelivery read = (%d, %v), want (0, sctp.ErrMessageInterrupted)", n, err)
		}
	})

	t.Run("explicit_stream_overflow_rejected", func(t *testing.T) {
		msc := newRestartSCTPConn(nil)
		if _, err := msc.WriteStream([]byte("x"), uint(math.MaxUint16)+1); !errors.Is(err, ErrInvalidStream) {
			t.Fatalf("WriteStream overflow = %v, want ErrInvalidStream", err)
		}
		if _, err := msc.WriteStreamContext(context.Background(), []byte("x"), uint(math.MaxUint16)+1); !errors.Is(err, ErrInvalidStream) {
			t.Fatalf("WriteStreamContext overflow = %v, want ErrInvalidStream", err)
		}
		// Outbound stream count validation using cached outbound stream state.
		msc.advanceOutboundStreams(4)
		if _, err := msc.WriteStream([]byte("x"), 4); !errors.Is(err, ErrInvalidStream) {
			t.Fatalf("WriteStream >= OutStreams = %v, want ErrInvalidStream", err)
		}
	})

	t.Run("read_stream_invokes_error_handler_on_body_eof", func(t *testing.T) {
		msc := newRestartSCTPConn(nil)
		msc.receiver = restartReceiver(
			sctpRestartRead{data: "hdr", info: sctp.MsgInfo{Rcv: sctp.RcvInfo{Stream: 2}}},
			sctpRestartRead{err: io.EOF},
		)
		var called atomic.Int32
		msc.SetErrorHandler(func(_ MultistreamConn, err error) {
			if errors.Is(err, io.EOF) {
				called.Add(1)
			}
		})
		n, strm, err := msc.ReadAtLeast(make([]byte, 20), 20, InvalidStreamID)
		if n != 3 || strm != 2 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadAtLeast = (%d, %d, %v), want (3, 2, ErrUnexpectedEOF)", n, strm, err)
		}
		if called.Load() != 1 {
			t.Fatalf("ReadStream EOF errorHandler calls = %d, want 1", called.Load())
		}
	})

	t.Run("read_does_not_hold_mu_across_blocking_receive", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		msc := newRestartSCTPConn(nil)
		msc.receiver = &blockingFuncReceiver{fn: func(b []byte) (int, sctp.MsgInfo, error) {
			close(entered)
			<-release
			copy(b, "ok")
			return 2, sctp.MsgInfo{Rcv: sctp.RcvInfo{Stream: 1}}, nil
		}}
		done := make(chan error, 1)
		go func() {
			_, err := msc.Read(make([]byte, 16))
			done <- err
		}()
		<-entered
		// SetCurrentStream requires exclusive msc.mu.Lock() — must succeed
		// immediately while Read is blocked inside RecvMsg!
		setDone := make(chan struct{})
		go func() {
			msc.SetCurrentStream(1)
			close(setDone)
		}()
		select {
		case <-setDone:
		case <-time.After(200 * time.Millisecond):
			close(release)
			t.Fatal("SetCurrentStream blocked behind Read holding msc.mu during RecvMsg")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("Read = %v", err)
		}
	})

	t.Run("incompatible_local_addr_rejected_for_sctp", func(t *testing.T) {
		tcpAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
		if _, err := getDialer("sctp4", 0, tcpAddr, false, nil); err == nil || !strings.Contains(err.Error(), "incompatible local address") {
			t.Fatalf("getDialer(sctp4, *TCPAddr) = %v, want incompatible local address error", err)
		}
		if _, err := getMultistreamDialer("sctp", 0, tcpAddr, false, nil); err == nil || !strings.Contains(err.Error(), "incompatible local address") {
			t.Fatalf("getMultistreamDialer(sctp, *TCPAddr) = %v, want incompatible local address error", err)
		}
	})

	t.Run("dialed_sctp_restart_fences_and_closes", func(t *testing.T) {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		tr := &scriptedMultistreamRestartConn{
			Conn: local,
			reads: []sctpRestartRead{
				{err: &TransportRestartError{AssociationID: 99, InboundStreams: 4, OutboundStreams: 4}},
			},
		}
		records := logtest.New()
		srv := &Server{Handler: NewServeMux(), Logger: records.Logger()}
		c := srv.newConn(tr)
		c.accepted = false
		cn := c.writer.CloseNotify()
		done := make(chan struct{})
		go func() { c.serve(); close(done) }()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("dialed connection did not exit on SCTP restart")
		}
		select {
		case <-cn:
		default:
			t.Fatal("CloseNotify did not fire on dialed SCTP restart")
		}
		if !c.writer.Closed() {
			t.Fatal("dialed connection not marked Closed on SCTP restart")
		}
		if c.writer.RetirementReason() != 0 {
			t.Fatalf("dialed restart RetirementReason = %v, want 0 (normal transport-loss path)", c.writer.RetirementReason())
		}
		if _, err := c.writer.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after dialed SCTP restart = %v, want net.ErrClosed", err)
		}
		if !tr.resetCalled.Load() {
			t.Fatal("ResetForRestart was not called to discard pre-restart buffers")
		}
	})
}

type blockingFuncReceiver struct {
	fn func([]byte) (int, sctp.MsgInfo, error)
}

func (r *blockingFuncReceiver) RecvMsg(b []byte) (int, sctp.MsgInfo, error) { return r.fn(b) }

type scriptedMultistreamRestartConn struct {
	net.Conn
	reads       []sctpRestartRead
	idx         int
	resetCalled atomic.Bool
	errHandler  atomic.Pointer[MutistreamConnErrorHandler]
}

func (c *scriptedMultistreamRestartConn) ReadAny(b []byte) (int, uint, error) {
	if c.idx >= len(c.reads) {
		return 0, 0, io.EOF
	}
	r := c.reads[c.idx]
	c.idx++
	n := copy(b, r.data)
	return n, uint(r.info.Rcv.Stream), r.err
}
func (c *scriptedMultistreamRestartConn) ReadStream(b []byte, s uint) (int, error) {
	n, _, err := c.ReadAny(b)
	return n, err
}
func (c *scriptedMultistreamRestartConn) ReadAtLeast(b []byte, min int, strm uint) (int, uint, error) {
	return c.ReadAny(b)
}
func (*scriptedMultistreamRestartConn) CurrentStream() uint        { return InvalidStreamID }
func (*scriptedMultistreamRestartConn) ResetCurrentStream()        {}
func (*scriptedMultistreamRestartConn) SetCurrentStream(uint) uint { return InvalidStreamID }
func (c *scriptedMultistreamRestartConn) WriteStream(b []byte, _ uint) (int, error) {
	return c.Write(b)
}
func (*scriptedMultistreamRestartConn) CurrentWriterStream() uint { return InvalidStreamID }
func (*scriptedMultistreamRestartConn) ResetWriterStream()        {}
func (*scriptedMultistreamRestartConn) SetWriterStream(uint) uint { return InvalidStreamID }
func (c *scriptedMultistreamRestartConn) SetErrorHandler(h MutistreamConnErrorHandler) {
	c.errHandler.Store(&h)
}
func (c *scriptedMultistreamRestartConn) ResetForRestart() { c.resetCalled.Store(true) }

type slowCloseAbortConn struct {
	net.Conn
	closeBlock chan struct{}
	aborted    atomic.Bool
}

func (c *slowCloseAbortConn) Close() error {
	select {
	case <-c.closeBlock:
	case <-time.After(5 * time.Second):
	}
	return c.Conn.Close()
}

func (c *slowCloseAbortConn) Abort() error {
	c.aborted.Store(true)
	select {
	case <-c.closeBlock:
	default:
		close(c.closeBlock)
	}
	return c.Conn.Close()
}

type tempErrListener struct {
	net.Listener
	firstErr chan struct{}
	once     sync.Once
}

func (l *tempErrListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.firstErr) })
	return nil, syscall.EMFILE
}

type ctxRetireHandler struct {
	Handler
	ctxDone chan error
}

func (h *ctxRetireHandler) HandleRetireContext(ctx context.Context, _ Conn, _ RetirementReason) error {
	<-ctx.Done()
	h.ctxDone <- ctx.Err()
	return ctx.Err()
}

// TestServerShutdownInitBarrierDrainAnswersPanicAbortAndBackoff verifies:
//   - P1-10: OnShutdownConnection waits for HandleAccept/OnNewConnection and skips failed init
//   - P2-02: Shutdown drainage admits matched pending answers (bypassing full c.sem)
//   - P2-04: OnShutdownConnection panic is recovered and returned by Shutdown
//   - P1-09: Shutdown cancellation uses Abort() immediately instead of blocking in slow Close()
//   - P3-19: Server.Close interrupts transient accept backoff promptly
//   - P2-24: Server.RetirementTimeout + RetireContextHandler cancels on timeout
func TestServerShutdownInitBarrierDrainAnswersPanicAbortAndBackoff(t *testing.T) {
	t.Run("init_barrier_serializes_OnNewConnection_before_OnShutdownConnection", func(t *testing.T) {
		newEntered := make(chan struct{})
		releaseNew := make(chan struct{})
		var eventsMu sync.Mutex
		var events []string
		record := func(s string) {
			eventsMu.Lock()
			events = append(events, s)
			eventsMu.Unlock()
		}
		srv := &Server{
			Handler: NewServeMux(),
			OnNewConnection: func(Conn) {
				record("new_start")
				close(newEntered)
				<-releaseNew
				record("new_end")
			},
			OnShutdownConnection: func(context.Context, Conn) {
				record("shutdown")
			},
		}
		addr, _ := shutdownTestServer(t, srv)
		cli, err := Dial(addr, NewServeMux(), dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		<-newEntered

		shutdownDone := make(chan error, 1)
		go func() { shutdownDone <- srv.Shutdown(context.Background()) }()
		time.Sleep(30 * time.Millisecond)
		close(releaseNew)
		if err := <-shutdownDone; err != nil {
			t.Fatalf("Shutdown = %v", err)
		}

		eventsMu.Lock()
		got := append([]string(nil), events...)
		eventsMu.Unlock()
		if len(got) != 3 || got[0] != "new_start" || got[1] != "new_end" || got[2] != "shutdown" {
			t.Fatalf("lifecycle order = %v, want [new_start new_end shutdown]", got)
		}
	})

	t.Run("drain_admits_matched_answer_even_when_sem_is_full", func(t *testing.T) {
		handlerEntered := make(chan struct{})
		answerCh := make(chan *Message, 1)
		var outReq *Message
		mux := NewServeMux()
		mux.HandleFunc("CER", func(c Conn, m *Message) {
			// Register pending tracking and send an outbound request (DWR) to peer;
			// block in this sole MaxConcurrentHandlers=1 slot waiting for the peer's DWA!
			if pr, ok := ConnAs[interface{ PendingRequests() *PendingRequests }](c); ok {
				_ = pr.PendingRequests()
			}
			outReq = NewRequest(DeviceWatchdog, 0, dict.Default)
			if _, err := outReq.WriteTo(c); err != nil {
				t.Errorf("send outbound DWR: %v", err)
				return
			}
			close(handlerEntered)
			<-answerCh
		})
		mux.HandleFunc("DWA", func(_ Conn, m *Message) {
			answerCh <- m
		})

		srv := &Server{Handler: mux, MaxConcurrentHandlers: 1}
		addr, _ := shutdownTestServer(t, srv)

		gotDWR := make(chan *Message, 1)
		clientMux := NewServeMux()
		clientMux.HandleFunc("DWR", func(_ Conn, m *Message) { gotDWR <- m })
		cli, err := Dial(addr, clientMux, dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		if _, err := NewRequest(CapabilitiesExchange, 0, dict.Default).WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		<-handlerEntered
		dwr := <-gotDWR

		shutdownDone := make(chan error, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { shutdownDone <- srv.Shutdown(ctx) }()
		time.Sleep(25 * time.Millisecond)

		// Send DWA while server is draining with all MaxConcurrentHandlers slots full.
		if _, err := dwr.Answer(Success).WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-shutdownDone:
			if err != nil {
				t.Fatalf("Shutdown failed instead of admitting drain answer: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Shutdown deadlocked on full semaphore during answer drainage")
		}
	})

	t.Run("shutdown_callback_panic_contained_and_returned", func(t *testing.T) {
		records := logtest.New()
		accepted := make(chan struct{}, 1)
		srv := &Server{
			Handler:         NewServeMux(),
			Logger:          records.Logger(),
			OnNewConnection: func(Conn) { accepted <- struct{}{} },
			OnShutdownConnection: func(context.Context, Conn) {
				panic("shutdown callback boom")
			},
		}
		addr, _ := shutdownTestServer(t, srv)
		cli, err := Dial(addr, NewServeMux(), dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		<-accepted

		err = srv.Shutdown(context.Background())
		if err == nil || !strings.Contains(err.Error(), "shutdown callback panicked") {
			t.Fatalf("Shutdown err = %v, want panic error", err)
		}
	})

	t.Run("shutdown_expiry_aborts_slow_close_promptly", func(t *testing.T) {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		tr := &slowCloseAbortConn{Conn: local, closeBlock: make(chan struct{})}
		srv := &Server{
			Handler: NewServeMux(),
			OnShutdownConnection: func(ctx context.Context, _ Conn) {
				<-ctx.Done()
			},
		}
		c := srv.newConn(tr)
		c.accepted = true
		if !srv.trackConn(c) {
			t.Fatal("trackConn failed")
		}
		go c.serve()
		<-c.initDone

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := srv.Shutdown(ctx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want DeadlineExceeded", err)
		}
		if !tr.aborted.Load() {
			t.Fatal("Shutdown cancellation did not invoke Abort()")
		}
		if elapsed > time.Second {
			t.Fatalf("Shutdown blocked for %v instead of aborting promptly", elapsed)
		}
	})

	t.Run("accept_backoff_cancels_promptly_on_close", func(t *testing.T) {
		baseLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = baseLn.Close() }()
		ln := &tempErrListener{Listener: baseLn, firstErr: make(chan struct{})}
		srv := &Server{Handler: NewServeMux()}
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(ln) }()
		<-ln.firstErr
		// Wait briefly so exponential backoff grows past 5ms, then Close().
		time.Sleep(30 * time.Millisecond)
		start := time.Now()
		_ = srv.Close()
		select {
		case err := <-serveDone:
			if !errors.Is(err, ErrServerClosed) {
				t.Fatalf("Serve = %v, want ErrServerClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Serve stayed asleep in accept backoff after Close()")
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("Close took %v to interrupt accept backoff", elapsed)
		}
	})

	t.Run("retirement_timeout_cancels_RetireContextHandler", func(t *testing.T) {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		h := &ctxRetireHandler{Handler: NewServeMux(), ctxDone: make(chan error, 1)}
		srv := &Server{Handler: h, RetirementTimeout: 60 * time.Millisecond}
		c := srv.newConn(local)
		c.accepted = true

		start := time.Now()
		next := c.renew(SCTPAssociationRestart, &TransportRestartError{})
		elapsed := time.Since(start)
		if next != nil {
			t.Fatal("renew succeeded despite timed-out RetireContextHandler")
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("RetirementTimeout=60ms took %v", elapsed)
		}
		select {
		case err := <-h.ctxDone:
			if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
				t.Fatalf("RetireContextHandler ctx.Err() = %v, want deadline/cancel", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("RetireContextHandler context was not canceled on timeout")
		}
	})

	t.Run("shutdown_cancels_RetireContextHandler_immediately", func(t *testing.T) {
		for _, mode := range []string{"Shutdown", "Close"} {
			t.Run(mode, func(t *testing.T) {
				local, peer := net.Pipe()
				defer func() { _ = peer.Close() }()
				h := &ctxRetireHandler{Handler: NewServeMux(), ctxDone: make(chan error, 1)}
				srv := &Server{Handler: h, RetirementTimeout: 5 * time.Second}
				c := srv.newConn(local)
				c.accepted = true
				c.finishInit(true)
				srv.trackConn(c)
				defer srv.untrackConn(c)

				done := make(chan *conn, 1)
				go func() {
					next := c.renew(SCTPAssociationRestart, &TransportRestartError{})
					close(c.owner.done)
					done <- next
				}()
				time.Sleep(30 * time.Millisecond)

				start := time.Now()
				if mode == "Shutdown" {
					sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer scancel()
					if err := srv.Shutdown(sctx); err != nil {
						t.Fatalf("Shutdown returned error: %v", err)
					}
				} else {
					_ = srv.Close()
				}
				select {
				case err := <-h.ctxDone:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("RetireContextHandler ctx.Err() on %s = %v, want context.Canceled", mode, err)
					}
				case <-time.After(500 * time.Millisecond):
					t.Fatalf("%s did not cancel RetireContextHandler promptly", mode)
				}
				if next := <-done; next != nil {
					t.Fatalf("renew succeeded after %s", mode)
				}
				if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
					t.Fatalf("%s cancellation took %v (RetirementTimeout=5s)", mode, elapsed)
				}
			})
		}
	})
}

type panicMultistreamConn struct {
	MultistreamConn
	mu                      sync.Mutex
	writes                  []string
	panicNext               atomic.Bool
	panicked                atomic.Bool
	deadlineCallsAfterPanic atomic.Int32
}

func (c *panicMultistreamConn) SetDeadline(time.Time) error { return nil }
func (c *panicMultistreamConn) SetWriteDeadline(time.Time) error {
	if c.panicked.Load() {
		c.deadlineCallsAfterPanic.Add(1)
	}
	return nil
}
func (c *panicMultistreamConn) Write(b []byte) (int, error) {
	if c.panicNext.CompareAndSwap(true, false) {
		c.panicked.Store(true)
		panic("multistream transport boom")
	}
	c.mu.Lock()
	c.writes = append(c.writes, string(b))
	c.mu.Unlock()
	return len(b), nil
}
func (c *panicMultistreamConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *panicMultistreamConn) Close() error                              { return nil }
func (c *panicMultistreamConn) Abort() error                              { return nil }
func (c *panicMultistreamConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}
func (c *panicMultistreamConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3868}
}

type nativeDeadlineCheckConn struct {
	MultistreamConn
	mu       sync.Mutex
	deadline time.Time
	aborted  atomic.Bool
}

func (c *nativeDeadlineCheckConn) SetDeadline(t time.Time) error { return c.SetWriteDeadline(t) }
func (c *nativeDeadlineCheckConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *nativeDeadlineCheckConn) Write(b []byte) (int, error) {
	return c.WriteContext(context.Background(), b)
}
func (c *nativeDeadlineCheckConn) WriteStream(b []byte, s uint) (int, error) {
	return c.WriteStreamContext(context.Background(), b, s)
}
func (c *nativeDeadlineCheckConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	return c.WriteStreamContext(ctx, b, 0)
}
func (c *nativeDeadlineCheckConn) WriteStreamContext(ctx context.Context, b []byte, _ uint) (int, error) {
	c.mu.Lock()
	d := c.deadline
	c.mu.Unlock()
	if !d.IsZero() && !time.Now().Before(d) {
		return 0, os.ErrDeadlineExceeded
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (c *nativeDeadlineCheckConn) Close() error { return nil }
func (c *nativeDeadlineCheckConn) Abort() error { c.aborted.Store(true); return nil }
func (c *nativeDeadlineCheckConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3868}
}
func (c *nativeDeadlineCheckConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3868}
}

// TestNativeSCTPWriteDoesNotInheritExpiredDeadline verifies that a write using
// Server.WriteTimeout clears its internally installed socket deadline before
// releasing the gate so a later context-bounded write never sees a stale deadline.
func TestNativeSCTPWriteDoesNotInheritExpiredDeadline(t *testing.T) {
	tr := &nativeDeadlineCheckConn{}
	srv := &Server{WriteTimeout: 30 * time.Millisecond}
	c := srv.newConn(tr)

	if _, err := c.writer.Write([]byte("first")); err != nil {
		t.Fatalf("first Write failed: %v", err)
	}
	// Wait past the first write's 30ms WriteTimeout window.
	time.Sleep(50 * time.Millisecond)

	// Send second write with a shorter caller context deadline (15ms < 30ms).
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if _, err := c.writer.WriteContext(ctx, []byte("second")); err != nil {
		t.Fatalf("second WriteContext inherited expired deadline: %v", err)
	}
	if tr.aborted.Load() || c.writer.Closed() {
		t.Fatal("healthy association was aborted")
	}
}

// TestCallerCancelWithWriteTimeoutDoesNotAbortMultistream verifies that manual
// caller context cancellation while Server.WriteTimeout is configured must
// return context.Canceled and keep the association open.
func TestCallerCancelWithWriteTimeoutDoesNotAbortMultistream(t *testing.T) {
	tr := newStalledMultistreamConn(os.ErrDeadlineExceeded)
	srv := &Server{WriteTimeout: 5 * time.Second}
	c := srv.newConn(tr)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	_, err := c.writer.WriteContext(ctx, []byte("cancel-me"))
	var we *WriteError
	if !errors.As(err, &we) || we.Delivery != NotSent || !errors.Is(err, context.Canceled) {
		t.Fatalf("manual cancel err = %v, want NotSent context.Canceled", err)
	}
	if c.writer.Closed() {
		t.Fatal("manual caller cancellation aborted healthy multistream association")
	}
}

// TestOldGenerationDeferredSCTPAbortCannotAbortReplacement verifies that a
// deferred SCTP abort on a retired generation cannot abort its replacement.
func TestOldGenerationDeferredSCTPAbortCannotAbortReplacement(t *testing.T) {
	tr := &perMessageSCTPConn{err: syscall.EPIPE}
	old := (&Server{}).newConn(tr)
	guard, ok := transport.DeferWriteClose(old.writer)
	if !ok {
		t.Fatal("missing DeferWriteClose")
	}
	if _, err := old.writer.Write([]byte("fail-old")); err == nil {
		t.Fatal("expected EPIPE failure")
	}
	// Renew onto a new generation before releasing the old deferred guard.
	p := old.owner
	old.retirement.Store(uint32(SCTPAssociationRestart))
	old.closed.Store(true)
	next := p.newGeneration(old)
	p.mu.Lock()
	p.current = next
	p.mu.Unlock()

	guard.Release()
	if next.writer.Closed() || tr.closed.Load() {
		t.Fatal("releasing old generation's deferred SCTP failure aborted replacement generation")
	}
}

// TestShutdownWakesAnswerBlockedOnSemaphoreBeforeShutdown verifies that an
// answer blocked on a full handler semaphore wakes when Shutdown begins.
// an answer already blocked on a full c.sem when Shutdown begins is woken via
// drainCh, admitted under bounded drainSem, and completes Shutdown cleanly.
func TestShutdownWakesAnswerBlockedOnSemaphoreBeforeShutdown(t *testing.T) {
	handlerEntered := make(chan struct{})
	answerCh := make(chan *Message, 1)
	mux := NewServeMux()
	mux.HandleFunc("CER", func(c Conn, _ *Message) {
		if pr, ok := ConnAs[interface{ PendingRequests() *PendingRequests }](c); ok {
			_ = pr.PendingRequests()
		}
		if _, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteTo(c); err != nil {
			t.Errorf("send DWR: %v", err)
			return
		}
		close(handlerEntered)
		<-answerCh
	})
	mux.HandleFunc("DWA", func(_ Conn, m *Message) {
		answerCh <- m
	})

	srv := &Server{Handler: mux, MaxConcurrentHandlers: 1}
	addr, _ := shutdownTestServer(t, srv)

	gotDWR := make(chan *Message, 1)
	clientMux := NewServeMux()
	clientMux.HandleFunc("DWR", func(_ Conn, m *Message) { gotDWR <- m })
	cli, err := Dial(addr, clientMux, dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if _, err := NewRequest(CapabilitiesExchange, 0, dict.Default).WriteTo(cli); err != nil {
		t.Fatal(err)
	}
	<-handlerEntered
	dwr := <-gotDWR

	// Send the DWA BEFORE Shutdown starts so the server's reader decodes it
	// and blocks on c.sem (1/1 full!) prior to Shutdown setting c.draining.
	if _, err := dwr.Answer(Success).WriteTo(cli); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown deadlocked behind answer blocked on c.sem: %v", err)
	}
}

// TestSCTPDecodeLimitsAppliedThroughTLSAndPartialDeliveryAborts verifies that
// TLS-wrapped SCTP connections inherit DecodeLimits and partial-delivery aborts
// terminate the transport abortively.
func TestSCTPDecodeLimitsAppliedThroughTLSAndPartialDeliveryAborts(t *testing.T) {
	t.Run("tls_wrapping_sctp_inherits_stream_buffer_limits", func(t *testing.T) {
		msc := newRestartSCTPConn(nil)
		tlsWrapped := tls.Client(msc, &tls.Config{ServerName: "example.net", MinVersion: tls.VersionTLS13})
		srv := &Server{
			DecodeLimits: DecodeLimits{
				MaxBufferedStreamBytes: 4096,
				MaxBufferedStreams:     3,
			},
		}
		_ = srv.newConn(tlsWrapped)
		msc.streamBuffMu.Lock()
		gotBytes, gotStreams := msc.maxBufferedBytes, msc.maxBufferedStreams
		msc.streamBuffMu.Unlock()
		if gotBytes != 4096 || gotStreams != 3 {
			t.Fatalf("TLS-wrapped SCTPConn limits = (%d, %d), want (4096, 3)", gotBytes, gotStreams)
		}
	})

	t.Run("partial_delivery_abort_calls_transport_abort", func(t *testing.T) {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		tr := &abortObservingMultistreamConn{
			scriptedMultistreamRestartConn: scriptedMultistreamRestartConn{
				Conn: local,
				reads: []sctpRestartRead{
					{err: sctp.ErrMessageInterrupted},
				},
			},
		}
		srv := &Server{Handler: NewServeMux()}
		c := srv.newConn(tr)
		done := make(chan struct{})
		go func() { c.serve(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("serve did not exit on ErrMessageInterrupted")
		}
		if !tr.aborted.Load() {
			t.Fatal("ErrMessageInterrupted did not invoke abortive transport termination (Abort)")
		}
	})
}

type abortObservingMultistreamConn struct {
	scriptedMultistreamRestartConn
	aborted atomic.Bool
}

func (c *abortObservingMultistreamConn) Abort() error {
	c.aborted.Store(true)
	return c.Close()
}

func TestMessageAnswerInheritedStreamFallback(t *testing.T) {
	req := NewRequest(DeviceWatchdog, 0, dict.Default)
	req.stream = 7
	ans := req.Answer(Success)

	w := &boundedStreamConn{outStreams: 4}
	if _, err := ans.WriteTo(w); err != nil {
		t.Fatalf("WriteTo with inherited stream 7 on 4 outbound streams failed: %v", err)
	}
	if w.lastStream != 3 { // 7 % 4 == 3 (RFC 6733 §2.1.1)
		t.Fatalf("remapped answer stream = %d, want 3", w.lastStream)
	}

	// Explicit WriteToStream must NOT silently remap.
	if _, err := ans.WriteToStream(w, 7); err != nil {
		t.Fatalf("WriteToStream explicit failed: %v", err)
	}
	if w.lastStream != 7 {
		t.Fatalf("explicit WriteToStream stream = %d, want 7", w.lastStream)
	}
}

type boundedStreamConn struct {
	streamTestConn
	outStreams uint16
	lastStream uint
}

func (c *boundedStreamConn) OutboundStreams() uint16 { return c.outStreams }
func (c *boundedStreamConn) WriteStream(b []byte, stream uint) (int, error) {
	c.lastStream = stream
	return len(b), nil
}
func (c *boundedStreamConn) WriteStreamContext(_ context.Context, b []byte, stream uint) (int, error) {
	c.lastStream = stream
	return len(b), nil
}

// TestDeferWriteCloseHonorsPendingSCTPAbort verifies that when a managed
// protocol owner enters DeferWriteClose, a terminal SCTP write timeout sets
// writeAbortPending, and the owner calls Conn.Close() before releasing the
// guard, Close must immediately invoke Abort() instead of blocking in graceful
// Close().
func TestDeferWriteCloseHonorsPendingSCTPAbort(t *testing.T) {
	tr := &slowCloseAbortMultistreamConn{
		stalledMultistreamConn: newStalledMultistreamConn(os.ErrDeadlineExceeded),
		closeDelay:             2 * time.Second,
	}
	srv := &Server{
		WriteTimeout:           40 * time.Millisecond,
		SCTPWriteTimeoutPolicy: SCTPWriteTimeoutClose,
	}
	c := srv.newConn(tr)

	guard, ok := transport.DeferWriteClose(c.writer)
	if !ok {
		t.Fatal("DeferWriteClose unavailable on native writer")
	}
	_, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteTo(c.writer)
	if err == nil {
		t.Fatal("expected write timeout error")
	}
	if tr.aborted.Load() || tr.gracefulClosed.Load() {
		t.Fatal("transport closed/aborted while DeferWriteClose was still active")
	}

	start := time.Now()
	c.writer.Close()
	elapsed := time.Since(start)
	guard.Release()

	if !tr.aborted.Load() {
		t.Fatal("Conn.Close() inside DeferWriteClose did not honor pending SCTP abort")
	}
	if tr.gracefulClosed.Load() {
		t.Fatal("Conn.Close() performed graceful Close() before abort")
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("Conn.Close() blocked %v instead of aborting immediately", elapsed)
	}
}

type slowCloseAbortMultistreamConn struct {
	*stalledMultistreamConn
	closeDelay     time.Duration
	aborted        atomic.Bool
	gracefulClosed atomic.Bool
}

func (c *slowCloseAbortMultistreamConn) Close() error {
	c.gracefulClosed.Store(true)
	time.Sleep(c.closeDelay)
	return c.stalledMultistreamConn.Close()
}

func (c *slowCloseAbortMultistreamConn) Abort() error {
	c.aborted.Store(true)
	return c.stalledMultistreamConn.Close()
}

// TestSCTPOutboundStreamsAtomicEpochRejectsStaleStatus verifies that a slow
// Status() query from an earlier epoch cannot overwrite a stream count
// published by a concurrent SCTP restart/reset.
func TestSCTPOutboundStreamsAtomicEpochRejectsStaleStatus(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	msc := newRestartSCTPConn(nil)
	msc.statusFn = func() (*sctp.Status, error) {
		close(entered)
		<-release
		return &sctp.Status{OutStreams: 16}, nil
	}

	gotCh := make(chan uint16, 1)
	go func() {
		gotCh <- msc.OutboundStreams()
	}()
	<-entered

	// Simulate an SCTP restart publishing 4 outbound streams in a newer epoch.
	msc.streamBuffMu.Lock()
	msc.pendingRestart = &TransportRestartError{AssociationID: 1, InboundStreams: 4, OutboundStreams: 4}
	msc.advanceOutboundStreams(4)
	msc.streamBuffMu.Unlock()

	close(release)
	got := <-gotCh
	if got != 4 {
		t.Fatalf("concurrent OutboundStreams() returned %d, want 4", got)
	}
	if cached := msc.OutboundStreams(); cached != 4 {
		t.Fatalf("cached OutboundStreams() after stale Status() = %d, want 4", cached)
	}
}

// TestFallbackMultistreamCallerDeadlineDoesNotAbort verifies fallback
// MultistreamConn caller-deadline ownership and fatal ETIMEDOUT classification:
//  1. When a fallback MultistreamConn hits a caller's shorter ctx deadline via
//     the socket deadline BEFORE context.AfterFunc runs (ctx.Err() still nil,
//     Done() still open), the write fails with context.DeadlineExceeded and
//     keeps the healthy association open.
//  2. When a multistream write returns a fatal association error that also
//     implements Timeout() (such as wrapped syscall.ETIMEDOUT) concurrently with
//     caller deadline expiry, the association IS aborted and fenced.
func TestFallbackMultistreamCallerDeadlineDoesNotAbort(t *testing.T) {
	t.Run("socket_deadline_before_AfterFunc_keeps_association_open", func(t *testing.T) {
		tr := &deadlineOnlyMultistreamConn{
			stalledMultistreamConn: newStalledMultistreamConn(os.ErrDeadlineExceeded),
			returnErr:              os.ErrDeadlineExceeded,
		}
		srv := &Server{
			WriteTimeout:           5 * time.Second,
			SCTPWriteTimeoutPolicy: SCTPWriteTimeoutClose,
		}
		c := srv.newConn(tr)
		defer c.writer.Close()

		// Use a custom context with a short deadline whose Done() channel NEVER
		// closes, deterministically guaranteeing socket deadline fires while
		// context.AfterFunc has never executed and ctx.Err() == nil.
		ctx := &unclosingDeadlineContext{
			Context:  context.Background(),
			deadline: time.Now().Add(25 * time.Millisecond),
		}

		_, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteToContext(ctx, c.writer)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller deadline err = %v, want context.DeadlineExceeded", err)
		}
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != NotSent {
			t.Fatalf("caller deadline WriteError = %#v, want Delivery=NotSent", we)
		}
		if c.writer.Closed() {
			t.Fatal("caller deadline expiry aborted healthy fallback multistream association")
		}
	})

	t.Run("fatal_ETIMEDOUT_concurrent_with_caller_deadline_aborts_association", func(t *testing.T) {
		tr := &deadlineOnlyMultistreamConn{
			stalledMultistreamConn: newStalledMultistreamConn(os.ErrDeadlineExceeded),
			returnErr:              &net.OpError{Op: "write", Net: "sctp", Err: syscall.ETIMEDOUT},
		}
		srv := &Server{
			WriteTimeout:           5 * time.Second,
			SCTPWriteTimeoutPolicy: SCTPWriteTimeoutKeep,
		}
		c := srv.newConn(tr)
		defer c.writer.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()

		_, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteToContext(ctx, c.writer)
		if !errors.Is(err, syscall.ETIMEDOUT) {
			t.Fatalf("fatal ETIMEDOUT err = %v, want syscall.ETIMEDOUT (not masked as DeadlineExceeded)", err)
		}
		if !c.writer.Closed() {
			t.Fatal("fatal syscall.ETIMEDOUT concurrent with caller expiry did not abort/close association")
		}
	})
}

type unclosingDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c *unclosingDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (*unclosingDeadlineContext) Done() <-chan struct{}         { return nil }
func (*unclosingDeadlineContext) Err() error                    { return nil }

type deadlineOnlyMultistreamConn struct {
	*stalledMultistreamConn
	returnErr error
}

func (c *deadlineOnlyMultistreamConn) Write(b []byte) (int, error) {
	return c.WriteStream(b, 0)
}

func (c *deadlineOnlyMultistreamConn) WriteStream(_ []byte, _ uint) (int, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	if !dl.IsZero() {
		wait := time.Until(dl)
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-c.closedCh:
				return 0, net.ErrClosed
			}
		}
		return 0, c.returnErr
	}
	<-c.closedCh
	return 0, net.ErrClosed
}

// TestDeadlineInterruptAndClearFailuresAreTerminal verifies terminal handling on both
// byte-stream and multistream paths (cancel deadline failure, post-write
// clear failure with Delivery=Sent, and post-error clear failure with Delivery=NotSent).
func TestDeadlineInterruptAndClearFailuresAreTerminal(t *testing.T) {
	t.Run("bytestream_failed_cancel_deadline_aborts_blocked_write", func(t *testing.T) {
		tr := &failCancelOrClearConn{
			closed:         make(chan struct{}),
			failNonZeroDL:  true,
			blockOnWriteCh: make(chan struct{}),
		}
		srv := &Server{}
		c := srv.newConn(tr)
		ctx, cancel := context.WithCancel(context.Background())

		errCh := make(chan error, 1)
		go func() {
			_, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteToContext(ctx, c.writer)
			errCh <- err
		}()
		<-tr.blockOnWriteCh
		cancel()

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("expected error after failed cancel deadline abort")
			}
		case <-time.After(time.Second):
			t.Fatal("blocked byte-stream write hung after SetWriteDeadline(time.Now()) failed on ctx cancel")
		}
		if !c.writer.Closed() {
			t.Fatal("byte-stream connection was not closed/aborted after failed cancel deadline")
		}
	})

	t.Run("bytestream_failed_deadline_clear_preserves_Sent_and_fences", func(t *testing.T) {
		tr := &failCancelOrClearConn{
			closed:      make(chan struct{}),
			failClearDL: true,
		}
		srv := &Server{WriteTimeout: 50 * time.Millisecond}
		c := srv.newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		n, err := req.WriteTo(c.writer)
		if n == 0 || err == nil {
			t.Fatalf("WriteTo = (%d, %v), want n>0 and clear error", n, err)
		}
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != Sent || we.Stage != WriteTransport {
			t.Fatalf("WriteError = %#v, want Stage=WriteTransport Delivery=Sent", we)
		}
		if !reqs.MatchAnswer(req.Answer(Success), false) {
			t.Fatal("delivered request with Delivery=Sent was erroneously rolled back from PendingRequests")
		}
		if !c.writer.Closed() {
			t.Fatal("byte-stream connection stayed open after SetWriteDeadline(time.Time{}) failed")
		}
	})

	t.Run("multistream_failed_cancel_deadline_aborts_blocked_write", func(t *testing.T) {
		tr := &failCancelOrClearMultistreamConn{
			failCancelOrClearConn: failCancelOrClearConn{
				closed:         make(chan struct{}),
				failNonZeroDL:  true,
				blockOnWriteCh: make(chan struct{}),
			},
		}
		srv := &Server{}
		c := srv.newConn(tr)
		ctx, cancel := context.WithCancel(context.Background())

		errCh := make(chan error, 1)
		go func() {
			_, err := NewRequest(DeviceWatchdog, 0, dict.Default).WriteToContext(ctx, c.writer)
			errCh <- err
		}()
		<-tr.blockOnWriteCh
		cancel()

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("expected error after failed multistream cancel deadline abort")
			}
		case <-time.After(time.Second):
			t.Fatal("blocked multistream write hung after SetWriteDeadline(time.Now()) failed on ctx cancel")
		}
		if !c.writer.Closed() {
			t.Fatal("multistream connection was not aborted after failed cancel deadline")
		}
	})

	t.Run("multistream_failed_deadline_clear_preserves_Sent_and_aborts", func(t *testing.T) {
		tr := &failCancelOrClearMultistreamConn{
			failCancelOrClearConn: failCancelOrClearConn{
				closed:      make(chan struct{}),
				failClearDL: true,
			},
		}
		srv := &Server{WriteTimeout: 50 * time.Millisecond}
		c := srv.newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		n, err := req.WriteTo(c.writer)
		if n == 0 || err == nil {
			t.Fatalf("multistream WriteTo = (%d, %v), want n>0 and clear error", n, err)
		}
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != Sent || we.Stage != WriteTransport {
			t.Fatalf("multistream WriteError = %#v, want Stage=WriteTransport Delivery=Sent", we)
		}
		if !reqs.MatchAnswer(req.Answer(Success), false) {
			t.Fatal("multistream delivered request with Delivery=Sent was erroneously rolled back")
		}
		if !c.writer.Closed() {
			t.Fatal("multistream connection stayed open after SetWriteDeadline(time.Time{}) failed")
		}
	})

	t.Run("multistream_failed_deadline_clear_after_NotSent_preserves_NotSent_and_aborts", func(t *testing.T) {
		tr := &failCancelOrClearMultistreamConn{
			failCancelOrClearConn: failCancelOrClearConn{
				closed:      make(chan struct{}),
				failClearDL: true,
			},
			writeErr: syscall.EMSGSIZE,
		}
		srv := &Server{WriteTimeout: 50 * time.Millisecond}
		c := srv.newConn(tr)
		reqs := c.writer.PendingRequests()

		req := NewRequest(DeviceWatchdog, 0, dict.Default)
		n, err := req.WriteTo(c.writer)
		if n != 0 || !errors.Is(err, syscall.EMSGSIZE) {
			t.Fatalf("multistream WriteTo = (%d, %v), want (0, EMSGSIZE+clearErr)", n, err)
		}
		var we *WriteError
		if !errors.As(err, &we) || we.Delivery != NotSent || we.Stage != WriteTransport {
			t.Fatalf("multistream WriteError = %#v, want Stage=WriteTransport Delivery=NotSent", we)
		}
		if reqs.MatchAnswer(req.Answer(Success), false) {
			t.Fatal("unsent request with Delivery=NotSent remained in PendingRequests")
		}
		if !c.writer.Closed() {
			t.Fatal("multistream connection stayed open after SetWriteDeadline(time.Time{}) failed on EMSGSIZE")
		}
	})
}

type failCancelOrClearMultistreamConn struct {
	failCancelOrClearConn
	writeErr error
}

func (c *failCancelOrClearMultistreamConn) ReadAny([]byte) (int, uint, error) {
	<-c.closed
	return 0, 0, io.EOF
}
func (c *failCancelOrClearMultistreamConn) ReadStream([]byte, uint) (int, error) {
	<-c.closed
	return 0, io.EOF
}
func (c *failCancelOrClearMultistreamConn) ReadAtLeast([]byte, int, uint) (int, uint, error) {
	<-c.closed
	return 0, 0, io.EOF
}
func (*failCancelOrClearMultistreamConn) CurrentStream() uint        { return InvalidStreamID }
func (*failCancelOrClearMultistreamConn) ResetCurrentStream()        {}
func (*failCancelOrClearMultistreamConn) SetCurrentStream(uint) uint { return InvalidStreamID }
func (c *failCancelOrClearMultistreamConn) Write(b []byte) (int, error) {
	return c.WriteStream(b, 0)
}
func (c *failCancelOrClearMultistreamConn) WriteStream(b []byte, _ uint) (int, error) {
	if c.blockOnWriteCh != nil {
		c.enteredOnce.Do(func() { close(c.blockOnWriteCh) })
		<-c.closed
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(b), nil
}
func (*failCancelOrClearMultistreamConn) CurrentWriterStream() uint                  { return InvalidStreamID }
func (*failCancelOrClearMultistreamConn) ResetWriterStream()                         {}
func (*failCancelOrClearMultistreamConn) SetWriterStream(uint) uint                  { return InvalidStreamID }
func (*failCancelOrClearMultistreamConn) SetErrorHandler(MutistreamConnErrorHandler) {}

type failCancelOrClearConn struct {
	net.Conn
	closed         chan struct{}
	once           sync.Once
	failNonZeroDL  bool
	failClearDL    bool
	blockOnWriteCh chan struct{}
	enteredOnce    sync.Once
}

func (c *failCancelOrClearConn) Read([]byte) (int, error) { <-c.closed; return 0, io.EOF }
func (c *failCancelOrClearConn) Write(b []byte) (int, error) {
	if c.blockOnWriteCh != nil {
		c.enteredOnce.Do(func() { close(c.blockOnWriteCh) })
		<-c.closed
		return 0, net.ErrClosed
	}
	return len(b), nil
}
func (c *failCancelOrClearConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *failCancelOrClearConn) Abort() error { return c.Close() }
func (*failCancelOrClearConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (*failCancelOrClearConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
}
func (*failCancelOrClearConn) SetDeadline(time.Time) error     { return nil }
func (*failCancelOrClearConn) SetReadDeadline(time.Time) error { return nil }
func (c *failCancelOrClearConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() && c.failClearDL {
		return errors.New("clear deadline failed")
	}
	if !t.IsZero() && c.failNonZeroDL {
		return errors.New("set deadline failed")
	}
	return nil
}

// TestShutdownDrainAdmitsValidRetryAfterRejectedInvalidAnswer verifies Shutdown
// drain handling across single-slot BeginDispatch ordering + three-answer T=1/T=0/T=1
// sequences and two-slot cross-key dependency without reader deadlock.
func TestShutdownDrainAdmitsValidRetryAfterRejectedInvalidAnswer(t *testing.T) {
	t.Run("single_slot_BeginDispatch_and_three_answer_sequence", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		reqsStarted := make(chan struct{})
		validAGot := make(chan struct{})
		validBGot := make(chan struct{})
		var reqAHop, reqBHop atomic.Uint32

		mux := NewServeMux()
		mux.HandleFunc("CER", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			_ = c.(*response).PendingRequests()
			reqA := NewRequest(258, 0, dict.Default)
			reqB := NewRequest(258, 0, dict.Default)
			reqAHop.Store(reqA.Header.HopByHopID)
			reqBHop.Store(reqB.Header.HopByHopID)
			if _, err := reqA.WriteTo(c); err != nil {
				release()
				return
			}
			if _, err := reqB.WriteTo(c); err != nil {
				release()
				return
			}
			// Release BeginDispatch before waiting on later messages (matching sm/peer).
			release()
			close(reqsStarted)
			<-validAGot
			<-validBGot
		})
		mux.HandleFunc("RAA", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			defer release()
			if m.Header.CommandFlags&RetransmittedFlag != 0 {
				return // Reject T=1 answer per RFC 6733 §3 without consuming PendingRequests.
			}
			if m.Header.HopByHopID == reqAHop.Load() && c.(*response).PendingRequests().MatchAnswer(m, true) {
				close(validAGot)
			}
			if m.Header.HopByHopID == reqBHop.Load() && c.(*response).PendingRequests().MatchAnswer(m, true) {
				close(validBGot)
			}
		})
		srv := &Server{Handler: mux, MaxConcurrentHandlers: 1}
		go func() { _ = srv.Serve(ln) }()

		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()

		if _, err := NewRequest(CapabilitiesExchange, 0, dict.Default).WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		<-reqsStarted
		outA, err := ReadMessage(cli, dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		outB, err := ReadMessage(cli, dict.Default)
		if err != nil {
			t.Fatal(err)
		}

		shutdownDone := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			shutdownDone <- srv.Shutdown(ctx)
		}()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			srv.mu.Lock()
			closed := srv.closed
			srv.mu.Unlock()
			if closed {
				break
			}
			time.Sleep(time.Millisecond)
		}

		// Three-answer sequence for A (T=1, T=0, T=1) followed by B under a
		// single drain slot with BeginDispatch(): trailing T=1 must NEVER
		// displace valid T=0, and BeginDispatch() must never circularly block.
		badA1 := outA.Answer(Success)
		badA1.Header.CommandFlags |= RetransmittedFlag
		goodA := outA.Answer(Success)
		badA2 := outA.Answer(Success)
		badA2.Header.CommandFlags |= RetransmittedFlag
		goodB := outB.Answer(Success)
		for _, msg := range []*Message{badA1, goodA, badA2, goodB} {
			if _, err := msg.WriteTo(cli); err != nil {
				t.Fatal(err)
			}
		}

		select {
		case err := <-shutdownDone:
			if err != nil {
				t.Fatalf("Shutdown failed on single-slot BeginDispatch + T=1/T=0/T=1 sequence: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Shutdown deadlocked or lost valid T=0 answer in single-slot BeginDispatch test")
		}
	})

	t.Run("two_slot_invalid_A_waits_for_B_with_interleaved_valid_A", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		reqsStarted := make(chan struct{})
		validAGot := make(chan struct{})
		validBGot := make(chan struct{})
		invalidAEntered := make(chan struct{})
		var reqAHop, reqBHop atomic.Uint32

		mux := NewServeMux()
		mux.HandleFunc("CER", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			_ = c.(*response).PendingRequests()
			reqA := NewRequest(258, 0, dict.Default)
			reqB := NewRequest(258, 0, dict.Default)
			reqAHop.Store(reqA.Header.HopByHopID)
			reqBHop.Store(reqB.Header.HopByHopID)
			if _, err := reqA.WriteTo(c); err != nil {
				release()
				return
			}
			if _, err := reqB.WriteTo(c); err != nil {
				release()
				return
			}
			release()
			close(reqsStarted)
			<-validAGot
			<-validBGot
		})
		mux.HandleFunc("RAA", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			if m.Header.HopByHopID == reqBHop.Load() {
				if c.(*response).PendingRequests().MatchAnswer(m, true) {
					close(validBGot)
				}
				release()
				return
			}
			if m.Header.HopByHopID == reqAHop.Load() {
				if m.Header.CommandFlags&RetransmittedFlag != 0 {
					release()
					close(invalidAEntered)
					<-validBGot
					return
				}
				if c.(*response).PendingRequests().MatchAnswer(m, true) {
					close(validAGot)
				}
			}
			release()
		})
		srv := &Server{Handler: mux, MaxConcurrentHandlers: 2}
		go func() { _ = srv.Serve(ln) }()

		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()

		if _, err := NewRequest(CapabilitiesExchange, 0, dict.Default).WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		<-reqsStarted
		outA, err := ReadMessage(cli, dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		outB, err := ReadMessage(cli, dict.Default)
		if err != nil {
			t.Fatal(err)
		}

		shutdownDone := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			shutdownDone <- srv.Shutdown(ctx)
		}()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			srv.mu.Lock()
			closed := srv.closed
			srv.mu.Unlock()
			if closed {
				break
			}
			time.Sleep(time.Millisecond)
		}

		badA := outA.Answer(Success)
		badA.Header.CommandFlags |= RetransmittedFlag
		if _, err := badA.WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		select {
		case <-invalidAEntered:
		case <-time.After(time.Second):
			t.Fatal("invalid answer A was not dispatched during drain")
		}

		goodA := outA.Answer(Success)
		if _, err := goodA.WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		goodB := outB.Answer(Success)
		if _, err := goodB.WriteTo(cli); err != nil {
			t.Fatal(err)
		}

		select {
		case err := <-shutdownDone:
			if err != nil {
				t.Fatalf("Shutdown failed with overlapping A replacement + unrelated B: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Shutdown deadlocked on overlapping drain answers for keys A and B")
		}
	})

	t.Run("drain_semaphore_exhaustion_aborts_cleanly_on_ctx_expiry", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()

		reqsStarted := make(chan struct{})
		stalledDrainEntered := make(chan struct{})
		releaseAll := make(chan struct{})
		defer close(releaseAll)

		mux := NewServeMux()
		mux.HandleFunc("CER", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			_ = c.(*response).PendingRequests()
			reqA := NewRequest(258, 0, dict.Default)
			if _, err := reqA.WriteTo(c); err != nil {
				release()
				return
			}
			release()
			close(reqsStarted)
			<-releaseAll
		})
		mux.HandleFunc("RAA", func(c Conn, m *Message) {
			release := m.BeginDispatch()
			release()
			select {
			case <-stalledDrainEntered:
			default:
				close(stalledDrainEntered)
			}
			<-releaseAll
		})
		srv := &Server{Handler: mux, MaxConcurrentHandlers: 1}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = srv.Serve(ln)
		}()

		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()

		if _, err := NewRequest(CapabilitiesExchange, 0, dict.Default).WriteTo(cli); err != nil {
			t.Fatal(err)
		}
		<-reqsStarted
		outA, err := ReadMessage(cli, dict.Default)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		shutdownDone := make(chan error, 1)
		go func() { shutdownDone <- srv.Shutdown(ctx) }()

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			srv.mu.Lock()
			closed := srv.closed
			srv.mu.Unlock()
			if closed {
				break
			}
			time.Sleep(time.Millisecond)
		}

		// Exhaust the sole drain slot with the first answer, then send a second
		// matching answer so the reader parks on c.drainSem until ctx expiry
		// closes c.writeClosed and aborts cleanly.
		for range 2 {
			if _, err := outA.Answer(Success).WriteTo(cli); err != nil {
				t.Fatal(err)
			}
		}
		<-stalledDrainEntered

		select {
		case err := <-shutdownDone:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Shutdown err = %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Shutdown did not return on ctx expiry when drainSem was exhausted")
		}
	})
}

// TestHandshakeTLSContextAbortPrecedenceAndErrorPreservation verifies abort
// precedence and TLS negotiation error preservation during handshake cleanup:
//  1. If ctx cancels and AfterFunc aborts the underlying SCTP transport right as
//     HandshakeContext returns nil, handshakeTLSContextWith MUST NOT return
//     success on the already-aborted connection.
//  2. If HandshakeContext returns a genuine TLS negotiation/verification error
//     without abort interruption and ctx expires right afterward, the original
//     TLS error is preserved (exercised both deterministically and via real DialTLSContext).
func TestHandshakeTLSContextAbortPrecedenceAndErrorPreservation(t *testing.T) {
	t.Run("abort_precedence_over_concurrent_handshake_success", func(t *testing.T) {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		abortedCh := make(chan struct{})
		raw := &hookAbortNetConn{
			Conn: local,
			onAbort: func() error {
				close(abortedCh)
				return local.Close()
			},
		}
		ctx, cancel := context.WithCancel(context.Background())

		err, canceled := handshakeTLSContextWith(ctx, raw, func(context.Context) error {
			// Cancel ctx and wait for the outer AfterFunc abort to execute
			// BEFORE returning nil (simulating ctx expiry between handshake
			// completion and stop()).
			cancel()
			<-abortedCh
			return nil
		})
		if !canceled || !errors.Is(err, context.Canceled) {
			t.Fatalf("handshakeTLSContextWith after concurrent abort = (%v, %v), want (context.Canceled, true)", err, canceled)
		}
	})

	t.Run("genuine_tls_error_preserved_even_if_ctx_expires_before_cleanup", func(t *testing.T) {
		srvCert := newSelfSignedCert(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS13})
			_ = tc.Handshake()
		}()

		// Real DialTLSContext path: untrusted self-signed cert fails verification
		// promptly; DialTLSContext must surface the x509 error (not DeadlineExceeded).
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cliSrv := &Server{
			Network:   "tcp",
			Addr:      ln.Addr().String(),
			TLSConfig: &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13},
		}
		_, err = cliSrv.DialTLSContext(ctx, "", "")
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialTLSContext err = %v, want x509 verification error", err)
		}
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("DialTLSContext err = %T (%v), want x509.UnknownAuthorityError", err, err)
		}

		// Deterministic race 1: handshake returns genuine x509 error while
		// AfterFunc abort fires concurrently BEFORE stop() executes!
		abortedErrCh := make(chan struct{})
		local2, peer2 := net.Pipe()
		defer func() { _ = peer2.Close() }()
		raw2 := &hookAbortNetConn{
			Conn: local2,
			onAbort: func() error {
				close(abortedErrCh)
				return local2.Close()
			},
		}
		rctx2, rcancel2 := context.WithCancel(context.Background())
		wantErr := x509.UnknownAuthorityError{}
		err, canceled := handshakeTLSContextWith(rctx2, raw2, func(context.Context) error {
			rcancel2()
			<-abortedErrCh
			return wantErr
		})
		if canceled {
			t.Fatal("genuine x509 error with concurrent abort was misclassified as canceled")
		}
		if !errors.Is(err, wantErr) || errors.Is(err, context.Canceled) {
			t.Fatalf("handshakeTLSContextWith concurrent abort + x509 err = %v, want %v", err, wantErr)
		}

		// Deterministic race 2: handshake returns genuine x509 error without abort
		// interruption, then ctx is canceled before dialTLSContext classifies it.
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		raw := &slowCloseAbortNetConn{Conn: local, closeDelay: 2 * time.Second}
		rctx, rcancel := context.WithCancel(context.Background())
		err, canceled = handshakeTLSContextWith(rctx, raw, func(context.Context) error {
			return wantErr
		})
		rcancel() // expires AFTER handshake returned and stop() succeeded
		if canceled {
			t.Fatal("genuine TLS error was misclassified as canceled")
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("handshakeTLSContextWith err = %v, want %v", err, wantErr)
		}
		retErr := err
		if canceled || isTimeoutError(err) {
			retErr = dialContextError(rctx, err)
		}
		_ = abortUnderlying(raw)
		if !errors.Is(retErr, wantErr) || errors.Is(retErr, context.Canceled) {
			t.Fatalf("classified error = %v, want %v", retErr, wantErr)
		}
		if !raw.aborted.Load() || raw.gracefulClosed.Load() {
			t.Fatalf("cleanup aborted=%v gracefulClosed=%v, want true/false", raw.aborted.Load(), raw.gracefulClosed.Load())
		}
	})
}

type hookAbortNetConn struct {
	net.Conn
	onAbort func() error
}

func (c *hookAbortNetConn) Abort() error { return c.onAbort() }

type slowCloseAbortNetConn struct {
	net.Conn
	closeDelay     time.Duration
	aborted        atomic.Bool
	gracefulClosed atomic.Bool
}

func (c *slowCloseAbortNetConn) Close() error {
	c.gracefulClosed.Store(true)
	time.Sleep(c.closeDelay)
	return c.Conn.Close()
}

func (c *slowCloseAbortNetConn) Abort() error {
	c.aborted.Store(true)
	return c.Conn.Close()
}

// TestServerCloseAbortsHandshakingConnsConcurrently verifies that Server.Close
// aborts multiple handshaking connections concurrently (proven via a barrier
// requiring all workers to enter Abort simultaneously) and aggregates every
// non-net.ErrClosed abort error.
func TestServerCloseAbortsHandshakingConnsConcurrently(t *testing.T) {
	srv := &Server{Handler: NewServeMux()}
	const count = 4
	var entered atomic.Int32
	allEntered := make(chan struct{})
	sentinels := make([]error, count)
	for i := range count {
		local, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		sentinel := errors.New("abort-err-" + string(rune('a'+i)))
		sentinels[i] = sentinel
		tr := &hookAbortNetConn{
			Conn: local,
			onAbort: func() error {
				if entered.Add(1) == count {
					close(allEntered)
				}
				select {
				case <-allEntered:
				case <-time.After(time.Second):
					return errors.New("abort ran serially instead of concurrently")
				}
				_ = local.Close()
				return sentinel
			},
		}
		c := srv.newConn(tr)
		c.handshakeDone = make(chan struct{})
		srv.trackConn(c)
	}

	err := srv.Close()
	for i, want := range sentinels {
		if !errors.Is(err, want) {
			t.Fatalf("Server.Close() error %v missing sentinel %d (%v)", err, i, want)
		}
	}
}

// Compile-time check that *WriteError satisfies net.Error.
var _ net.Error = (*WriteError)(nil)

// Compile-time check that *SCTPConn satisfies MultistreamContextWriter.
var _ MultistreamContextWriter = (*SCTPConn)(nil)

// Compile-time check for unused bytes import guard.
var _ = bytes.Equal
