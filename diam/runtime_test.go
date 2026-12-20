package diam

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/resource"
)

func testRuntime(t *testing.T, l ServerLimits, d Timeouts) *Runtime {
	t.Helper()
	r, err := NewRuntime(l, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}
func waitRuntime(t *testing.T, r *Runtime, ok func(RuntimeStats) bool) {
	t.Helper()
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		if ok(r.Stats()) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("unexpected runtime stats %+v", r.Stats())
}
func runtimeIdle(s RuntimeStats) bool {
	s.Rejections = nil
	return reflect.DeepEqual(s, RuntimeStats{})
}
func TestRuntimeDefaults(t *testing.T) {
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	if r.limits != DefaultServerLimits() || r.timeouts != DefaultTimeouts() {
		t.Fatal("defaults")
	}
	for _, input := range []any{ServerLimits{}, Timeouts{}} {
		for i := 0; i < reflect.TypeOf(input).NumField(); i++ {
			var l ServerLimits
			var d Timeouts
			v := reflect.ValueOf(&l).Elem()
			if _, ok := input.(Timeouts); ok {
				v = reflect.ValueOf(&d).Elem()
			}
			f := v.Field(i)
			if f.Kind() == reflect.Uint8 {
				f.SetUint(2)
			} else {
				f.SetInt(-1)
			}
			if _, err := NewRuntime(l, d); !errors.Is(err, ErrInvalidLimits) {
				t.Fatalf("accepted %v %v", l, d)
			}
		}
	}
}

type runtimeListener struct {
	sockets chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (l *runtimeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.sockets:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *runtimeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *runtimeListener) Addr() net.Addr { return &net.TCPAddr{} }
func TestRuntimeFlood(t *testing.T) {
	for _, policy := range []SaturationPolicy{RejectImmediately, Backpressure} {
		r := testRuntime(t, ServerLimits{MaxConnections: 1, SaturationPolicy: policy}, Timeouts{})
		s := &Server{Runtime: r}
		l := &runtimeListener{make(chan net.Conn, 30), make(chan struct{}), sync.Once{}}
		done := make(chan error, 1)
		go func() { done <- s.Serve(l) }()
		var peers []net.Conn
		for range 30 {
			a, b := net.Pipe()
			peers = append(peers, b)
			l.sockets <- a
		}
		waitRuntime(t, r, func(s RuntimeStats) bool {
			return s.ActiveConnections == 1 && (policy == Backpressure || s.Rejections[resource.Connections] == 29)
		})
		if policy == Backpressure {
			for i, c := range peers {
				waitRuntime(t, r, func(s RuntimeStats) bool { return len(l.sockets) <= max(0, len(peers)-i-2) && s.ActiveConnections == 1 })
				_ = c.Close()
			}
		} else {
			for _, c := range peers {
				_ = c.Close()
			}
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrServerClosed) {
			t.Fatal(err)
		}
		waitRuntime(t, r, runtimeIdle)
	}
}
func TestRuntimeHandshakeDeadline(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxConcurrentHandshakes: 1}, Timeouts{Handshake: 50 * time.Millisecond})
	held, err := r.controller.Acquire(t.Context(), nil, resource.Handshakes, 1, resource.Policy)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := &Server{Runtime: r}
	_, err = s.NewConn(tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13}))
	if !errors.Is(err, context.DeadlineExceeded) || r.Stats().ActiveHandshakes != 1 {
		t.Fatal(err, r.Stats())
	}
	held.Release()
	waitRuntime(t, r, runtimeIdle)
}
func TestRuntimeDispatch(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxTotalHandlers: 1, MaxTotalQueuedHandlers: 1, MaxQueuedBytes: HeaderLength}, Timeouts{})
	release := make(chan struct{})
	s := &Server{Runtime: r, Handler: HandlerFunc(func(Conn, *Message) { <-release; panic("test handler") })}
	m := NewRequest(DeviceWatchdog, 0, nil)
	data, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	var peers []net.Conn
	for range 2 {
		a, b := net.Pipe()
		peers = append(peers, b)
		if _, err := s.NewConn(a); err != nil {
			t.Fatal(err)
		}
		if _, err = b.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	waitRuntime(t, r, func(s RuntimeStats) bool {
		return s.ActiveHandlers == 1 && s.QueuedHandlers == 1 && s.QueuedBytes == HeaderLength
	})
	close(release)
	for _, p := range peers {
		_ = p.Close()
	}
	waitRuntime(t, r, runtimeIdle)
}
func TestRuntimeBufferAbort(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxBufferedBytes: 40, SaturationPolicy: RejectImmediately}, Timeouts{})
	s := &Server{Runtime: r}
	for _, n := range []byte{40, 44} {
		a, b := net.Pipe()
		c, err := s.NewConn(a)
		if err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, HeaderLength)
		frame[0], frame[3], frame[6], frame[7] = 1, n, 1, 24
		if _, err = b.Write(frame); err != nil {
			t.Fatal(err)
		}
		if n == 40 {
			waitRuntime(t, r, func(s RuntimeStats) bool { return s.BufferedBytes == 40 })
			c.Close()
		} else {
			waitRuntime(t, r, func(s RuntimeStats) bool { return s.Rejections[resource.Buffered] == 1 })
		}
		_ = b.Close()
		waitRuntime(t, r, runtimeIdle)
	}
}

func TestRuntimePendingAndWaiters(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxWriteWaiters: 1, MaxPendingRequests: 1, SaturationPolicy: RejectImmediately}, Timeouts{})
	srv := &Server{Runtime: r}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c, err := srv.NewConn(a)
	if err != nil {
		t.Fatal(err)
	}
	w := c.(*response)
	tracker := w.PendingRequests()
	msg := NewMessage(272, RequestFlag, 4, 1, 1, nil)
	data, err := msg.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ticket, e := w.lockWriteRequestContext(t.Context(), time.Time{}, false, data)
		if e != nil {
			t.Fatal(e)
		}
		ticket.finish(Sent)
		w.unlockWrite()
		if r.Stats().PendingRequests != 1 {
			t.Fatal(r.Stats())
		}
	}
	other, err := NewMessage(272, RequestFlag, 4, 2, 2, nil).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.lockWriteRequestContext(t.Context(), time.Time{}, false, other); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	msg.Header.CommandFlags = 0
	if !tracker.MatchAnswer(msg, true) || r.Stats().PendingRequests != 0 {
		t.Fatal(r.Stats())
	}
	if err = w.lockWrite(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.lockWrite() }()
	waitRuntime(t, r, func(s RuntimeStats) bool { return s.WriteWaiters == 1 })
	if err = w.lockWrite(); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	c.Close()
	w.unlockWrite()
	if err = <-done; err == nil {
		t.Fatal("waiter survived close")
	}
	waitRuntime(t, r, runtimeIdle)
}

func TestRuntimeUnauthenticatedAndShutdown(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxUnauthenticated: 1, SaturationPolicy: RejectImmediately}, Timeouts{Capabilities: 100 * time.Millisecond})
	s := &Server{Runtime: r}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c, err := s.NewConn(a)
	if err != nil {
		t.Fatal(err)
	}
	x, y := net.Pipe()
	defer func(c net.Conn) { _ = c.Close() }(y)
	if _, err = s.NewConn(x); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	MarkAuthenticated(c)
	if r.Stats().Unauthenticated != 0 {
		t.Fatal(r.Stats())
	}
	x, y = net.Pipe()
	defer func() { _ = y.Close() }()
	if _, err = s.NewConn(x); err != nil {
		t.Fatal(err)
	}
	waitRuntime(t, r, func(s RuntimeStats) bool { return s.ActiveConnections == 1 && s.Unauthenticated == 0 })
	if c.Closed() {
		t.Fatal("authenticated connection expired")
	}
	r.Close()
	waitRuntime(t, r, runtimeIdle)
}

func TestRuntimePrivateLimits(t *testing.T) {
	s := &Server{Limits: ServerLimits{MaxConnections: 1, SaturationPolicy: RejectImmediately}}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c, err := s.NewConn(a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ep, err := NewTCP(Address{Host: "127.0.0.1", Port: 3868}, AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	x, y := net.Pipe()
	defer func() { _ = y.Close() }()
	if _, err = s.AdoptConn(t.Context(), x, ep, RoleClient); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	if _, err = s.DialContext(t.Context()); !errors.Is(err, ErrLimitReached) {
		t.Fatal(err)
	}
	c.Close()
	waitRuntime(t, s.runtime, runtimeIdle)
	if _, err = s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	waitRuntime(t, s.runtime, runtimeIdle)
}
func TestRuntimeShutdownInProgressDial(t *testing.T) {
	r := testRuntime(t, ServerLimits{}, Timeouts{})
	s := &Server{Runtime: r}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := s.DialWithContext(t.Context(), func(ctx context.Context) (net.Conn, error) { close(started); <-ctx.Done(); return nil, ctx.Err() })
		done <- err
	}()
	<-started
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("dial was not canceled")
	}
	waitRuntime(t, r, runtimeIdle)
}
func TestRuntimeBoundedShutdown(t *testing.T) {
	r := testRuntime(t, ServerLimits{MaxShutdownWorkers: 2}, Timeouts{})
	entered := make(chan struct{}, 20)
	release := make(chan struct{})
	s := &Server{Runtime: r, OnShutdownConnection: func(ctx context.Context, _ Conn) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
	}}
	for range 20 {
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		if _, err := s.NewConn(a); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.Shutdown(t.Context()) }()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("missing callback")
		}
	}
	select {
	case <-entered:
		t.Fatal("shutdown exceeded two workers")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(entered) != 18 {
		t.Fatalf("missing callbacks: %d", len(entered))
	}
	waitRuntime(t, r, runtimeIdle)
}

func TestRuntimeDrainAnswerUnderSaturatedHandlers(t *testing.T) {
	for _, policy := range []SaturationPolicy{Backpressure, RejectImmediately} {
		name := "backpressure"
		if policy == RejectImmediately {
			name = "reject"
		}
		t.Run(name, func(t *testing.T) {
			r := testRuntime(t, ServerLimits{
				MaxConcurrentHandlers: 1,
				MaxTotalHandlers:      1,
				SaturationPolicy:      policy,
			}, Timeouts{})
			cerEntered := make(chan struct{})
			dwaReceived := make(chan struct{})
			h := HandlerFunc(func(c Conn, m *Message) {
				if m.Header.CommandCode == CapabilitiesExchange {
					out := NewRequest(DeviceWatchdog, 0, dict.Default)
					if _, err := out.WriteTo(c); err != nil {
						t.Errorf("send outbound DWR: %v", err)
						return
					}
					close(cerEntered)
					<-dwaReceived
					return
				}
				if m.Header.CommandCode == DeviceWatchdog && m.Header.CommandFlags&RequestFlag == 0 {
					close(dwaReceived)
				}
			})
			s := &Server{Runtime: r, Handler: h, MaxConcurrentHandlers: 1}
			clientRaw, serverRaw := net.Pipe()
			defer func() { _ = clientRaw.Close() }()
			conn, err := s.NewConn(serverRaw)
			if err != nil {
				t.Fatal(err)
			}
			native, ok := ConnAs[*response](conn)
			if !ok {
				t.Fatal("missing native response")
			}
			// Send a CER that saturates the sole handler slot, emits an outbound DWR, and awaits DWA.
			cer := NewRequest(CapabilitiesExchange, 0, dict.Default)
			writeDone := make(chan error, 1)
			go func() { _, err := cer.WriteTo(clientRaw); writeDone <- err }()
			dwr, err := ReadMessage(clientRaw, dict.Default)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			select {
			case <-cerEntered:
			case <-time.After(2 * time.Second):
				t.Fatal("CER handler did not start")
			}
			// Start Shutdown while the sole runtime handler permit is held.
			shutdownDone := make(chan error, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			go func() { shutdownDone <- s.Shutdown(ctx) }()
			select {
			case <-native.conn.drainCh:
			case <-time.After(time.Second):
				t.Fatal("connection did not enter draining")
			}
			dwa := dwr.Answer(Success)
			if _, err := dwa.WriteTo(clientRaw); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-shutdownDone:
				if err != nil {
					t.Fatalf("shutdown under saturated handlers failed: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("shutdown deadlocked waiting for drain answer")
			}
			waitRuntime(t, r, runtimeIdle)
		})
	}
}

func TestRuntimeBufferedLimitReturnsNotSent(t *testing.T) {
	r := testRuntime(t, ServerLimits{
		MaxBufferedBytes: 10,
		SaturationPolicy: RejectImmediately,
	}, Timeouts{})
	s := &Server{Runtime: r}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	conn, err := s.NewConn(a)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := NewRequest(DeviceWatchdog, 0, dict.Default)
	for _, fn := range []func() error{
		func() error { _, err := msg.WriteToContext(t.Context(), conn); return err },
		func() error { _, err := msg.WriteTo(conn); return err },
	} {
		err := fn()
		var we *WriteError
		if !errors.As(err, &we) || we.Stage != WriteGate || we.Delivery != NotSent {
			t.Fatalf("err=%v (%T), want WriteError{Stage: WriteGate, Delivery: NotSent}", err, err)
		}
		if !errors.Is(err, ErrLimitReached) {
			t.Fatalf("err=%v, want ErrLimitReached", err)
		}
		if conn.Closed() {
			t.Fatal("buffer admission failure closed healthy connection")
		}
	}
}
