package diam

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/gomaja/go-sctp"
)

func TestObserverDisabled(t *testing.T) {
	s := new(Server)
	before := runtime.NumGoroutine()
	if n := testing.AllocsPerRun(1000, func() { s.emit(Event{Kind: EventAccepted}); _ = s.Stats() }); n != 0 {
		t.Fatal(n)
	}
	if runtime.NumGoroutine() > before {
		t.Fatal("disabled observer started a worker")
	}
}

func BenchmarkObserverDisabled(b *testing.B) {
	s := new(Server)
	b.ReportAllocs()
	for b.Loop() {
		s.emit(Event{Kind: EventAccepted})
	}
}

func TestObserverSaturation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		blocked := make(chan struct{})
		var drops int64
		var next int64
		s := &Server{Observer: ObserverFunc(func(e Event) {
			<-blocked
			if e.Kind == EventObserverDropped {
				drops += e.Current
				return
			}
			if e.Kind == EventAccepted {
				if e.Current != next {
					t.Errorf("out of order %d after %d", e.Current, next)
				}
				next++
			}
		})}
		s.emit(Event{Kind: EventAccepted})
		synctest.Wait()
		for i := 1; i <= 4100; i++ {
			s.emit(Event{Kind: EventAccepted, Current: int64(i)})
		}
		if s.Stats().ObserverDrops != 4 {
			t.Fatal(s.Stats())
		}
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		c, err := s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) { return a, nil })
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		synctest.Wait()
		if err = s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		close(blocked)
		synctest.Wait()
		if next != 4097 || uint64(drops) != s.Stats().ObserverDrops {
			t.Fatal(next, drops, s.Stats())
		}
	})
}

func TestObserverPanicRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		s := &Server{Observer: ObserverFunc(func(e Event) {
			calls++
			if calls == 1 {
				panic("private")
			}
		})}
		s.emit(Event{Kind: EventAccepted})
		s.emit(Event{Kind: EventClosed})
		synctest.Wait()
		if calls != 2 || s.Stats().ObserverFailures != 1 {
			t.Fatal(calls, s.Stats())
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

type diagnosticPipe struct{ net.Conn }

func (d diagnosticPipe) LocalAddrs() (*sctp.Addr, error) {
	return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, Port: 3868}, nil
}
func (d diagnosticPipe) PeerAddrs() (*sctp.Addr, error) { return d.LocalAddrs() }

func TestServerStatsAndConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hold := make(chan struct{})
		s := &Server{Handler: HandlerFunc(func(c Conn, m *Message) {
			if _, err := m.Answer(Success).WriteTo(c); err != nil {
				t.Error(err)
			}
			<-hold
		})}
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		c, err := s.NewConn(diagnosticPipe{a})
		if err != nil {
			t.Fatal(err)
		}
		writeTestCER(t, b)
		if _, err = ReadMessage(b, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		stats := s.Stats()
		if stats.ActiveHandlers != 1 || stats.Connections != 1 || stats.BufferedBytes == 0 {
			t.Fatal(stats)
		}
		list := s.Connections()
		if len(list) != 1 {
			t.Fatal(list)
		}
		v := list[0]
		if v.ID == 0 || v.ID != ConnectionID(c) || v.Generation != 1 || v.Transport != TCP || v.Active != 1 || v.EstablishedAt.IsZero() || v.LastRead.IsZero() || v.LastWrite.IsZero() || len(v.Local) != 2 || len(v.Remote) != 2 {
			t.Fatal(v)
		}
		v.Local[0] = netip.AddrPort{}
		if !s.Connections()[0].Local[0].IsValid() {
			t.Fatal("aliased snapshot")
		}
		close(hold)
		c.Close()
		synctest.Wait()
		if s.Stats().Connections != 0 || s.Stats().ActiveHandlers != 0 || len(s.Connections()) != 0 {
			t.Fatal(s.Stats())
		}
	})
}

func TestObserverFrameCounters(t *testing.T) {
	s := new(Server)
	raw := newSynthetic(t)
	w := s.newConn(raw).writer
	if _, err := w.Write(make([]byte, raw.maximum+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatal(err)
	}
	raw.records <- syntheticRecord{restart: &TransportRestartError{InboundStreams: 2, OutboundStreams: 3}}
	w.conn.serve()
	if v := s.Stats(); v.OversizeRejections != 1 || v.AssociationRestarts != 1 {
		t.Fatal(v)
	}
}

func TestObserverClassifyReason(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want Reason
	}{
		{nil, ReasonNone}, {context.Canceled, ReasonCanceled}, {context.DeadlineExceeded, ReasonTimeout},
		{ErrCertificateMissing, ReasonCertificateMissing}, {ErrQueueFull, ReasonQueueFull}, {ErrLimitReached, ReasonCapacity}, {ErrInvalidEndpoint, ReasonInvalidConfiguration}, {ErrTLSOverSCTPUnsupported, ReasonUnsupportedTransport},
		{x509.UnknownAuthorityError{}, ReasonCertificateUntrusted}, {x509.CertificateInvalidError{Reason: x509.Expired}, ReasonCertificateExpired},
		{x509.HostnameError{}, ReasonIdentityMismatch}, {ErrUnauthorizedPeer, ReasonIdentityMismatch}, {ErrMutualAuthRequired, ReasonMutualAuthRequired},
		{&TransportRestartError{}, ReasonAssociationRestart}, {ErrMessageTooLarge, ReasonMessageTooLarge}, {io.ErrUnexpectedEOF, ReasonInvalidFrame},
		{ErrInvalidPPID, ReasonInvalidPPID}, {ErrInvalidStream, ReasonInvalidStream}, {&MessageError{}, ReasonProtocolRejected},
		{net.ErrClosed, ReasonRemoteClosed}, {ErrServerClosed, ReasonLocalShutdown}, {&net.OpError{Err: io.ErrShortWrite}, ReasonTransportError},
		{errors.New("timeout subscriber secret"), ReasonInternalError},
	} {
		err := tc.err
		if err != nil {
			err = fmt.Errorf("private: %w", err)
		}
		if got := ClassifyReason(err); got != tc.want {
			t.Errorf("%T: got %s want %s", tc.err, got, tc.want)
		}
	}
	for r := ReasonNone; r <= ReasonInternalError; r++ {
		if r.String() == "unknown" {
			t.Fatal(r)
		}
	}
	for k := EventDialStarted; k <= EventObserverFailed; k++ {
		if k.String() == "unknown" {
			t.Fatal(k)
		}
	}
}

func TestObserverSafeLogging(t *testing.T) {
	for _, mode := range []LogMode{SafeStructuredLog, DiagnosticLog} {
		var buf bytes.Buffer
		s := &Server{LogMode: mode, Logger: slog.New(slog.NewJSONHandler(&buf, nil))}
		for range 20 {
			s.rejected(errors.New("secret subscriber certificate"))
		}
		s.rejected(context.Canceled)
		a, b := net.Pipe()
		c := s.newConn(a)
		c.logPanic("secret private key")
		_ = a.Close()
		_ = b.Close()
		out := buf.String()
		if strings.Contains(out, "secret") || strings.Contains(out, "stack") || strings.Contains(out, "pipe") || strings.Count(out, "diameter.rejected") != 2 || s.Stats().RejectedTotal != 21 {
			t.Fatal(out)
		}
		if strings.Contains(out, "connection_id") != (mode == DiagnosticLog) {
			t.Fatal(out)
		}
	}
}

func TestObserverAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := testRuntime(t, ServerLimits{MaxConnections: 1, SaturationPolicy: RejectImmediately}, Timeouts{})
		var events []Event
		r.Observer = ObserverFunc(func(e Event) { events = append(events, e) })
		s := &Server{Runtime: r}
		l := &runtimeListener{sockets: make(chan net.Conn, 2), done: make(chan struct{})}
		go func() { _ = s.Serve(l) }()
		for range 2 {
			a, b := net.Pipe()
			defer func() { _ = b.Close() }()
			l.sockets <- a
		}
		synctest.Wait()
		v := s.Stats()
		if v.AcceptedTotal != 1 || v.RejectedTotal != 1 || v.AwaitingCapabilities != 1 || v.Connections != 1 {
			t.Fatal(v)
		}
		if len(events) < 3 || events[0].Kind != EventAccepted || events[1].Kind != EventLimitReached || events[1].Resource != ResourceConnections || events[2].Kind != EventRejected {
			t.Fatal(events)
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		r.Close()
	})
}

func TestObserverDialHandshakeFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []EventKind
		s := &Server{Observer: ObserverFunc(func(e Event) { got = append(got, e.Kind) })}
		a, b := net.Pipe()
		_ = b.Close()
		_, err := s.DialWithContext(t.Context(), func(context.Context) (net.Conn, error) {
			return tls.Client(a, &tls.Config{ServerName: "private.example", MinVersion: tls.VersionTLS12}), nil
		})
		if err == nil {
			t.Fatal("closed pipe completed handshake")
		}
		synctest.Wait()
		if !slices.Equal(got, []EventKind{EventDialStarted, EventHandshakeStarted, EventHandshakeFailed, EventDialFailed}) {
			t.Fatal(got)
		}
		if stats := s.Stats(); stats.Handshakes != 0 || stats.HandshakeFailures != 1 || stats.Connections != 0 {
			t.Fatal(stats)
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestObserverCheckMessageSizePure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var events int
		s := &Server{Observer: ObserverFunc(func(e Event) {
			if e.Kind == EventMessageRejected {
				events++
			}
		})}
		raw := newSynthetic(t)
		w := s.newConn(raw).writer
		if err := CheckMessageSize(w, raw.maximum+1); !errors.Is(err, ErrMessageTooLarge) {
			t.Fatal(err)
		}
		synctest.Wait()
		if v := s.Stats(); v.OversizeRejections != 0 {
			t.Fatalf("CheckMessageSize mutated OversizeRejections: %+v", v)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if events != 0 {
			t.Fatalf("CheckMessageSize emitted %d rejection events", events)
		}
	})
}

func TestObserverDecodeComplexityNotOversize(t *testing.T) {
	b := &decodeBudget{maxAVPs: 1}
	if err := b.consumeAVP(); err != nil {
		t.Fatal(err)
	}
	err := b.consumeAVP()
	if !errors.Is(err, ErrDecodeLimit) {
		t.Fatalf("err = %v, want ErrDecodeLimit", err)
	}
	if got := ClassifyReason(err); got != ReasonInvalidFrame {
		t.Fatalf("ClassifyReason(MaxAVPs) = %s, want %s", got, ReasonInvalidFrame)
	}
	s := new(Server)
	a, peer := net.Pipe()
	defer func() { _ = a.Close(); _ = peer.Close() }()
	c := s.newConn(a)
	c.frameFailure(err, DirectionInbound, MessageInfo{}, 64)
	if v := s.Stats(); v.OversizeRejections != 0 {
		t.Fatalf("complexity error incremented OversizeRejections: %+v", v)
	}
}

func TestObserverAuthorizePanicReportsFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []EventKind
		s := &Server{Observer: ObserverFunc(func(e Event) { got = append(got, e.Kind) })}
		x := endpointIdentity(t)
		clientEp, err := NewTLS(Address{Host: "127.0.0.1"}, x)
		if err != nil {
			t.Fatal(err)
		}
		x.AuthorizePeer = func(context.Context, SecurityState) error {
			panic("authorizer bug")
		}
		serverEp, err := NewTLS(Address{Host: "127.0.0.1"}, x)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		clientEv := &tlsEvidence{}
		serverEv := &tlsEvidence{}
		doneClient := make(chan struct{})
		go func() {
			defer close(doneClient)
			cc := clientEp.wrapTLS(b, RoleClient, clientEv)
			_ = cc.HandshakeContext(t.Context())
		}()
		tc := serverEp.wrapTLS(a, RoleServer, serverEv)
		c := s.newConn(tc)
		c.owner.pendingTLS = &tlsSetup{policy: &serverEp, role: RoleServer, evidence: serverEv}
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_, _ = c.establish(t.Context())
		}()
		if recovered != "authorizer bug" {
			t.Fatalf("recovered = %v, want authorizer bug", recovered)
		}
		_ = a.Close()
		<-doneClient
		synctest.Wait()
		if !slices.Equal(got, []EventKind{EventHandshakeStarted, EventHandshakeFailed}) {
			t.Fatalf("events = %v, want [handshake_started handshake_failed]", got)
		}
		if stats := s.Stats(); stats.Handshakes != 0 || stats.HandshakeFailures != 1 {
			t.Fatalf("stats = %+v, want Handshakes=0 HandshakeFailures=1", stats)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

type identifiedObserver struct {
	Observer
	key any
}

func (o identifiedObserver) ObserverIdentity() any { return o.key }

type observerWithValue struct{ value any }

func (observerWithValue) Observe(Event) {}

func TestSharedObserverDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			name string
			same bool
			key  any
		}{
			{"comparable", true, nil},
			{"wrappers", true, "shared"},
			{"uncomparable key", false, struct{ V any }{[]byte{1}}},
			{"nil key", false, nil},
			{"typed nil key", false, (*int)(nil)},
		} {
			events := make(chan Event, 3)
			sink := ObserverFunc(func(e Event) { events <- e })
			rt := &Runtime{Observer: identifiedObserver{sink, tc.key}}
			srv := &Server{Runtime: rt, Observer: identifiedObserver{sink, tc.key}}
			if tc.name == "comparable" {
				srv.Observer = &sink
				rt.Observer = &sink
			}

			srv.emit(Event{Kind: EventAccepted})
			srv.dispatcher.Close()
			if tc.same {
				srv.emit(Event{Kind: EventClosed})
			}
			rt.dispatcher.Close()
			synctest.Wait()
			if len(events) != 2 || (<-events).Kind != EventAccepted || ((<-events).Kind == EventClosed) != tc.same {
				t.Errorf("%s: unexpected delivery count or dispatcher", tc.name)
			}
		}
	})
	value := observerWithValue{[]int{1}}
	if sameObserver(value, value) || sameObserver(observerWithValue{1}, observerWithValue{2}) {
		t.Fatal("distinct or uncomparable observers merged")
	}
	var typedNil *typedNilIdentityObserver
	if ObserverIdentityKey(typedNil) != nil || sameObserver(typedNil, typedNil) {
		t.Fatal("typed-nil observer returned non-nil identity or panicked")
	}
}

type typedNilIdentityObserver struct{ key string }

func (o *typedNilIdentityObserver) Observe(Event) {}
func (o typedNilIdentityObserver) ObserverIdentity() any {
	return o.key
}
