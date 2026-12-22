package peer

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

type blockedWriteConn struct {
	*fakeConn
	entered chan struct{}
	release chan struct{}
	written chan []byte
	once    sync.Once
}

func (c *blockedWriteConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.entered); <-c.release })
	c.written <- append([]byte(nil), b...)
	return len(b), nil
}

func (c *blockedWriteConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *blockedWriteConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return c.Write(b)
}
func (c *blockedWriteConn) WriteStreamContext(ctx context.Context, b []byte, _ uint) (int, error) {
	return c.WriteContext(ctx, b)
}

func outboundTestManager(t *testing.T) (*Manager, []*actor, []*session) {
	t.Helper()
	return outboundTestManagerWithConfig(t, Config{})
}

func outboundTestManagerWithConfig(t *testing.T, cfg Config) (*Manager, []*actor, []*session) {
	t.Helper()
	cfg.Settings = testSettings("local.example.net")
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	actors := make([]*actor, 0, 2)
	sessions := make([]*session, 0, 2)
	for i, host := range []datatype.DiameterIdentity{"a.example.net", "b.example.net"} {
		a := &actor{m: m, cfg: PeerConfig{Host: host}, done: make(chan struct{}), events: make(chan event, 8), state: IOpen, snapshotValue: fixtureHealth(WatchdogOkay), meta: &smpeer.Metadata{OriginHost: host, OriginRealm: "example.net", Applications: []uint32{4}}}
		c := newFakeConn()
		s := &session{m: m, c: c, actor: a, gen: uint64(i + 1), writes: make(chan writeRequest, 8), closed: make(chan struct{})}
		a.active, a.i = s, s
		a.publish(nil)
		if err := bootstrapSessionProtocol(s); err != nil {
			t.Fatal(err)
		}
		a.state, a.i, a.r, a.active = IOpen, s, nil, s
		a.publish(nil)
		close(a.done)
		m.peers[identity(host)] = a
		actors, sessions = append(actors, a), append(sessions, s)
	}
	t.Cleanup(func() {
		for _, s := range sessions {
			s.close()
		}
		closeManager(t, m, nil)
	})
	return m, actors, sessions
}

func requestWithoutOrigins(host, realm string) *diam.Message {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	r := diam.NewRequest(272, 4, testDict)
	if host != "" {
		_, _ = r.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(host))
	}
	if realm != "" {
		_, _ = r.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm))
	}
	return r
}

func outboundRequest(host, realm string) *diam.Message {
	r := requestWithoutOrigins(host, realm)
	_, _ = r.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net"))
	_, _ = r.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	return r
}

// fixtureOffer replaces the session capabilities for synthetic route changes.
func fixtureOffer(a *actor, apps ...uint32) {
	s := a.active
	s.advertisedApplications, s.negotiatedApplications, s.remoteRelay = nil, nil, false
	for _, id := range apps {
		if id == relayApplication {
			s.remoteRelay = true
			continue
		}
		s.advertisedApplications = append(s.advertisedApplications, id)
		if a.m.supportsApplication(id) {
			s.negotiatedApplications = append(s.negotiatedApplications, id)
		}
	}
	if s.remoteRelay {
		s.negotiatedApplications = nil
		for id := range a.m.localApps {
			s.negotiatedApplications = append(s.negotiatedApplications, id)
		}
		s.negotiatedApplications = sortedApplications(s.negotiatedApplications)
	}
}

func TestOutboundSelection(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "EXAMPLE.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	selectHost := func(req *diam.Message, want string, wantErr error) {
		t.Helper()
		a, _, err := m.selectPeer(req, nil)
		if !errors.Is(err, wantErr) {
			t.Fatalf("select error = %v want %v", err, wantErr)
		}
		if wantErr == nil && string(a.cfg.Host) != want {
			t.Fatalf("selected %s want %s", a.cfg.Host, want)
		}
	}
	selectHost(outboundRequest("b.example.net", "example.net"), "b.example.net", nil)
	selectHost(outboundRequest("", "EXAMPLE.NET"), "a.example.net", nil)
	fixtureSetHealth(actors[0], WatchdogSuspect)
	actors[0].publish(nil)
	selectHost(outboundRequest("", "example.net"), "b.example.net", nil)
	selectHost(outboundRequest("a.example.net", "example.net"), "", ErrUnableToDeliver)
	selectHost(outboundRequest("a.example.net", "other.net"), "", ErrUnableToDeliver)
	fixtureOffer(actors[1], 0xffffffff)
	actors[1].publish(nil)
	selectHost(outboundRequest("", "example.net"), "b.example.net", nil)
	fixtureOffer(actors[1], 5)
	actors[1].publish(nil)
	selectHost(outboundRequest("", "example.net"), "", ErrUnableToDeliver)
	selectHost(outboundRequest("", "missing.net"), "", ErrNoRoute)
	selectHost(outboundRequest("", ""), "", ErrNoRoute)
	fixtureOffer(actors[1], 4)
	actors[1].publish(nil)
	if err := m.SetRoutes(nil); err != nil {
		t.Fatal(err)
	}
	selectHost(outboundRequest("b.example.net", "example.net"), "b.example.net", nil)
	selectHost(outboundRequest("", "example.net"), "", ErrNoRoute)
	_ = sessions
}

func TestConfiguredDestinationNeverFallsThroughToRoute(t *testing.T) {
	m, actors, _ := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	request := outboundRequest("a.example.net", "example.net")
	fixtureOffer(actors[0], 5)
	actors[0].publish(nil)
	if a, _, err := m.selectPeer(request, nil); a != nil || !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("unnegotiated final destination selected %v: %v", a, err)
	}
	fixtureOffer(actors[0], 4)
	actors[0].publish(nil)
	if a, _, err := m.selectPeer(request, map[string]bool{identity(actors[0].cfg.Host): true}); a != nil || !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("failed final destination rerouted to %v: %v", a, err)
	}
}

func TestConfiguredDestinationInFlightNeverReroutes(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("a.example.net", "example.net"))
	_ = nextWrite(t, sessions[0])
	actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
	select {
	case got := <-result:
		if !errors.Is(got.err, ErrUnableToDeliver) && !errors.Is(got.err, ErrFailover) {
			t.Fatalf("fixed destination failover = %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("fixed destination did not complete")
	}
	select {
	case w := <-sessions[1].writes:
		t.Fatalf("fixed destination rerouted to B: %+v", w.msg.Header)
	default:
	}
}

func TestSendCopiesMessageAndMatchesAnswer(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	req := outboundRequest("", "example.net")
	before, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		answer *diam.Message
		err    error
	}
	got := make(chan result, 1)
	go func() { answer, err := m.Send(context.Background(), req); got <- result{answer, err} }()
	var sent *diam.Message
	select {
	case w := <-sessions[0].writes:
		sent = w.msg
	case <-time.After(time.Second):
		t.Fatal("request not queued")
	}
	if sent.Header.EndToEndID == req.Header.EndToEndID {
		t.Fatal("End-to-End ID not assigned")
	}
	answer := sent.Answer(diam.Success)
	m.receiveAnswer(sessions[0], answer)
	select {
	case r := <-got:
		if r.err != nil || r.answer != answer {
			t.Fatalf("Send = %p, %v", r.answer, r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Send did not complete")
	}
	after, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("Send mutated caller message")
	}
}

func TestSendSuppliesAndValidatesLocalOrigin(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	missing := requestWithoutOrigins("", "example.net")
	result := sendAsync(m, context.Background(), missing)
	sent := nextWrite(t, sessions[0])
	host, hostErr := destination(sent, avp.OriginHost)
	realm, realmErr := destination(sent, avp.OriginRealm)
	if hostErr != nil || realmErr != nil || host != "local.example.net" || realm != "example.net" {
		t.Fatalf("origin on transmitted copy = %q/%q, %v/%v", host, realm, hostErr, realmErr)
	}
	if host, _ := destination(missing, avp.OriginHost); host != "" {
		t.Fatal("origin was added to caller message")
	}
	m.receiveAnswer(sessions[0], sent.Answer(diam.Success))
	if got := <-result; got.err != nil {
		t.Fatal(got.err)
	}
	matching := requestWithoutOrigins("", "example.net")
	_, _ = matching.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("LOCAL.EXAMPLE.NET"))
	_, _ = matching.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("EXAMPLE.NET"))
	caseResult := sendAsync(m, context.Background(), matching)
	caseSent := nextWrite(t, sessions[0])
	m.receiveAnswer(sessions[0], caseSent.Answer(diam.Success))
	if got := <-caseResult; got.err != nil {
		t.Fatalf("case-insensitive origin rejected: %v", got.err)
	}

	for _, tc := range []struct {
		name  string
		code  uint32
		value string
	}{
		{"wrong-host", avp.OriginHost, "other.example.net"},
		{"wrong-realm", avp.OriginRealm, "other.net"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := requestWithoutOrigins("", "example.net")
			_, _ = req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("local.example.net"))
			_, _ = req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
			for _, field := range req.AVP {
				if field.Code == tc.code {
					field.Data = datatype.DiameterIdentity(tc.value)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got := sendAsync(m, ctx, req)
			select {
			case w := <-sessions[0].writes:
				t.Fatalf("invalid origin was queued: %+v", w.msg.Header)
			case out := <-got:
				if !errors.Is(out.err, ErrInvalidRequest) {
					t.Fatalf("origin error = %v", out.err)
				}
			case <-ctx.Done():
				t.Fatal("origin validation waited for a deadline")
			}
		})
	}
	badFlags := outboundRequest("", "example.net")
	badFlags.Header.CommandFlags |= diam.ErrorFlag
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := m.Send(ctx, badFlags); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("request E-bit error = %v", err)
	}
}

func TestLocalDestinationIsNotRouted(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	for _, realm := range []string{"example.net", ""} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		result := sendAsync(m, ctx, outboundRequest("LOCAL.EXAMPLE.NET", realm))
		select {
		case sent := <-sessions[0].writes:
			t.Fatalf("local destination routed to peer: %+v", sent.msg.Header)
		case got := <-result:
			if !errors.Is(got.err, ErrInvalidRequest) || !strings.Contains(got.err.Error(), "local Destination-Host") {
				t.Fatalf("local destination error = %v", got.err)
			}
		case <-ctx.Done():
			t.Fatal("local destination waited for deadline")
		}
		cancel()
	}
}

func sendAsync(m *Manager, ctx context.Context, req *diam.Message) <-chan sendResult {
	result := make(chan sendResult, 1)
	go func() { answer, err := m.Send(ctx, req); result <- sendResult{answer: answer, err: err} }()
	return result
}

func nextWrite(t *testing.T, s *session) *diam.Message {
	t.Helper()
	select {
	case w := <-s.writes:
		if w.pending != nil {
			s.m.pendingMu.Lock()
			if attempt, ok := w.pending.entries[s]; ok {
				attempt.writing = true
				w.pending.entries[s] = attempt
			}
			s.m.pendingMu.Unlock()
		}
		return w.msg
	case <-time.After(time.Second):
		t.Fatal("missing outbound write")
		return nil
	}
}

func nextQueuedWrite(t *testing.T, s *session) *diam.Message {
	t.Helper()
	select {
	case w := <-s.writes:
		return w.msg
	case <-time.After(time.Second):
		t.Fatal("missing queued outbound write")
		return nil
	}
}

func TestAnswerMatchingRejectsWrongGenerationAndIdentifiers(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	request := nextWrite(t, sessions[0])
	wrongLeg := request.Answer(diam.Success)
	m.receiveAnswer(sessions[1], wrongLeg)
	oldGen := sessions[0].gen
	sessions[0].bind(sessions[0].actor, oldGen+1)
	m.receiveAnswer(sessions[0], request.Answer(diam.Success))
	sessions[0].bind(sessions[0].actor, oldGen)
	for _, mutate := range []func(*diam.Message){
		func(m *diam.Message) { m.Header.EndToEndID++ },
		func(m *diam.Message) { m.Header.CommandCode++ },
		func(m *diam.Message) { m.Header.ApplicationID++ },
		func(m *diam.Message) { m.Header.HopByHopID++ },
		func(m *diam.Message) { m.Header.CommandFlags |= diam.RetransmittedFlag },
	} {
		bad := request.Answer(diam.Success)
		mutate(bad)
		m.receiveAnswer(sessions[0], bad)
	}
	select {
	case r := <-result:
		t.Fatalf("mismatched answer completed request: %+v", r)
	default:
	}
	m.receiveAnswer(sessions[0], request.Answer(diam.Success))
	if r := <-result; r.err != nil || r.answer == nil {
		t.Fatalf("valid answer = %+v", r)
	}
	if len(m.pending) != 0 {
		t.Fatalf("pending after answer = %v", m.pending)
	}
}

func TestFailoverKeepsEndToEndAndSetsTOnlyOnRetry(t *testing.T) {
	for _, realm := range []datatype.DiameterIdentity{"example.net", DefaultRealm} {
		t.Run(string(realm), func(t *testing.T) {
			testRouteFailover(t, realm)
		})
	}
}

func testRouteFailover(t *testing.T, realm datatype.DiameterIdentity) {
	t.Helper()
	for _, winner := range []int{0, 1} {
		t.Run(string(rune('A'+winner)), func(t *testing.T) {
			m, actors, sessions := outboundTestManager(t)
			if err := m.SetRoutes([]Route{{Realm: realm, ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
				t.Fatal(err)
			}
			result := sendAsync(m, context.Background(), outboundRequest("target.example.net", "example.net"))
			first := nextWrite(t, sessions[0])
			if first.Header.CommandFlags&diam.RetransmittedFlag != 0 {
				t.Fatal("first send has T bit")
			}
			actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
			second := nextWrite(t, sessions[1])
			if second.Header.CommandFlags&diam.RetransmittedFlag == 0 || second.Header.EndToEndID != first.Header.EndToEndID || second.Header.HopByHopID == first.Header.HopByHopID {
				t.Fatalf("failover IDs/flags first=%+v second=%+v", first.Header, second.Header)
			}
			originalHost, _ := destination(second, avp.DestinationHost)
			if originalHost != "target.example.net" {
				t.Fatalf("rewrote Destination-Host to %s", originalHost)
			}
			// Closing the old SUSPECT leg must not schedule another failover.
			if winner == 1 {
				sessions[0].close()
			}
			m.receiveAnswer(sessions[winner], []*diam.Message{first, second}[winner].Answer(diam.Success))
			if r := <-result; r.err != nil || r.answer == nil {
				t.Fatalf("winner result = %+v", r)
			}
			m.receiveAnswer(sessions[1-winner], []*diam.Message{first, second}[1-winner].Answer(diam.Success))
			if len(m.pending) != 0 {
				t.Fatalf("late loser retained pending: %v", m.pending)
			}
		})
	}
}

func TestRequestTimeoutCancelAndPendingLimit(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	clock := &fakeClock{}
	m.cfg.Clock = clock
	m.cfg.Limits.PendingPerPeer = 1
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	first := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	_ = nextWrite(t, sessions[0])
	if _, err := m.Send(context.Background(), outboundRequest("", "example.net")); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("pending limit error = %v", err)
	}
	for {
		clock.mu.Lock()
		n := len(clock.timers)
		clock.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	clock.fire()
	if r := <-first; !errors.Is(r.err, ErrRequestTimeout) {
		t.Fatalf("timeout result = %+v", r)
	}
	if len(m.pending) != 0 {
		t.Fatal("timeout retained pending")
	}
	ctx, cancel := context.WithCancel(context.Background())
	second := sendAsync(m, ctx, outboundRequest("", "example.net"))
	_ = nextWrite(t, sessions[0])
	cancel()
	if r := <-second; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("cancel result = %+v", r)
	}
	if len(m.pending) != 0 {
		t.Fatal("cancel retained pending")
	}
}

func TestCompletedQueuedRequestIsNotWritten(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	for _, finish := range []string{"cancel", "timeout"} {
		t.Run(finish, func(t *testing.T) {
			m, _, sessions := outboundTestManager(t)
			clock := &fakeClock{}
			m.cfg.Clock = clock
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
				t.Fatal(err)
			}
			c := &blockedWriteConn{fakeConn: newFakeConn(testDict), entered: make(chan struct{}), release: make(chan struct{}), written: make(chan []byte, 3)}
			sessions[0].c = c
			m.wg.Add(1)
			go sessions[0].writer()
			firstCtx, stopFirst := context.WithCancel(context.Background())
			defer stopFirst()
			first := sendAsync(m, firstCtx, outboundRequest("", "example.net"))
			<-c.entered
			m.pendingMu.Lock()
			started := false
			for _, p := range m.pending[sessions[0]] {
				started = p.entries[sessions[0]].writing
			}
			m.pendingMu.Unlock()
			if !started {
				t.Fatal("active write was not marked as started")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			second := sendAsync(m, ctx, outboundRequest("", "example.net"))
			deadline := time.After(time.Second)
			for len(sessions[0].writes) == 0 {
				select {
				case <-deadline:
					t.Fatal("second request was not queued")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			if finish == "cancel" {
				cancel()
			} else {
				clock.fire()
			}
			if got := <-second; finish == "cancel" && !errors.Is(got.err, context.Canceled) || finish == "timeout" && !errors.Is(got.err, ErrRequestTimeout) {
				t.Fatalf("second completion = %+v", got)
			}
			sentinel := outboundRequest("", "example.net")
			sentinel.Header.HopByHopID = 0xfefefefe
			if err := sessions[0].send(sentinel, false); err != nil {
				t.Fatal("sentinel not queued")
			}
			close(c.release)
			<-c.written // first request
			select {
			case wire := <-c.written:
				msg, err := diam.ReadMessage(bytes.NewReader(wire), testDict)
				if err != nil {
					t.Fatal(err)
				}
				if msg.Header.HopByHopID != sentinel.Header.HopByHopID {
					t.Fatalf("completed queued request was transmitted: H2H %x", msg.Header.HopByHopID)
				}
			case <-time.After(time.Second):
				t.Fatal("writer did not reach sentinel")
			}
			stopFirst()
			<-first
		})
	}
}

func TestCustomEndToEndGeneratorAndHopWrap(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	m.cfg.EndToEnd = func() (uint32, error) { return 0x12345678, nil }
	atomic.StoreUint32(&m.nextHop, ^uint32(0)-1)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	first := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	f := nextWrite(t, sessions[0])
	atomic.StoreUint32(&m.nextHop, f.Header.HopByHopID-1) // force a reused candidate across wrap
	second := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	s := nextWrite(t, sessions[0])
	if f.Header.EndToEndID != 0x12345678 || s.Header.EndToEndID != 0x12345678 || f.Header.HopByHopID == s.Header.HopByHopID {
		t.Fatalf("IDs first=%+v second=%+v", f.Header, s.Header)
	}
	m.receiveAnswer(sessions[0], f.Answer(diam.Success))
	m.receiveAnswer(sessions[0], s.Answer(diam.Success))
	if r := <-first; r.err != nil {
		t.Fatal(r.err)
	}
	if r := <-second; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestCustomEndToEndErrorPreventsAdmission(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	want := errors.New("durable allocator unavailable")
	m.cfg.EndToEnd = func() (uint32, error) { return 0, want }
	if _, err := m.Send(context.Background(), outboundRequest("", "example.net")); !errors.Is(err, want) || err == want {
		t.Fatalf("custom End-to-End error = %v", err)
	}
	select {
	case w := <-sessions[0].writes:
		t.Fatalf("request admitted after generator error: %+v", w.msg.Header)
	default:
	}
}

func TestManagedHopSkipsOutstandingControlRequest(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	fixtureExpireWatchdog(actors[0])
	control := nextWrite(t, sessions[0])
	atomic.StoreUint32(&m.nextHop, control.Header.HopByHopID-1)
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	business := nextWrite(t, sessions[0])
	if business.Header.HopByHopID == control.Header.HopByHopID {
		t.Fatal("managed Hop-by-Hop collided with outstanding DWR")
	}
	m.receiveAnswer(sessions[0], business.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestControlReservationReleasedIfSessionClosed(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	s := sessions[0]
	s.close()
	for range 64 {
		fixtureExpireWatchdog(actors[0])
		if len(s.writes) != 0 {
			t.Fatal("closed session accepted control request")
		}
		if len(m.controls[s]) != 0 {
			t.Fatal("closed session retained control Hop-by-Hop")
		}
	}
}

func TestFirstSendClearsCallerTAndRejectsInvalid(t *testing.T) {
	testDict := newTestDictionary(creditcontrol.Dictionary())

	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	request := outboundRequest("", "example.net")
	request.Header.CommandFlags |= diam.RetransmittedFlag
	result := sendAsync(m, context.Background(), request)
	sent := nextWrite(t, sessions[0])
	if sent.Header.CommandFlags&diam.RetransmittedFlag != 0 || request.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("first-send T handling changed caller or wire")
	}
	m.receiveAnswer(sessions[0], sent.Answer(diam.Success))
	<-result
	for _, bad := range []*diam.Message{nil, diam.NewRequest(diam.DeviceWatchdog, 0, testDict), outboundRequest("", "example.net").Answer(0)} {
		if _, err := m.Send(context.Background(), bad); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("invalid %v: %v", bad, err)
		}
	}
}

func TestConnectionLossFailsOverAndNoAlternateFails(t *testing.T) {
	for _, route := range [][]datatype.DiameterIdentity{{"a.example.net", "b.example.net"}, {"a.example.net"}} {
		t.Run(string(rune('0'+len(route))), func(t *testing.T) {
			m, _, sessions := outboundTestManager(t)
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: route}}); err != nil {
				t.Fatal(err)
			}
			result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
			first := nextWrite(t, sessions[0])
			sessions[0].close()
			if len(route) == 1 {
				if r := <-result; !errors.Is(r.err, ErrFailover) {
					t.Fatalf("no alternate = %+v", r)
				}
				return
			}
			second := nextWrite(t, sessions[1])
			if first.Header.EndToEndID != second.Header.EndToEndID || second.Header.CommandFlags&diam.RetransmittedFlag == 0 {
				t.Fatal("connection-loss retry changed E2E or omitted T")
			}
			m.receiveAnswer(sessions[1], second.Answer(diam.Success))
			if r := <-result; r.err != nil {
				t.Fatal(r.err)
			}
		})
	}
}

func TestAdmissionFailureLeavesFailoverOwnerAndDeadline(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	clock := &fakeClock{}
	m.cfg.Clock = clock
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	// Close A after the pending reservation but before queue admission.
	// A full queue leaves only the closed case selectable after the hook.
	sessions[0].writes = make(chan writeRequest, 1)
	sessions[0].writes <- writeRequest{msg: outboundRequest("", "example.net")}
	sessions[0].beforeAdmission = sessions[0].close
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	retry := nextWrite(t, sessions[1])
	select {
	case premature := <-result:
		t.Fatalf("Send returned while B owns request: %+v", premature)
	default:
	}
	clock.mu.Lock()
	armed := len(clock.timers)
	clock.mu.Unlock()
	if armed == 0 {
		t.Fatal("failover request has no deadline")
	}
	m.receiveAnswer(sessions[1], retry.Answer(diam.Success))
	if got := <-result; got.err != nil || got.answer == nil {
		t.Fatalf("failover result = %+v", got)
	}
}

func TestFixedDestinationDoesNotRerouteDuringClosePublication(t *testing.T) {
	m, _, sessions := outboundTestManager(t)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	sessions[0].close() // close can precede the actor's next published snapshot
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := m.Send(ctx, outboundRequest("a.example.net", "example.net")); !errors.Is(err, ErrUnableToDeliver) {
		t.Fatalf("fixed down destination = %v", err)
	}
	select {
	case w := <-sessions[1].writes:
		t.Fatalf("rerouted fixed request to B: %+v", w.msg.Header)
	default:
	}
}

type failingWriteConn struct{ *fakeConn }

func (c *failingWriteConn) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func (c *failingWriteConn) WriteStream([]byte, uint) (int, error) {
	return 0, errors.New("write failed")
}
func (c *failingWriteConn) WriteContext(context.Context, []byte) (int, error) {
	return 0, errors.New("write failed")
}
func (c *failingWriteConn) WriteStreamContext(context.Context, []byte, uint) (int, error) {
	return 0, errors.New("write failed")
}

func TestWriteErrorRetiresConnectionAndFailsOver(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	bad := m.newSession(&failingWriteConn{newFakeConn()}, actors[0], 8, false)
	actors[0].active, actors[0].i = bad, bad
	fixtureAuthenticated(actors[0])
	actors[0].publish(nil)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	second := nextWrite(t, sessions[1])
	if second.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("write error did not set T on alternate")
	}
	select {
	case <-bad.closed:
	default:
		t.Fatal("write-error connection remained open")
	}
	m.receiveAnswer(sessions[1], second.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestFailoverWriteErrorContinuesToThirdPeer(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	bad := m.newSession(&failingWriteConn{newFakeConn()}, actors[1], 8, false)
	actors[1].active, actors[1].i = bad, bad
	fixtureAuthenticated(actors[1])
	actors[1].publish(nil)
	cActor := &actor{m: m, cfg: PeerConfig{Host: "c.example.net"}, done: make(chan struct{}), events: make(chan event, 8), state: IOpen, snapshotValue: fixtureHealth(WatchdogOkay), meta: &smpeer.Metadata{OriginHost: "c.example.net", OriginRealm: "example.net", Applications: []uint32{4}}}
	cSession := &session{m: m, c: newFakeConn(), actor: cActor, gen: 9, writes: make(chan writeRequest, 8), closed: make(chan struct{})}
	cActor.active, cActor.i = cSession, cSession
	fixtureAuthenticated(cActor)
	cActor.publish(nil)
	close(cActor.done)
	m.peers["c.example.net"] = cActor
	t.Cleanup(cSession.close)
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net", "c.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	_ = nextWrite(t, sessions[0])
	actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
	third := nextWrite(t, cSession)
	if third.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("third attempt missing T")
	}
	m.receiveAnswer(cSession, third.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestFailoverRetainsOriginalRequestDeadline(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	clock := &fakeClock{}
	m.cfg.Clock = clock
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	_ = nextWrite(t, sessions[0])
	actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
	_ = nextWrite(t, sessions[1])
	clock.mu.Lock()
	count := len(clock.timers)
	clock.mu.Unlock()
	if count != 1 {
		t.Fatalf("failover installed %d request timers", count)
	}
	clock.fire()
	if r := <-result; !errors.Is(r.err, ErrRequestTimeout) {
		t.Fatalf("deadline result = %+v", r)
	}
}

func TestOneCompletionAcrossAnswersTimeoutAndCancel(t *testing.T) {
	for _, winner := range []string{"original", "alternate", "timeout", "cancel", "concurrent"} {
		t.Run(winner, func(t *testing.T) {
			m, actors, sessions := outboundTestManager(t)
			clock := &fakeClock{}
			m.cfg.Clock = clock
			if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := sendAsync(m, ctx, outboundRequest("", "example.net"))
			original := nextWrite(t, sessions[0])
			actors[0].publishWatchdog(WatchdogSuspect, errors.New("silent"))
			alternate := nextWrite(t, sessions[1])
			for {
				clock.mu.Lock()
				n := len(clock.timers)
				clock.mu.Unlock()
				if n > 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			actions := map[string]func(){
				"original":  func() { m.receiveAnswer(sessions[0], original.Answer(diam.Success)) },
				"alternate": func() { m.receiveAnswer(sessions[1], alternate.Answer(diam.Success)) },
				"timeout":   clock.fire,
				"cancel":    cancel,
			}
			if winner == "concurrent" {
				var wg sync.WaitGroup
				for _, action := range actions {
					wg.Add(1)
					go func(action func()) { defer wg.Done(); action() }(action)
				}
				wg.Wait()
			} else {
				actions[winner]()
			}
			var first sendResult
			select {
			case first = <-result:
			case <-time.After(time.Second):
				t.Fatal("no completion")
			}
			if winner == "original" || winner == "alternate" {
				if first.err != nil || first.answer == nil {
					t.Fatalf("answer winner = %+v", first)
				}
			}
			if winner == "timeout" && !errors.Is(first.err, ErrRequestTimeout) {
				t.Fatalf("timeout winner = %+v", first)
			}
			if winner == "cancel" && !errors.Is(first.err, context.Canceled) {
				t.Fatalf("cancel winner = %+v", first)
			}
			for _, action := range actions {
				action()
			}
			if len(m.pending) != 0 {
				t.Fatalf("completion retained pending: %v", m.pending)
			}
			select {
			case extra := <-result:
				t.Fatalf("duplicate completion %+v", extra)
			default:
			}
		})
	}
}

func TestManagerClosingUnsentReservationFailsOver(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	m.cfg.Clock = &fakeClock{}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	result := sendAsync(m, context.Background(), outboundRequest("", "example.net"))
	unsent := nextQueuedWrite(t, sessions[0])
	actors[0].stop(sm.DisconnectRebooting)
	alternate := nextWrite(t, sessions[1])
	// RFC 6733 §3: an unsent reservation removed at Closing was never
	// transmitted on the original peer, so its first transmission on the
	// alternate keeps End-to-End ID and new Hop-by-Hop ID with T clear.
	if alternate.Header.EndToEndID != unsent.Header.EndToEndID || alternate.Header.HopByHopID == unsent.Header.HopByHopID || alternate.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatalf("unsent failover changed first-transmission semantics: %+v", alternate.Header)
	}
	m.pendingMu.Lock()
	remaining := len(m.pending[sessions[0]])
	m.pendingMu.Unlock()
	if remaining != 0 {
		t.Fatal("Closing retained unsent original reservation")
	}
	m.receiveAnswer(sessions[1], alternate.Answer(diam.Success))
	select {
	case got := <-result:
		if got.err != nil || got.answer == nil {
			t.Fatalf("unsent failover did not complete: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("unsent failover stranded logical request")
	}
}

// A rejected first publication is an unsent leg, not transport failure. The
// writer must continue serving disconnect traffic while earlier requests drain.
type closingRejectedWriteConn struct {
	*fakeConn
	requests         *diam.PendingRequests
	entered, release chan struct{}
	wire             chan []byte
	applications     atomic.Int32
}

func (c *closingRejectedWriteConn) Write(b []byte) (int, error) { return c.WriteStream(b, 0) }
func (c *closingRejectedWriteConn) WriteContext(ctx context.Context, b []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return c.WriteStream(b, 0)
}
func (c *closingRejectedWriteConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return c.WriteStream(b, stream)
}
func (c *closingRejectedWriteConn) WriteStream(b []byte, _ uint) (int, error) {
	var header diam.Header
	if err := header.DecodeFromBytes(b); err != nil {
		return 0, err
	}
	if header.ApplicationID != 0 && header.CommandFlags&diam.RequestFlag != 0 {
		if c.applications.Add(1) == 2 {
			close(c.entered)
			<-c.release
			return 0, diam.ErrConnectionClosing
		}
		// This test transport's positive write is immediate; register its
		// completed publication before exposing the emitted frame to the peer.
		c.requests.BeginWrite(b)(true)
	}
	c.wire <- append([]byte(nil), b...)
	return len(b), nil
}

func TestManagerClosingPublicationRejectionKeepsSentRequest(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	m.cfg.Clock = &fakeClock{}
	s := sessions[0]
	c := &closingRejectedWriteConn{fakeConn: newFakeConn(), requests: new(diam.PendingRequests), entered: make(chan struct{}), release: make(chan struct{}), wire: make(chan []byte, 4)}
	s.c, s.requests = c, c.requests
	m.wg.Add(1)
	go s.writer()
	var released atomic.Bool
	unblock := func() {
		if released.CompareAndSwap(false, true) {
			close(c.release)
		}
	}
	t.Cleanup(unblock)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	first := sendAsync(m, ctx, outboundRequest("a.example.net", "example.net"))
	var sent *diam.Message
	select {
	case b := <-c.wire:
		var err error
		sent, err = diam.ReadMessage(bytes.NewReader(b), m.dictionary())
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("first application request was not sent")
	}
	second := sendAsync(m, ctx, outboundRequest("a.example.net", "example.net"))
	select {
	case <-c.entered:
	case <-time.After(time.Second):
		t.Fatal("second application request did not reach transport wait")
	}
	actors[0].stop(sm.DisconnectRebooting)
	unblock()
	select {
	case b := <-c.wire:
		dpr, err := diam.ReadMessage(bytes.NewReader(b), m.dictionary())
		if err != nil || dpr.Header.CommandCode != diam.DisconnectPeer {
			t.Fatalf("Closing publication rejection lost DPR: msg=%v err=%v", dpr, err)
		}
	case <-time.After(time.Second):
		t.Fatal("Closing publication rejection stopped disconnect writer")
	}
	if c.Closed() {
		t.Fatal("Closing publication rejection closed a draining transport")
	}
	m.receiveClosingAnswer(s, sent.Answer(diam.Success))
	if got := <-first; got.err != nil || got.answer == nil {
		t.Fatalf("publication rejection failed sent request: %+v", got)
	}
	if got := <-second; got.answer != nil || !errors.Is(got.err, ErrFailover) {
		t.Fatalf("unsent rejected request disposition=%+v", got)
	}
}
