package sm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/logtest"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
)

// Keep the same wrapped connection identity for acceptance and every message.
type inlineMiddleware struct {
	*StateMachine
	active, returned atomic.Int32
}

func wrapInlineConn(c diam.Conn) diam.Conn { return unwrapTestConn{unwrapTestConn{c}} }

func (h *inlineMiddleware) HandleAccept(c diam.Conn) func() {
	return h.StateMachine.HandleAccept(wrapInlineConn(c))
}

func (h *inlineMiddleware) ServeDIAM(c diam.Conn, m *diam.Message) {
	if m.Header.CommandCode == diam.Accounting {
		release := m.BeginDispatch()
		defer release()
		h.active.Add(1)
		defer func() {
			h.active.Add(-1)
			h.returned.Add(1)
		}()
	}
	h.StateMachine.ServeDIAM(wrapInlineConn(c), m)
}

type inlinePipe struct {
	*protocolWire
	server *diam.Server
	mw     *inlineMiddleware
}

func newInlinePipe(t *testing.T, limit int, cfg Settings, options ...func(*diam.Server)) *inlinePipe {
	t.Helper()
	d := newSMTestDictionary(dict.Base())
	cfg.OriginHost, cfg.OriginRealm = serverSettings.OriginHost, serverSettings.OriginRealm
	cfg.HostIPAddresses = []datatype.Address{localhostAddress}
	cfg.Dict = d
	cfg.AcctApplicationID = []*diam.AVP{diam.NewAVP(avp.AcctApplicationID, avp.Mbit, 0, datatype.Unsigned32(diam.BASE_ACCOUNTING_APP_ID))}
	sm := mustNewStateMachine(t, &cfg)
	// Changing Settings after construction must not affect either dispatch decision.
	sm.Settings().InlineApplicationDispatch = !cfg.InlineApplicationDispatch
	mw := &inlineMiddleware{StateMachine: sm}
	opened := make(chan diam.Conn, 1)
	srv := &diam.Server{
		Dict: d, Handler: plainHandlerWrapper{plainHandlerWrapper{mw}},
		MaxConcurrentHandlers: limit, MaxQueuedHandlers: 1,
		OnNewConnection: func(c diam.Conn) { opened <- wrapInlineConn(c) },
		Logger:          logtest.New().Logger(),
	}
	for _, option := range options {
		option(srv)
	}
	ln := &watchdogPipeListener{accepted: make(chan net.Conn, 1), closed: make(chan struct{})}
	local, remote := net.Pipe()
	ln.accepted <- local
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = remote.Close()
		_ = srv.Close()
		if err := <-done; err != nil && err != diam.ErrServerClosed {
			t.Error(err)
		}
	})
	if err := remote.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c := protocolGenerationAwait(t, opened)
	synctest.Wait()
	return &inlinePipe{&protocolWire{sm: sm, conn: c, peer: remote}, srv, mw}
}

func (p *inlinePipe) read(t *testing.T) *diam.Message {
	t.Helper()
	m, err := diam.ReadMessage(p.peer, p.conn.Dictionary())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (p *inlinePipe) handshake(t *testing.T) {
	t.Helper()
	p.send(t, regressionCER(t, p.conn.Dictionary(), diam.BASE_ACCOUNTING_APP_ID))
	if a := p.read(t); !testResultCode(a, diam.Success) {
		t.Fatalf("CEA = %v", a)
	}
	synctest.Wait()
}

func inlineACR(c diam.Conn) *diam.Message {
	m := diam.NewRequest(diam.Accounting, diam.BASE_ACCOUNTING_APP_ID, c.Dictionary())
	for _, a := range baseSessionRequest(diam.Accounting).AVP {
		m.AddAVP(a)
	}
	return m
}

// RFC 6733 §9.7.2. Echo the session and record identifiers from the ACR.
func inlineACA(req *diam.Message, cfg *Settings) *diam.Message {
	a := req.Answer(diam.Success)
	a.InsertAVP(req.AVP[0])
	a.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, cfg.OriginHost))
	a.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm))
	for _, v := range req.AVP {
		if v.Code == avp.AccountingRecordType || v.Code == avp.AccountingRecordNumber {
			a.AddAVP(v)
		}
	}
	return a
}

// Write through the native request tracker and return the peer's matching ACA.
func (p *inlinePipe) pendingACA(t *testing.T) *diam.Message {
	t.Helper()
	req := inlineACR(p.conn)
	done := make(chan error, 1)
	go func() { _, err := req.WriteTo(p.conn); done <- err }()
	m := p.read(t)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return inlineACA(m, clientSettings)
}

func TestInlineApplicationMiddleware(t *testing.T) {
	for _, inline := range []bool{false, true} {
		for _, cmd := range []string{"ACR", "ACA"} {
			t.Run(fmt.Sprintf("%s/inline=%t", cmd, inline), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := newInlinePipe(t, 4, Settings{InlineApplicationDispatch: inline, ValidateRequests: true})
					p.handshake(t)
					release := make(chan struct{})
					unblock := sync.OnceFunc(func() { close(release) })
					defer unblock()
					seen := make(chan bool, 1)
					p.sm.HandleFunc(cmd, func(diam.Conn, *diam.Message) {
						<-release
						seen <- p.mw.active.Load() == 1
					})
					m := inlineACR(p.conn)
					if cmd == "ACA" {
						m = p.pendingACA(t)
					}
					if err := m.ValidateOutgoing(); err != nil {
						t.Fatal(err)
					}
					p.send(t, m)
					synctest.Wait()
					unblock()
					if got := protocolGenerationAwait(t, seen); got != inline {
						t.Errorf("middleware active before callback return = %t, want %t", got, inline)
					}
					synctest.Wait()
					if p.mw.active.Load() != 0 || p.mw.returned.Load() != 1 {
						t.Fatal("middleware cleanup did not run exactly once")
					}
				})
			})
		}
	}
}

func TestInlineApplicationLimit(t *testing.T) {
	for _, limit := range []int{0, -1, 1, 4, 15, 16, 32} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newInlinePipe(t, limit, Settings{InlineApplicationDispatch: true, AllowUntrackedAnswers: true})
				p.handshake(t)
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var active, peak, calls atomic.Int32
				handle := func(diam.Conn, *diam.Message) {
					n := active.Add(1)
					defer active.Add(-1)
					for prev := peak.Load(); n > prev && !peak.CompareAndSwap(prev, n); prev = peak.Load() {
					}
					calls.Add(1)
					<-release
				}
				p.sm.HandleFunc("ACR", handle)
				p.sm.HandleFunc("ACA", handle)
				const total = 36
				// Send more than the worker limit and queue depth, mixing both
				// directions. A later DWR cannot pass a frame waiting for a slot.
				var wire []byte
				for i := range total + 1 {
					m := diam.NewRequest(diam.Accounting, diam.BASE_ACCOUNTING_APP_ID, p.conn.Dictionary())
					if i == total {
						m = regressionDWR(t)
					} else if i%2 == 1 {
						m = m.Answer(diam.Success)
					}
					b, err := m.Serialize()
					if err != nil {
						t.Fatal(err)
					}
					wire = append(wire, b...)
				}
				writeSMErrorWire(t, p.peer, wire)
				synctest.Wait()
				want := max(limit, 1)
				if limit < 0 {
					want = total
				}
				if got := int(active.Load()); got != want {
					t.Fatalf("blocked callbacks = %d, want %d", got, want)
				}
				if limit > 0 && p.sm.acceptedCore(p.conn, nil, false).controlReplyExec != nil {
					t.Error("DWR bypassed a blocked application frame")
				}
				unblock()
				if a := p.read(t); a.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(a, diam.Success) {
					t.Fatalf("expected DWA after saturation, got %v", a)
				}
				synctest.Wait()
				if int(peak.Load()) != want || calls.Load() != total || p.mw.returned.Load() != total {
					t.Fatalf("peak=%d calls=%d returns=%d", peak.Load(), calls.Load(), p.mw.returned.Load())
				}
			})
		})
	}
}

// RFC 6733 §5.4. The first DPR must pass a saturated application worker.
// Admission has been released, but the committed request is still in flight.
func TestInlineApplicationDPR(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true})
		p.handshake(t)
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		p.sm.HandleFunc("ACR", func(diam.Conn, *diam.Message) { <-release })
		p.send(t, inlineACR(p.conn))
		synctest.Wait()
		if p.mw.active.Load() != 1 {
			t.Fatal("request did not hold its dispatch slot")
		}
		dpr := acceptedDPR(t)
		for _, want := range []uint32{diam.UnableToComply, diam.Success} {
			p.send(t, dpr)
			if a := p.read(t); a.Header.CommandCode != diam.DisconnectPeer || a.Header.HopByHopID != dpr.Header.HopByHopID || !testResultCode(a, want) {
				t.Fatalf("DPA = %v, want %d", a, want)
			}
			unblock()
			synctest.Wait()
		}
	})
}

func TestInlineApplicationDiscard(t *testing.T) {
	for _, path := range []string{"PreCER", "Closing", "REOPEN", "malformed"} {
		t.Run(path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true, ValidateRequests: path == "malformed"})
				p.sm.HandleFunc("ACR", func(diam.Conn, *diam.Message) { t.Error("discarded request reached callback") })
				switch path {
				case "Closing":
					p.handshake(t)
					enterContractClosing(t, p.protocolWire, false, time.Minute)
				case "REOPEN":
					// Only managed peers normally supply recovery history. Seed
					// the responder before CER to exercise RFC 3539 Appendix A.
					s := p.sm.acceptedCore(p.conn, nil, false)
					core, err := protocol.New(protocol.Config{
						Connection: s.id, Role: protocol.Responder, Local: p.sm.capabilities(p.conn, nil), Dictionary: p.conn.Dictionary(),
						Watchdog: true, WatchdogInterval: time.Hour, Recovery: true, Hooks: true,
					})
					if err != nil {
						t.Fatal(err)
					}
					s.mu.Lock()
					s.core = core
					s.mu.Unlock()
					s.apply(protocol.Input{Kind: protocol.Start})
					p.handshake(t)
					if got := s.snapshot().Watchdog().State; got != "REOPEN" {
						t.Fatalf("watchdog state=%s", got)
					}
				case "malformed":
					p.handshake(t)
				}
				request := inlineACR(p.conn)
				if path == "malformed" {
					request.DeleteAVP(avp.AccountingRecordNumber, 0)
				}
				p.send(t, request)
				if path == "malformed" {
					if a := p.read(t); !testResultCode(a, diam.MissingAVP) {
						t.Fatalf("malformed ACR answer = %v", a)
					}
				}
				synctest.Wait()
				if p.mw.active.Load() != 0 || p.mw.returned.Load() != 1 {
					t.Fatalf("middleware active=%d returns=%d", p.mw.active.Load(), p.mw.returned.Load())
				}
			})
		})
	}
}

// RFC 6733 §§3, 6.2.1. Consume ownership before calling the handler, even
// when a duplicate arrives while that handler is still running.
func TestInlineApplicationAnswerOwnership(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("untracked=%t", allow), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newInlinePipe(t, 4, Settings{InlineApplicationDispatch: true, AllowUntrackedAnswers: allow})
				p.handshake(t)
				release := make(chan struct{})
				defer close(release)
				var calls atomic.Int32
				tracker := pendingRequests(p.conn)
				p.sm.HandleFunc("ACA", func(_ diam.Conn, m *diam.Message) {
					if tracker.MatchAnswer(m, false) {
						t.Error("answer ownership still pending at callback entry")
					}
					calls.Add(1)
					<-release
				})
				aca := p.pendingACA(t)
				for _, field := range []*uint32{&aca.Header.HopByHopID, &aca.Header.EndToEndID} {
					*field ^= 1
					p.send(t, aca)
					*field ^= 1
					synctest.Wait()
					if !tracker.MatchAnswer(aca, false) {
						t.Fatal("wrong ID consumed ownership")
					}
				}
				if allow {
					if calls.Load() != 2 {
						t.Fatalf("untracked callbacks=%d, want 2", calls.Load())
					}
					return
				}
				if calls.Load() != 0 {
					t.Fatal("untracked answer reached handler")
				}
				p.send(t, aca)
				p.send(t, aca)
				synctest.Wait()
				if calls.Load() != 1 || tracker.HasPending() || p.mw.returned.Load() != 3 {
					t.Fatalf("callbacks=%d pending=%t middleware returns=%d", calls.Load(), tracker.HasPending(), p.mw.returned.Load())
				}
			})
		})
	}
}

func TestInlineApplicationUnwind(t *testing.T) {
	for _, mode := range []string{"panic", "Goexit"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true})
				p.handshake(t)
				var calls atomic.Int32
				p.sm.HandleFunc("ACR", func(diam.Conn, *diam.Message) {
					if calls.Add(1) == 1 {
						if mode == "Goexit" {
							runtime.Goexit()
						}
						panic("synthetic application failure")
					}
				})
				p.send(t, inlineACR(p.conn))
				p.send(t, inlineACR(p.conn))
				synctest.Wait()
				s := p.sm.acceptedCore(p.conn, nil, false)
				if calls.Load() != 2 || p.mw.active.Load() != 0 || p.mw.returned.Load() != 2 || s.runningHandlers.Load() != 0 {
					t.Fatalf("callbacks=%d active=%d returns=%d running=%d", calls.Load(), p.mw.active.Load(), p.mw.returned.Load(), s.runningHandlers.Load())
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if err := p.server.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestInlineApplicationShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true})
		p.handshake(t)
		aca := p.pendingACA(t)
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		p.sm.HandleFunc("ACR", func(diam.Conn, *diam.Message) { <-release })
		var answered atomic.Bool
		p.sm.HandleFunc("ACA", func(diam.Conn, *diam.Message) { answered.Store(true) })
		p.send(t, inlineACR(p.conn))
		p.send(t, aca)
		synctest.Wait()
		if answered.Load() || p.mw.active.Load() != 1 {
			t.Fatal("answer bypassed the ordinary worker limit")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- p.server.Shutdown(ctx) }()
		synctest.Wait()
		if !answered.Load() || pendingRequests(p.conn).HasPending() {
			t.Fatal("shutdown failed to reclassify the waiting matched answer")
		}
		select {
		case err := <-done:
			t.Fatalf("shutdown returned before request completed: %v", err)
		default:
		}
		unblock()
		if err := protocolGenerationAwait(t, done); err != nil {
			t.Fatal(err)
		}
	})
}

func TestInlineApplicationClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 4, Settings{InlineApplicationDispatch: true})
		cfg := cloneTestSettings(clientSettings2, p.conn.Dictionary())
		cfg.InlineApplicationDispatch = true
		cli := &Client{Handler: mustNewStateMachine(t, cfg), Dict: cfg.Dict, MaxConcurrentHandlers: 1, AcctApplicationID: p.sm.cfg.AcctApplicationID}
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		var answered, started atomic.Bool
		cli.Handler.HandleFunc("ACR", func(diam.Conn, *diam.Message) { started.Store(true); <-release })
		cli.Handler.HandleFunc("ACA", func(diam.Conn, *diam.Message) { answered.Store(true) })
		p.sm.HandleFunc("ACR", func(c diam.Conn, m *diam.Message) {
			if _, err := inlineACA(m, p.sm.cfg).WriteTo(c); err != nil {
				t.Error(err)
			}
		})
		c, err := cli.NewConn(p.peer, "server.example:3868")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := inlineACR(p.conn).WriteTo(p.conn); err != nil {
			t.Fatal(err)
		}
		if _, err := inlineACR(c).WriteTo(c); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !started.Load() || answered.Load() || !pendingRequests(c).HasPending() {
			t.Fatal("dialed request and answer did not share the sole worker")
		}
		unblock()
		synctest.Wait()
		s := cli.Handler.acceptedCore(c, nil, false)
		if !answered.Load() || pendingRequests(c).HasPending() || s.reqExec != nil || s.ansExec != nil {
			t.Fatal("dialed ACA did not complete inline")
		}
	})
}

func TestInlineApplicationBaseAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true, AllowUntrackedAnswers: true})
		p.handshake(t)
		release := make(chan struct{})
		defer close(release)
		var started atomic.Bool
		p.sm.HandleFunc("DWA", func(diam.Conn, *diam.Message) { started.Store(true); <-release })
		p.send(t, acceptedDWA(t, regressionDWR(t), diam.Success))
		synctest.Wait()
		s := p.sm.acceptedCore(p.conn, nil, false)
		if !started.Load() || s.ansExec == nil {
			t.Fatal("registered DWA handler bypassed the answer executor")
		}
		// Application-ID zero alone does not designate a control message.
		p.sm.HandleFunc("ALL", func(diam.Conn, *diam.Message) { <-release })
		p.send(t, diam.NewRequest(diam.Accounting, 0, p.conn.Dictionary()))
		synctest.Wait()
		if p.mw.active.Load() != 1 || s.reqExec != nil {
			t.Fatal("application with ID zero ran asynchronously")
		}
	})
}

func TestInlineApplicationControlReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true})
		p.handshake(t)
		var handled atomic.Bool
		p.sm.HandleFunc("ACR", func(diam.Conn, *diam.Message) { handled.Store(true) })
		// Block the first DWA in net.Pipe.Write. More DWRs than the control
		// worker minimum must leave the reader able to dispatch the ACR.
		const count = 18
		for range count {
			p.send(t, regressionDWR(t))
		}
		p.send(t, inlineACR(p.conn))
		synctest.Wait()
		exec := p.sm.acceptedCore(p.conn, nil, false).controlReplyExec
		if !handled.Load() || exec == nil {
			t.Fatal("blocked DWA prevented independent application dispatch")
		}
		running, queued := exec.Stats()
		_, capacity := exec.Limits()
		if running != 1 || queued != count-1 || queued > capacity {
			t.Fatalf("DWA workers=%d queue=%d/%d", running, queued, capacity)
		}
		for range count {
			if m := p.read(t); m.Header.CommandCode != diam.DeviceWatchdog || !testResultCode(m, diam.Success) {
				t.Fatalf("DWA = %v", m)
			}
		}
	})
}

func TestInlineApplicationWriteClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true})
		p.handshake(t)
		guard := deferWriteClose(p.conn)
		defer guard.Release()
		if err := p.conn.Connection().SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := inlineACR(p.conn).WriteTo(p.conn); err == nil {
			t.Fatal("expected expired write to fail")
		}
		if p.conn.Closed() {
			t.Fatal("failed write closed transport before guard release")
		}
		guard.Release()
		if !p.conn.Closed() {
			t.Fatal("guard did not release pending close")
		}
	})
}

func TestInlineApplicationDisconnectSignals(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(fmt.Sprintf("local=%t", local), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				p := newInlinePipe(t, 1, Settings{InlineApplicationDispatch: true}, func(s *diam.Server) {
					s.Handler = finalDPAGate{s.Handler, entered, release}
				})
				p.handshake(t)
				done, err := p.sm.BeginDisconnect(p.conn, DisconnectBusy, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				dpr := p.read(t)
				dpa := protocolDPA(dpr, diam.Success)
				setWireIdentity(t, dpa, avp.OriginHost, string(clientSettings.OriginHost))
				setWireIdentity(t, dpa, avp.OriginRealm, string(clientSettings.OriginRealm))
				p.send(t, dpa)
				protocolGenerationAwait(t, entered)
				// Hold DPA before admission. Only explicit local closure may
				// overtake the final answer (RFC 6733 §5.4).
				if local {
					p.conn.Close()
					if err := protocolGenerationAwait(t, done); !errors.Is(err, ErrDisconnectClosed) {
						t.Fatalf("local close = %v", err)
					}
					return
				}
				_ = p.peer.Close()
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("EOF overtook DPA: %v", err)
				default:
				}
				unblock()
				if err := protocolGenerationAwait(t, done); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
