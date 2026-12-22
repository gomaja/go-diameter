package peer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/sm"
)

const duplicateClient = "client.example.test"

func duplicateManager(t *testing.T, cfg *DuplicateSuppressionConfig, handler diam.HandlerFunc) *Manager {
	t.Helper()
	return duplicateManagerWithLimits(t, cfg, handler, Limits{})
}

func duplicateManagerWithLimits(t *testing.T, cfg *DuplicateSuppressionConfig, handler diam.HandlerFunc, limits Limits) *Manager {
	t.Helper()
	return duplicateManagerWithObserver(t, cfg, handler, limits, nil)
}

func duplicateManagerWithObserver(t *testing.T, cfg *DuplicateSuppressionConfig, handler diam.HandlerFunc, limits Limits, observer diam.Observer) *Manager {
	t.Helper()
	settings := testSettings("server.example.test")
	settings.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5)), diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))}
	m, err := New(Config{Settings: settings, Limits: limits, DuplicateSuppression: cfg, Observer: observer})
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Dict: m.dictionary()}
	t.Cleanup(func() { closeManager(t, m, srv) })
	if err := m.BindServer(srv); err != nil {
		t.Fatal(err)
	}
	if err := m.AddPeer(PeerConfig{Host: duplicateClient}); err != nil {
		t.Fatal(err)
	}
	m.HandleIdx(diam.CommandIndex{AppID: 5, Code: 65244, Request: true}, handler)
	return m
}

func duplicateHandshake(t *testing.T, m *Manager, remote net.Conn, host string) {
	t.Helper()
	settings := testBase(host)
	settings.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5)), diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4))}
	cer, err := base.BuildCER(m.dictionary(), settings)
	if err != nil {
		t.Fatal(err)
	}
	write(t, remote, cer)
	if cea := read(t, remote); cea.Header.CommandCode != diam.CapabilitiesExchange || code(t, cea) != diam.Success {
		t.Fatalf("CEA = %v", cea)
	}
}

func duplicatePipe(t *testing.T, m *Manager, host string) net.Conn {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	c, err := m.server.NewConn(local)
	if err != nil {
		t.Fatal(err)
	}
	if m.acceptConnection(c) == nil {
		t.Fatal("connection rejected")
	}
	duplicateHandshake(t, m, remote, host)
	return remote
}

func duplicateRequest(hop, end uint32, host string) *diam.Message {
	r := diam.NewMessage(65244, diam.RequestFlag|diam.ProxiableFlag, 5, hop, end, nil)
	r.Header.EndToEndID = end
	r.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(host)))
	r.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.test")))
	return r
}

func duplicateAnswer(req *diam.Message) *diam.Message {
	ans := req.Answer(diam.Success)
	if sid := findTopLevelAVP(req, avp.SessionID); sid != nil {
		ans.InsertAVP(sid)
	}
	ans.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.test")))
	ans.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
	return ans
}

func duplicateCounter(t *testing.T, calls *atomic.Int32) diam.HandlerFunc {
	return func(c diam.Conn, req *diam.Message) {
		calls.Add(1)
		if _, err := duplicateAnswer(req).WriteTo(c); err != nil {
			t.Error(err)
		}
	}
}

func checkDuplicateAnswer(t *testing.T, ans *diam.Message, hop, end, result uint32) {
	t.Helper()
	checkDuplicateResponse(t, ans, duplicateRequest(hop, end, duplicateClient), result)
}

func checkDuplicateResponse(t *testing.T, ans, req *diam.Message, result uint32) {
	t.Helper()
	hop, end := req.Header.HopByHopID, req.Header.EndToEndID
	flags := req.Header.CommandFlags & diam.ProxiableFlag
	if result >= 3000 && result < 4000 {
		flags |= diam.ErrorFlag
	}
	// RFC 6733 §6.2, Verified Erratum 4887.
	host, realm := findTopLevelAVP(ans, avp.OriginHost), findTopLevelAVP(ans, avp.OriginRealm)
	if host == nil || realm == nil || host.Data != datatype.DiameterIdentity("server.example.test") || realm.Data != datatype.DiameterIdentity("example.net") {
		t.Fatalf("wrong local origins: %v", ans)
	}
	if sid := findTopLevelAVP(req, avp.SessionID); sid != nil && (ans.AVP[0].Code != avp.SessionID || ans.AVP[0].Data != sid.Data) {
		t.Fatalf("Session-Id missing or misplaced: %v", ans)
	}
	h := ans.Header
	if h.ApplicationID != req.Header.ApplicationID || h.CommandCode != req.Header.CommandCode || h.HopByHopID != hop || h.EndToEndID != end ||
		h.CommandFlags != flags || code(t, ans) != result {
		t.Fatalf("answer = %v, want hop %d end %d result %d", ans, hop, end, result)
	}
}

func TestDuplicateIssue192(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second uint8
		end           uint32
		host          string
		want          int32
	}{
		{"reproducer", 0, diam.RetransmittedFlag, 123, duplicateClient, 1},
		{"disabled", 0, diam.RetransmittedFlag, 123, duplicateClient, 2},
		{"reversed", diam.RetransmittedFlag, 0, 123, duplicateClient, 1},
		{"clear", 0, 0, 123, duplicateClient, 1},
		{"zero", 0, 0, 0, duplicateClient, 1},
		{"case", 0, 0, 123, "CLIENT.example.test", 1},
		{"root-dot", 0, 0, 123, duplicateClient + ".", 2},
		{"independent", 0, 0, 123, "other.example.test", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := &DuplicateSuppressionConfig{}
				if tc.name == "disabled" {
					cfg = nil
				}
				var calls atomic.Int32
				m := duplicateManager(t, cfg, duplicateCounter(t, &calls))
				c := duplicatePipe(t, m, duplicateClient)
				first := duplicateRequest(1, tc.end, duplicateClient)
				first.Header.CommandFlags |= tc.first
				write(t, c, first)
				checkDuplicateAnswer(t, read(t, c), 1, tc.end, diam.Success)
				synctest.Wait()
				second := duplicateRequest(2, tc.end, tc.host)
				second.Header.CommandFlags |= tc.second
				write(t, c, second)
				checkDuplicateAnswer(t, read(t, c), 2, tc.end, diam.Success)
				synctest.Wait()
				if calls.Load() != tc.want {
					t.Fatalf("handler calls = %d, want %d", calls.Load(), tc.want)
				}
			})
		})
	}
}

func (d *duplicateSuppressor) waiterCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.waiters
}

func TestDuplicateConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const waiters = 32
		var calls atomic.Int32
		release := make(chan struct{})
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxWaiters: waiters}, func(c diam.Conn, req *diam.Message) {
			calls.Add(1)
			<-release
			if _, err := duplicateAnswer(req).WriteToContext(req.Context(), c); err != nil {
				t.Error(err)
			}
		})
		c := duplicatePipe(t, m, duplicateClient)
		for hop := uint32(1); hop <= waiters+1; hop++ {
			r := duplicateRequest(hop, 123, duplicateClient)
			if hop%2 == 0 {
				r.Header.CommandFlags |= diam.RetransmittedFlag
			}
			write(t, c, r)
			synctest.Wait()
		}
		if m.duplicates.waiterCount() != waiters || calls.Load() != 1 {
			t.Errorf("waiters=%d calls=%d", m.duplicates.waiterCount(), calls.Load())
		}
		write(t, c, duplicateRequest(100, 123, duplicateClient))
		checkDuplicateAnswer(t, read(t, c), 100, 123, diam.UnableToComply)
		close(release)
		seen := map[uint32]bool{}
		for range waiters + 1 {
			ans := read(t, c)
			hop := ans.Header.HopByHopID
			if hop == 0 || hop > waiters+1 || seen[hop] {
				t.Fatalf("unexpected HBH %d", hop)
			}
			seen[hop] = true
			checkDuplicateAnswer(t, ans, hop, 123, diam.Success)
		}
		synctest.Wait()
		if calls.Load() != 1 || m.duplicates.waiterCount() != 0 || m.activeHandlers.Load() != 0 || m.duplicates.bytes != len(m.duplicates.expiry[0].answer) {
			t.Fatal("duplicate execution or leaked waiter, handler or replay buffer")
		}
	})
}

func TestDuplicateRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		m := duplicateManager(t, &DuplicateSuppressionConfig{}, duplicateCounter(t, &calls))
		c := duplicatePipe(t, m, duplicateClient)
		roundTrip := func(c net.Conn, hop, result uint32) {
			t.Helper()
			write(t, c, duplicateRequest(hop, 123, duplicateClient))
			checkDuplicateAnswer(t, read(t, c), hop, 123, result)
			synctest.Wait()
		}
		roundTrip(c, 1, diam.Success)
		_ = c.Close()
		awaitState(t, m, Closed)
		c = duplicatePipe(t, m, duplicateClient)
		// Recover the existing registration through the watchdog REOPEN state.
		for range 3 {
			if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			probe, err := diam.ReadMessage(c, m.dictionary())
			if err != nil {
				t.Fatal(err)
			}
			dwa, err := base.BuildDWA(probe, testBase(duplicateClient))
			if err != nil {
				t.Fatal(err)
			}
			write(t, c, dwa)
			synctest.Wait()
		}
		roundTrip(c, 2, diam.Success)
		_ = c.Close()
		awaitState(t, m, Closed)
		if err := m.RemovePeer(t.Context(), duplicateClient); err != nil {
			t.Fatal(err)
		}
		if err := m.AddPeer(PeerConfig{Host: duplicateClient}); err != nil {
			t.Fatal(err)
		}
		roundTrip(duplicatePipe(t, m, duplicateClient), 3, diam.UnableToComply)
		if calls.Load() != 1 {
			t.Fatalf("handler calls=%d", calls.Load())
		}
	})
}

func duplicateProxy(state string) *diam.AVP {
	return diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("relay.example.test")),
		diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString(state)),
	}})
}

func TestDuplicateRelay(t *testing.T) {
	for _, mode := range []string{"registration", "shared", "other", "denied", "unbounded"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &DuplicateSuppressionConfig{}
			if mode != "registration" {
				cfg.Authorize = func(_ diam.Conn, r *diam.Message) (string, bool) {
					if r.Header.HopByHopID == 3 {
						switch mode {
						case "denied":
							return "", false
						case "other":
							return "other", true
						case "unbounded":
							return strings.Repeat("x", 257), true
						}
					}
					return "shared", true
				}
			}
			var calls atomic.Int32
			m := duplicateManager(t, cfg, duplicateCounter(t, &calls))
			const relay = "relay.example.test"
			if err := m.AddPeer(PeerConfig{Host: relay}); err != nil {
				t.Fatal(err)
			}
			c := duplicatePipe(t, m, duplicateClient)
			other := duplicatePipe(t, m, relay)
			first := duplicateRequest(1, 123, "origin.example.test")
			first.AddAVP(duplicateProxy("private-one"))
			first.AddAVP(diam.NewAVP(avp.RouteRecord, avp.Mbit, 0, datatype.DiameterIdentity(duplicateClient)))
			write(t, c, first)
			checkDuplicateAnswer(t, read(t, c), 1, 123, diam.Success)
			for _, hop := range []uint32{2, 3} {
				want := uint32(diam.Success)
				if hop == 3 {
					c = other
					switch mode {
					case "registration", "other":
						want = diam.UnableToComply
					case "denied", "unbounded":
						want = diam.AuthorizationRejected
					}
				}
				r := duplicateRequest(hop, 123, "origin.example.test")
				r.AddAVP(duplicateProxy("retry-A"))
				r.AddAVP(duplicateProxy("retry-B-longer"))
				write(t, c, r)
				ans := read(t, c)
				checkDuplicateAnswer(t, ans, hop, 123, want)
				wire, err := ans.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				i, j := bytes.Index(wire, []byte("retry-A")), bytes.Index(wire, []byte("retry-B-longer"))
				if bytes.Contains(wire, []byte("private-one")) || i < 0 || j <= i {
					t.Fatalf("incorrect proxy path %x", wire)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("handler calls=%d", calls.Load())
			}
		})
	}
}

func TestDuplicateInvalidOrigin(t *testing.T) {
	var calls atomic.Int32
	m := duplicateManager(t, &DuplicateSuppressionConfig{}, duplicateCounter(t, &calls))
	c := duplicatePipe(t, m, duplicateClient)
	for _, tc := range []struct {
		name   string
		host   string
		result uint32
	}{
		{"missing", "", diam.MissingAVP}, {"malformed", "-bad.example", diam.InvalidAVPValue},
		{"repeated", duplicateClient, diam.AVPOccursTooManyTimes}, {"vendor", "", diam.MissingAVP}, {"nested", "", diam.MissingAVP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := duplicateRequest(1, 123, tc.host)
			if tc.host == "" {
				r.AVP = r.AVP[1:]
			}
			switch tc.name {
			case "repeated":
				r.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("second.example.test")))
			case "vendor":
				r.AddAVP(diam.NewAVP(avp.OriginHost, 0, 77, datatype.DiameterIdentity(duplicateClient)))
			case "nested":
				r.AddAVP(diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(duplicateClient))}}))
			}
			write(t, c, r)
			ans := read(t, c)
			checkDuplicateAnswer(t, ans, 1, 123, tc.result)
			want := tc.host
			if tc.name == "repeated" {
				want = "second.example.test"
			}
			failed := duplicateFailedAVP(t, ans)
			if failed.Code != avp.OriginHost || failed.Flags != avp.Mbit || !bytes.Equal(failed.Data.Serialize(), []byte(want)) {
				t.Fatalf("failed origin = %v, want %q", failed, want)
			}
		})
	}
	r := duplicateRequest(1, 123, duplicateClient)
	r.AVP[0].Data = datatype.UTF8String(duplicateClient)
	if _, result, _ := duplicateOrigin(r); result != diam.InvalidAVPValue || calls.Load() != 0 {
		t.Fatalf("result=%d calls=%d", result, calls.Load())
	}
}

func TestDuplicateCollision(t *testing.T) {
	var calls atomic.Int32
	m := duplicateManager(t, &DuplicateSuppressionConfig{}, duplicateCounter(t, &calls))
	m.HandleIdx(diam.ALL_CMD_INDEX, duplicateCounter(t, &calls))
	c := duplicatePipe(t, m, duplicateClient)
	first := duplicateRequest(1, 123, duplicateClient)
	write(t, c, first)
	checkDuplicateAnswer(t, read(t, c), 1, 123, diam.Success)
	for _, change := range []func(*diam.Message){
		func(r *diam.Message) { r.Header.CommandCode++ },
		func(r *diam.Message) { r.Header.ApplicationID = 4 },
		func(r *diam.Message) { r.Header.CommandFlags &^= diam.ProxiableFlag },
		func(r *diam.Message) {
			r.AddAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("different")))
		},
		func(r *diam.Message) {
			r.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("different.test")))
		},
		func(r *diam.Message) { r.AddAVP(diam.NewAVP(avp.RouteRecord, 0, 77, datatype.OctetString("payload"))) },
	} {
		r := duplicateRequest(2, 123, duplicateClient)
		change(r)
		write(t, c, r)
		checkDuplicateResponse(t, read(t, c), r, diam.UnableToComply)
	}
	write(t, c, first)
	checkDuplicateAnswer(t, read(t, c), 1, 123, diam.Success)
	if calls.Load() != 1 {
		t.Fatalf("handler calls=%d", calls.Load())
	}
}

func TestDuplicateHandlerExit(t *testing.T) {
	for _, outcome := range []string{"panic", "goexit", "silent", "oversized", "twice", "panic-after-answer"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := &DuplicateSuppressionConfig{}
				if outcome == "oversized" {
					cfg.MaxAnswerBytes = diam.HeaderLength
				}
				var calls atomic.Int32
				release := make(chan struct{})
				var saved diam.Conn
				m := duplicateManager(t, cfg, func(c diam.Conn, r *diam.Message) {
					calls.Add(1)
					saved = c
					<-release
					switch outcome {
					case "panic":
						panic("before answer")
					case "goexit":
						runtime.Goexit()
					case "silent":
						return
					}
					if _, err := duplicateAnswer(r).WriteTo(c); err != nil {
						t.Error(err)
					}
					if outcome == "panic-after-answer" {
						panic("after answer")
					}
					if _, err := r.Answer(diam.UnableToComply).WriteTo(c); !errors.Is(err, ErrInvalidRequest) {
						t.Errorf("second write=%v", err)
					}
				})
				c := duplicatePipe(t, m, duplicateClient)
				first := duplicateRequest(1, 123, duplicateClient)
				write(t, c, first)
				synctest.Wait()
				write(t, c, duplicateRequest(2, 123, duplicateClient))
				synctest.Wait()
				if m.duplicates.waiterCount() != 1 {
					t.Error("follower did not wait")
				}
				close(release)
				replay := outcome == "twice" || outcome == "panic-after-answer"
				if replay || outcome == "oversized" {
					checkDuplicateAnswer(t, read(t, c), 1, 123, diam.Success)
				}
				if replay {
					checkDuplicateAnswer(t, read(t, c), 2, 123, diam.Success)
				}
				synctest.Wait()
				if _, err := duplicateAnswer(first).WriteTo(saved); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("unsealed connection: %v", err)
				}
				write(t, c, duplicateRequest(3, 123, duplicateClient))
				if replay {
					checkDuplicateAnswer(t, read(t, c), 3, 123, diam.Success)
				}
				synctest.Wait()
				d := m.duplicates
				if stats := d.stats(); stats.InFlight != 0 || stats.Entries != 1 || len(d.expiry) != 1 || d.expiry[0].heapIdx != 0 || (stats.Replayable == 1) != replay || stats.Tombstones+stats.Replayable != 1 {
					t.Fatalf("completion after %s: %+v", outcome, stats)
				}
				if calls.Load() != 1 || d.waiterCount() != 0 || m.activeHandlers.Load() != 0 || (d.expiry[0].state == duplicateReady) != replay || (!replay && d.bytes != 0) {
					t.Fatalf("calls=%d waiters=%d active=%d bytes=%d state=%d", calls.Load(), d.waiterCount(), m.activeHandlers.Load(), d.bytes, d.expiry[0].state)
				}
			})
		})
	}
}

func TestDuplicateWaitCancellation(t *testing.T) {
	for _, reason := range []string{"timeout", "clock", "app-removed", "context", "session", "manager", "lease", "revoked", "refreshed", "retired", "replaced", "slow-leader", "authorization"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var allowed atomic.Bool
				allowed.Store(true)
				cfg := &DuplicateSuppressionConfig{WaitTimeout: time.Minute, Authorize: func(diam.Conn, *diam.Message) (string, bool) { return "scope", allowed.Load() }}
				if reason == "slow-leader" {
					cfg.TTL = time.Second
				}
				var clock Clock
				if reason == "clock" {
					clock = &fakeClock{}
				}
				m, err := New(Config{Settings: testSettings("server.example.test"), Clock: clock, DuplicateSuppression: cfg})
				if err != nil {
					t.Fatal(err)
				}
				defer closeManager(t, m, nil)
				a := &actor{m: m, done: make(chan struct{}), leaseStop: make(chan struct{})}
				if reason == "lease" || reason == "refreshed" || reason == "app-removed" {
					a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{4, 5}}, expires: time.Now().Add(time.Second)})
				}
				wire := &duplicateTestConn{fakeConn: newFakeConn()}
				defer wire.Close()
				s := &session{m: m, actor: a, c: wire, closed: make(chan struct{})}
				s.handlerConn = &requestHandlerConn{Conn: wire, s: s}
				d := m.duplicates
				release := make(chan struct{})
				var calls atomic.Int32
				h := diam.HandlerFunc(func(c diam.Conn, r *diam.Message) {
					calls.Add(1)
					<-release
					_, _ = duplicateAnswer(r).WriteTo(c)
				})
				go d.serve(s, h, duplicateRequest(1, 123, duplicateClient))
				synctest.Wait()
				r := duplicateRequest(2, 123, duplicateClient)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r.SetContext(ctx)
				go d.serve(s, h, r)
				synctest.Wait()
				if d.waiterCount() != 1 {
					t.Error("no waiter")
				}
				early := true
				switch reason {
				case "app-removed":
					early = false
					a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{4}}, expires: time.Now().Add(time.Hour)})
				case "clock":
					fc := clock.(*fakeClock)
					if fc.timerCount() != 1 || fc.timers[0].duration != cfg.WaitTimeout {
						t.Error("wrong wait timer")
					}
					fc.fire()
				case "timeout":
					time.Sleep(time.Minute)
				case "context":
					cancel()
				case "session":
					close(s.closed)
				case "manager":
					if err := m.Close(t.Context(), sm.DisconnectRebooting); err != nil {
						t.Error(err)
					}
				case "lease":
					time.Sleep(time.Second)
				case "revoked":
					close(a.leaseStop)
				case "retired":
					early = false
					s.retired.Store(true)
				case "replaced":
					early = false
					a.activeSession.Store(&session{})
				case "refreshed":
					early = false
					a.discovery.Store(&discoveryState{spec: Discovery{ApplicationIDs: []uint32{4, 5}}, expires: time.Now().Add(time.Hour)})
					time.Sleep(time.Second)
				case "slow-leader":
					early = false
					time.Sleep(time.Second)
				case "authorization":
					early = false
					allowed.Store(false)
				}
				synctest.Wait()
				if (d.waiterCount() == 0) != early {
					t.Errorf("waiters before handler returned=%d", d.waiterCount())
				}
				close(release)
				synctest.Wait()
				var want int32
				if reason == "refreshed" || reason == "authorization" || reason == "slow-leader" {
					want = 1
					ans, err := diam.ReadMessage(bytes.NewReader(wire.wire), m.dictionary())
					if err != nil {
						t.Fatal(err)
					}
					result := uint32(diam.Success)
					if reason == "authorization" {
						result = diam.AuthorizationRejected
					}
					checkDuplicateAnswer(t, ans, 2, 123, result)
				}
				if d.waiterCount() != 0 || calls.Load() != 1 || wire.writes.Load() != want {
					t.Fatalf("waiters=%d calls=%d writes=%d", d.waiterCount(), calls.Load(), wire.writes.Load())
				}
			})
		})
	}
}

type duplicateTestConn struct {
	*fakeConn
	writes atomic.Int32
	wire   []byte
	stream uint
}

func (c *duplicateTestConn) WriteStreamContext(ctx context.Context, b []byte, stream uint) (int, error) {
	c.writes.Add(1)
	c.stream = stream
	c.wire = bytes.Clone(b)
	return c.fakeConn.WriteStreamContext(ctx, b, stream)
}

func TestDuplicateBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		size := duplicateAnswer(duplicateRequest(1, 1, duplicateClient)).Len()
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxEntries: 2, MaxBytes: size, MaxAnswerBytes: size, TTL: 10 * time.Second}, duplicateCounter(t, &calls))
		c := duplicatePipe(t, m, duplicateClient)
		d := m.duplicates
		send := func(id, result uint32) {
			t.Helper()
			write(t, c, duplicateRequest(id, id, duplicateClient))
			if result != 0 {
				checkDuplicateAnswer(t, read(t, c), id, id, result)
			}
			synctest.Wait()
		}
		send(1, diam.Success)
		time.Sleep(time.Second)
		send(2, diam.Success)
		if d.bytes != size || d.entries[duplicateKey{duplicateClient, 1}].state != duplicateNoReplay || d.entries[duplicateKey{duplicateClient, 2}].state != duplicateReady {
			t.Fatal("oldest answer was not demoted")
		}
		send(1, 0)
		send(3, diam.UnableToComply)
		r := duplicateRequest(4, 4, duplicateClient)
		r.AddAVP(diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("server.example.test")))
		write(t, c, r)
		checkDuplicateAnswer(t, read(t, c), 4, 4, diam.TooBusy)
		if calls.Load() != 2 || len(d.entries) != 2 {
			t.Fatal("capacity displaced live identity")
		}
		time.Sleep(9 * time.Second)
		send(1, diam.Success)
		if calls.Load() != 3 || d.expiry[0].key.end != 2 || d.answers.Front().Value.(*duplicateEntry).key.end != 1 || d.bytes != size {
			t.Fatal("absolute TTL or FIFO invariant violated")
		}
		send(1, diam.Success)
		if calls.Load() != 3 || d.bytes != 0 {
			t.Fatal("exclusive replay leaked bytes")
		}
	})
}

func TestDuplicateActiveBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		size := duplicateAnswer(duplicateRequest(1, 123, duplicateClient)).Len()
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxEntries: 1, MaxBytes: 2 * size, MaxAnswerBytes: size}, duplicateCounter(t, &calls))
		c := duplicatePipe(t, m, duplicateClient)
		d := m.duplicates
		// Hold each physical write at the pipe while checking the reservation.
		write(t, c, duplicateRequest(1, 123, duplicateClient))
		synctest.Wait()
		if d.bytes != size || d.pinnedBytes != size || d.answerBytes != 0 || len(d.expiry) != 0 {
			t.Fatal("missing active capture reservation")
		}
		write(t, c, duplicateRequest(2, 234, duplicateClient))
		synctest.Wait()
		checkDuplicateAnswer(t, read(t, c), 1, 123, diam.Success)
		checkDuplicateAnswer(t, read(t, c), 2, 234, diam.UnableToComply)
		synctest.Wait()
		r := duplicateRequest(3, 123, duplicateClient)
		r.AddAVP(duplicateProxy("too large"))
		write(t, c, r)
		synctest.Wait()
		if d.bytes != size || m.activeHandlers.Load() != 0 {
			t.Fatal("oversized reconstruction wrote or leaked bytes")
		}
		write(t, c, duplicateRequest(4, 123, duplicateClient))
		synctest.Wait()
		if d.bytes != 2*size || d.pinnedBytes != size || d.answerBytes != size {
			t.Fatalf("active replay bytes=%d", d.bytes)
		}
		checkDuplicateAnswer(t, read(t, c), 4, 123, diam.Success)
		synctest.Wait()
		if d.bytes != size || calls.Load() != 1 {
			t.Fatal("replay reservation leaked or second leader ran")
		}
	})
}

func TestDuplicateConfig(t *testing.T) {
	settings := testSettings("server.example.test")
	for _, cfg := range []DuplicateSuppressionConfig{
		{TTL: -1}, {WaitTimeout: -1}, {MaxEntries: -1}, {MaxBytes: -1}, {MaxAnswerBytes: -1}, {MaxWaiters: -1},
		{MaxAnswerBytes: 19}, {MaxAnswerBytes: diam.MaxMessageLength + 1}, {MaxAnswerBytes: 21, MaxBytes: 20}, {MaxBytes: 1024},
	} {
		if m, err := New(Config{Settings: settings, DuplicateSuppression: &cfg}); err == nil {
			closeManager(t, m, nil)
			t.Errorf("accepted %+v", cfg)
		}
	}
	for _, timeout := range []time.Duration{0, time.Minute} {
		cfg := &DuplicateSuppressionConfig{}
		m, err := New(Config{Settings: settings, Timers: Timers{Request: timeout}, DuplicateSuppression: cfg})
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxWaiters = 1
		got := m.duplicates.cfg
		if got.TTL != 4*time.Minute || got.WaitTimeout != m.cfg.Timers.Request || got.MaxEntries != 16384 || got.MaxBytes != 32<<20 || got.MaxAnswerBytes != 64<<10 || got.MaxWaiters != 1024 || m.cfg.DuplicateSuppression == cfg {
			t.Errorf("defaults or config copy: %+v", got)
		}
		closeManager(t, m, nil)
	}
}

func (*duplicateTestConn) OutboundStreams() uint16 { return 3 }

type duplicateReader struct {
	io.Reader
	r *bytes.Reader
}

func (r *duplicateReader) ReadMessage(b []byte) (int, diam.MessageInfo, error) {
	n, e := r.r.Read(b)
	return n, diam.MessageInfo{Stream: 5, PPID: 46}, e
}
func (*duplicateReader) WriteMessage(context.Context, []byte, diam.MessageInfo) (int, error) {
	panic("unexpected write")
}

func TestDuplicateCaptureAndRecovery(t *testing.T) {
	m, err := New(Config{Settings: testSettings("server.example.test"), DuplicateSuppression: &DuplicateSuppressionConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	a := &actor{m: m, done: make(chan struct{})}
	a.snapshotValue = fixtureHealth(WatchdogInitial)
	broken := &shortWriteConn{newFakeConn()}
	defer broken.Close()
	s := &session{m: m, actor: a, c: broken, closed: make(chan struct{})}
	s.handlerConn = &requestHandlerConn{Conn: broken, s: s}
	r := duplicateRequest(1, 123, duplicateClient)
	ans, err := duplicateAnswer(r).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	h := diam.HandlerFunc(func(c diam.Conn, _ *diam.Message) {
		calls++
		if c.(*recordingConn).Unwrap() != s.handlerConn {
			t.Fatal("capture bypasses handler connection")
		}
		for _, index := range []int{0, 3, 7, 11, 15, 19, 27} {
			bad := bytes.Clone(ans)
			bad[index] ^= 0xff
			if n, err := c.Write(bad); n != 0 || !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("invalid byte %d accepted: n=%d err=%v", index, n, err)
			}
		}
		for _, bad := range [][]byte{ans[:10], append(bytes.Clone(ans), ans...), r.Header.Serialize()} {
			if _, err := c.WriteStreamContext(t.Context(), bad, 1); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("bad frame: %v", err)
			}
		}
		for _, writeRaw := range []func([]byte) (int, error){
			c.Write, func(b []byte) (int, error) { return c.WriteStream(b, 1) },
			func(b []byte) (int, error) { return c.WriteContext(t.Context(), b) },
			func(b []byte) (int, error) { return c.WriteStreamContext(t.Context(), b, 1) },
		} {
			reject := func(b []byte) {
				t.Helper()
				if n, err := writeRaw(b); n != 0 || !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("invalid frame accepted %x: n=%d err=%v", b, n, err)
				}
			}
			for _, mask := range []byte{diam.RequestFlag, diam.RetransmittedFlag, diam.ProxiableFlag, 1, 2, 4, 8, diam.ErrorFlag} {
				bad := bytes.Clone(ans)
				bad[4] ^= mask
				reject(bad)
			}
			bad := bytes.Clone(ans)
			binary.BigEndian.PutUint32(bad[28:32], diam.TooBusy)
			reject(bad)
			bad[4] |= diam.ErrorFlag
			binary.BigEndian.PutUint32(bad[20:24], avp.AuthApplicationID)
			reject(bad)
		}
		if n, err := c.WriteContext(t.Context(), ans); !errors.Is(err, io.ErrShortWrite) || n != len(ans)-1 {
			t.Fatalf("write=%d err=%v", n, err)
		}
		clear(ans)
	})
	m.duplicates.serve(s, h, r)
	if !broken.Closed() || calls != 1 {
		t.Fatal("short write did not retire the transport")
	}
	next := &duplicateTestConn{fakeConn: newFakeConn()}
	defer next.Close()
	replacement := &session{m: m, actor: a, c: next, gen: 2, closed: make(chan struct{})}
	replacement.handlerConn = &requestHandlerConn{Conn: next, s: replacement}
	b, err := duplicateRequest(2, 123, duplicateClient).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	retry, err := diam.ReadMessage(&duplicateReader{r: bytes.NewReader(b)}, m.dictionary())
	if err != nil {
		t.Fatal(err)
	}
	m.duplicates.serve(replacement, h, retry)
	got, err := diam.ReadMessage(bytes.NewReader(next.wire), m.dictionary())
	if err != nil {
		t.Fatal(err)
	}
	checkDuplicateAnswer(t, got, 2, 123, diam.Success)
	if calls != 1 || retry.MessageStream() != 5 || next.stream != 2 {
		t.Fatalf("calls=%d stream=%d retry=%d", calls, next.stream, retry.MessageStream())
	}
}

func TestDuplicateBoundedExpiry(t *testing.T) {
	now := time.Now()
	d := &duplicateSuppressor{entries: make(map[duplicateKey]*duplicateEntry), cfg: DuplicateSuppressionConfig{MaxBytes: 40 * diam.HeaderLength}}
	for id := range uint32(40) {
		e := &duplicateEntry{key: duplicateKey{end: id}, ready: make(chan struct{}), heapIdx: -1}
		d.insert(e)
		var answer []byte
		if id%2 == 0 {
			if !d.reserve(diam.HeaderLength, now, nil) {
				t.Fatal("capture failed")
			}
			answer = make([]byte, diam.HeaderLength)
		}
		d.complete(e, answer, now)
	}
	// Zero internal TTL expires immediately. Ties follow publication order.
	d.expire(now)
	if len(d.entries) != 24 || d.expiry[0].key.end != 16 || d.bytes != 12*diam.HeaderLength {
		t.Fatalf("first batch: %+v", d.stats())
	}
	d.expire(now)
	d.expire(now)
	if len(d.entries) != 0 || d.answers.Len() != 0 || len(d.expiry) != 0 || d.bytes != 0 || d.stats().Expirations != 40 {
		t.Fatalf("expired state retained: %+v", d.stats())
	}
}

func TestDuplicateFingerprint(t *testing.T) {
	fingerprint := func(fields ...*diam.AVP) [32]byte {
		t.Helper()
		r := duplicateRequest(1, 123, duplicateClient)
		r.AVP = append(r.AVP, fields...)
		sum, err := duplicateFingerprint(r, duplicateClient)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	text := func(value string) *diam.AVP {
		return diam.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(value))
	}
	group := func(child *diam.AVP) *diam.AVP {
		return diam.NewAVP(65530, 0, 0, &diam.GroupedAVP{AVP: []*diam.AVP{child}})
	}
	field := text("flags")
	before := fingerprint(field)
	field.Flags |= 0x1f
	if before != fingerprint(field) {
		t.Fatal("reserved flags changed fingerprint")
	}
	for _, flag := range []byte{avp.Mbit, avp.Pbit, avp.Vbit} {
		field.Flags ^= flag
		if before == fingerprint(field) {
			t.Fatalf("ignored %x", flag)
		}
		field.Flags ^= flag
	}
	nilGroup := group(text("child"))
	nilGroup.Data = (*diam.GroupedAVP)(nil)
	r := duplicateRequest(1, 123, duplicateClient)
	r.AVP = append(r.AVP, nilGroup)
	if _, err := duplicateFingerprint(r, duplicateClient); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("typed nil group: %v", err)
	}
	long := strings.Repeat("x", 8192)
	if fingerprint(text(long+"a")) == fingerprint(text(long+"b")) ||
		fingerprint(text("a"), text("bc")) == fingerprint(text("ab"), text("c")) ||
		fingerprint(text("a"), text("b")) == fingerprint(text("b"), text("a")) ||
		fingerprint(group(duplicateProxy("one"))) == fingerprint(group(duplicateProxy("two"))) {
		t.Fatal("lost value, boundary, order or nested payload")
	}
}

func duplicateFailedAVP(t *testing.T, ans *diam.Message) *diam.AVP {
	t.Helper()
	f := findTopLevelAVP(ans, avp.FailedAVP)
	if f == nil {
		t.Fatal("missing Failed-AVP")
	}
	g, ok := f.Data.(*diam.GroupedAVP)
	if !ok || len(g.AVP) != 1 {
		t.Fatalf("Failed-AVP = %v", f)
	}
	return g.AVP[0]
}

func TestDuplicateQueuedRetrySlowLeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		m := duplicateManagerWithLimits(t, &DuplicateSuppressionConfig{TTL: 2 * time.Second}, func(c diam.Conn, r *diam.Message) {
			if calls.Add(1) == 1 {
				time.Sleep(3 * time.Second)
			}
			if _, err := duplicateAnswer(r).WriteTo(c); err != nil {
				t.Error(err)
			}
		}, Limits{HandlersPerConnection: 1})
		c := duplicatePipe(t, m, duplicateClient)
		write(t, c, duplicateRequest(1, 123, duplicateClient))
		synctest.Wait()
		time.Sleep(time.Second)
		write(t, c, duplicateRequest(2, 123, duplicateClient))
		synctest.Wait()
		d := m.duplicates
		if !d.entries[duplicateKey{duplicateClient, 123}].expires.IsZero() || d.waiterCount() != 0 {
			t.Error("entry expires in flight or retry bypassed queue")
		}
		time.Sleep(2 * time.Second)
		for _, hop := range []uint32{1, 2} {
			checkDuplicateAnswer(t, read(t, c), hop, 123, diam.Success)
		}
		synctest.Wait()
		if calls.Load() != 1 || !d.expiry[0].expires.Equal(m.clockNow().Add(2*time.Second)) {
			t.Fatal("retention did not start at completion")
		}
		time.Sleep(2 * time.Second)
		write(t, c, duplicateRequest(3, 123, duplicateClient))
		checkDuplicateAnswer(t, read(t, c), 3, 123, diam.Success)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("completed entry did not expire")
		}
	})
}

func TestDuplicateRemovePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxWaiters: 1, Authorize: func(diam.Conn, *diam.Message) (string, bool) { return "shared", true }}, func(c diam.Conn, r *diam.Message) {
			calls.Add(1)
			<-release
			if _, err := duplicateAnswer(r).WriteTo(c); err != nil {
				t.Error(err)
			}
		})
		if err := m.AddPeer(PeerConfig{Host: staticHost}); err != nil {
			t.Fatal(err)
		}
		leader := duplicatePipe(t, m, duplicateClient)
		follower := duplicatePipe(t, m, staticHost)
		write(t, leader, duplicateRequest(1, 123, duplicateClient))
		synctest.Wait()
		write(t, follower, duplicateRequest(2, 123, duplicateClient))
		synctest.Wait()
		if m.duplicates.waiterCount() != 1 {
			t.Error("retry did not wait")
		}
		start := time.Now()
		done := removeAsync(m, t.Context())
		synctest.Wait()
		if m.duplicates.waiterCount() != 0 {
			t.Error("retiring peer held waiter slot")
		}
		staticDPA(t, follower, staticDPR(t, follower, sm.DisconnectDoNotWantToTalkToYou))
		if err := staticResult(t, done); err != nil || time.Since(start) != 0 {
			t.Errorf("removal took %s: %v", time.Since(start), err)
		}
		close(release)
		checkDuplicateAnswer(t, read(t, leader), 1, 123, diam.Success)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("duplicate handler execution")
		}
	})
}

func TestDuplicateProtectedSource(t *testing.T) {
	for _, name := range []string{"plain", "proxy"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				size := duplicateAnswer(duplicateRequest(1, 1, duplicateClient)).Len()
				retry := duplicateRequest(3, 1, duplicateClient)
				extra := 0
				if name == "proxy" {
					p := duplicateProxy("retry")
					extra = p.Len()
					retry.AddAVP(p)
				}
				m := duplicateManager(t, &DuplicateSuppressionConfig{MaxBytes: 2*size + extra, MaxAnswerBytes: size + extra}, duplicateCounter(t, &calls))
				c := duplicatePipe(t, m, duplicateClient)
				for _, id := range []uint32{1, 2} {
					write(t, c, duplicateRequest(id, id, duplicateClient))
					checkDuplicateAnswer(t, read(t, c), id, id, diam.Success)
					synctest.Wait()
				}
				write(t, c, retry)
				ans := read(t, c)
				checkDuplicateAnswer(t, ans, 3, 1, diam.Success)
				synctest.Wait()
				d := m.duplicates
				if ans.Len() != size+extra || calls.Load() != 2 || d.entries[duplicateKey{duplicateClient, 1}].state != duplicateReady || d.entries[duplicateKey{duplicateClient, 2}].state != duplicateNoReplay || d.bytes != size {
					t.Fatal("replay did not preserve source and demote newer answer")
				}
			})
		})
	}
}

func TestDuplicateCreditControl(t *testing.T) {
	var calls atomic.Int32
	h := duplicateCounter(t, &calls)
	m := duplicateManager(t, &DuplicateSuppressionConfig{}, h)
	m.HandleIdx(diam.CommandIndex{AppID: 4, Code: 272, Request: true}, diam.HandlerFunc(func(c diam.Conn, req *diam.Message) {
		calls.Add(1)
		ans := duplicateAnswer(req)
		for _, code := range []uint32{avp.AuthApplicationID, avp.CCRequestType, avp.CCRequestNumber} {
			ans.AddAVP(findTopLevelAVP(req, code))
		}
		if _, err := ans.WriteTo(c); err != nil {
			t.Error(err)
		}
	}))
	c := duplicatePipe(t, m, duplicateClient)
	for _, hop := range []uint32{1, 2, 3} {
		r := duplicateRequest(hop, 123, duplicateClient)
		r.Header.ApplicationID, r.Header.CommandCode = 4, 272
		r.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("client.example.test;1;2")))
		r.AddAVP(diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net")))
		r.AddAVP(diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(4)))
		r.AddAVP(diam.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String("test@example.net")))
		r.AddAVP(diam.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(1)))
		r.AddAVP(diam.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0)))
		want := uint32(diam.Success)
		if hop > 1 {
			r.Header.CommandFlags |= diam.RetransmittedFlag
		}
		if hop == 3 {
			r.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("second.example.test")))
			want = diam.AVPOccursTooManyTimes
		}
		write(t, c, r)
		ans := read(t, c)
		checkDuplicateResponse(t, ans, r, want)
		if _, err := ans.DictionarySnapshot().FindCommand(4, 272); err != nil {
			t.Fatal(err)
		}
		if hop == 3 && duplicateFailedAVP(t, ans).Data != datatype.DiameterIdentity("second.example.test") {
			t.Fatal("wrong excess origin")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("duplicate Credit-Control execution")
	}
}

func duplicateSession(t *testing.T, cfg *DuplicateSuppressionConfig) (*session, *duplicateTestConn) {
	t.Helper()
	m, err := New(Config{Settings: testSettings("server.example.test"), DuplicateSuppression: cfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManager(t, m, nil) })
	a := &actor{m: m, done: make(chan struct{})}
	wire := &duplicateTestConn{fakeConn: newFakeConn()}
	t.Cleanup(wire.Close)
	s := &session{m: m, actor: a, c: wire, closed: make(chan struct{})}
	s.handlerConn = &requestHandlerConn{Conn: wire, s: s}
	return s, wire
}

func TestDuplicateAuthorizeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, wire := duplicateSession(t, &DuplicateSuppressionConfig{Authorize: func(diam.Conn, *diam.Message) (string, bool) { cancel(); return "", false }})
	r := duplicateRequest(1, 123, duplicateClient)
	r.SetContext(ctx)
	var calls atomic.Int32
	s.m.duplicates.serve(s, duplicateCounter(t, &calls), r)
	if wire.writes.Load() != 0 || calls.Load() != 0 || len(s.m.duplicates.entries) != 0 {
		t.Fatal("cancelled authorization admitted or answered request")
	}
}

func TestDuplicateInvalidProxy(t *testing.T) {
	for _, name := range []string{"vendor-zero", "nil", "typed-nil", "malformed", "unaligned"} {
		t.Run(name, func(t *testing.T) {
			s, wire := duplicateSession(t, &DuplicateSuppressionConfig{})
			var calls atomic.Int32
			r := duplicateRequest(1, 123, duplicateClient)
			p := duplicateProxy("state")
			want := uint32(diam.InvalidAVPValue)
			switch name {
			case "vendor-zero":
				p.Flags |= avp.Vbit
				want = diam.InvalidAVPBits
			case "nil":
				p.Data = nil
			case "typed-nil":
				p.Data = (*diam.GroupedAVP)(nil)
			case "malformed":
				p.Data = datatype.Grouped{0, 0, 0, 33, 0, 0, 0, 20}
			case "unaligned":
				p.Data = datatype.Grouped{1, 2, 3}
			}
			r.AVP = append(r.AVP, p)
			s.m.duplicates.serve(s, duplicateCounter(t, &calls), r)
			if calls.Load() != 0 || len(s.m.duplicates.entries) != 0 || wire.writes.Load() != 1 {
				t.Fatalf("calls=%d entries=%d writes=%d", calls.Load(), len(s.m.duplicates.entries), wire.writes.Load())
			}
			ans, err := diam.ReadMessage(bytes.NewReader(wire.wire), s.m.dictionary())
			if err != nil {
				t.Fatal(err)
			}
			checkDuplicateResponse(t, ans, r, want)
			f := duplicateFailedAVP(t, ans)
			if f.Code != p.Code || f.Flags != p.Flags || f.VendorID != 0 || findTopLevelAVP(ans, avp.ProxyInfo) != nil {
				t.Fatalf("wrong evidence: %v", ans)
			}
			if name == "vendor-zero" && !bytes.Equal(f.Data.Serialize(), p.Data.Serialize()) {
				t.Fatalf("failed payload changed: %x", f.Data.Serialize())
			}
		})
	}
}

func TestDuplicateRawProxy(t *testing.T) {
	s, wire := duplicateSession(t, &DuplicateSuppressionConfig{})
	var calls atomic.Int32
	h := duplicateCounter(t, &calls)
	s.m.duplicates.serve(s, h, duplicateRequest(1, 123, duplicateClient))
	retry := duplicateRequest(2, 123, duplicateClient)
	p := duplicateProxy("abc")
	g := p.Data.(*diam.GroupedAVP)
	nested := duplicateProxy("nested")
	g.AddAVP(nested)
	clean := g.Serialize()
	for _, child := range g.AVP {
		child.Flags |= 0x1f
	}
	for _, child := range nested.Data.(*diam.GroupedAVP).AVP {
		child.Flags |= 0x1f
	}
	raw := datatype.Grouped(g.Serialize())
	original := bytes.Clone(raw)
	p.Data = raw
	p.Flags |= 0x1f
	retry.AddAVP(p)
	s.m.duplicates.serve(s, h, retry)
	ans, err := diam.ReadMessage(bytes.NewReader(wire.wire), s.m.dictionary())
	if err != nil {
		t.Fatal(err)
	}
	checkDuplicateResponse(t, ans, retry, diam.Success)
	got := findTopLevelAVP(ans, avp.ProxyInfo)
	if got == nil || got.Flags != avp.Mbit || !bytes.Equal(got.Data.Serialize(), clean) || !bytes.Equal(raw, original) || calls.Load() != 1 {
		t.Fatalf("raw proxy replay = %v", got)
	}
}
