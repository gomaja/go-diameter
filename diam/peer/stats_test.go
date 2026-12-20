package peer

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
)

func TestManagerStatsDuplicateActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		m := duplicateManager(t, &DuplicateSuppressionConfig{MaxWaiters: 1}, func(c diam.Conn, req *diam.Message) {
			<-release
			if _, err := duplicateAnswer(req).WriteToContext(req.Context(), c); err != nil {
				t.Error(err)
			}
		})
		c := duplicatePipe(t, m, duplicateClient)
		for hop := uint32(1); hop <= 3; hop++ {
			write(t, c, duplicateRequest(hop, 123, duplicateClient))
			synctest.Wait()
		}
		checkDuplicateAnswer(t, read(t, c), 3, 123, diam.UnableToComply)
		synctest.Wait()
		stats := m.Stats()
		d := stats.Duplicates
		if stats.TotalPeers != 1 || stats.OpenPeers != 1 || stats.EligiblePeers != 1 || stats.ActiveSessions != 1 || d.Entries != 1 || d.InFlight != 1 || d.Waiters != 1 || d.WaiterRejections != 1 || d.Hits != 2 || d.Misses != 1 {
			t.Fatal(stats)
		}
		p := m.Peers()[0]
		if p.ConnectionID == 0 || p.Transport != diam.TCP || p.LastAuthenticatedAt.IsZero() || p.ActiveHandlers == 0 {
			t.Fatal(p)
		}
		close(release)
		for range 2 {
			if code(t, read(t, c)) != diam.Success {
				t.Fatal("failed answer")
			}
		}
		synctest.Wait()
		d = m.Stats().Duplicates
		if d.Waiters != 0 || d.InFlight != 0 || d.Replays != 1 || d.RetainedBytes == 0 {
			t.Fatal(d)
		}
		m.duplicates.mu.Lock()
		m.duplicates.expire(m.now().Add(5 * time.Minute))
		m.duplicates.mu.Unlock()
		if d = m.Stats().Duplicates; d.Entries != 0 || d.Evictions != 1 || d.RetainedBytes != 0 {
			t.Fatal(d)
		}
	})
}

func TestManagerObserverCapabilitiesAndEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := testSettings("server.example.test")
		settings.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(5))}
		var events []diam.Event
		m, err := New(Config{Settings: settings, Observer: diam.ObserverFunc(func(e diam.Event) {
			events = append(events, e)
			if e.Kind == diam.EventCapabilitiesStarted {
				panic("private callback failure")
			}
		})})
		if err != nil {
			t.Fatal(err)
		}
		srv := &diam.Server{Dict: m.dictionary()}
		t.Cleanup(func() { closeManager(t, m, srv) })
		if err = m.BindServer(srv); err != nil {
			t.Fatal(err)
		}
		if err = m.AddPeer(PeerConfig{Host: duplicateClient}); err != nil {
			t.Fatal(err)
		}
		duplicatePipe(t, m, duplicateClient)
		synctest.Wait()
		p := m.Peers()[0]
		if !p.Eligible || m.Stats().ObserverFailures != 1 {
			t.Fatal(p, m.Stats())
		}
		for _, kind := range []diam.EventKind{diam.EventCapabilitiesStarted, diam.EventCapabilitiesCompleted, diam.EventPeerStateChanged, diam.EventPeerEligible} {
			found := false
			for _, e := range events {
				if e.Kind == kind && e.ConnectionID == p.ConnectionID {
					found = true
				}
			}
			if !found {
				t.Errorf("missing %s in %v", kind, events)
			}
		}
	})
}

func TestManagerRuntimeObserverEnablesSafeLogging(t *testing.T) {
	rt, err := diam.NewRuntime(diam.ServerLimits{}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	rt.Observer = diam.ObserverFunc(func(diam.Event) {})
	m, err := New(Config{
		Settings: testSettings("server.example.test"),
		Runtime:  rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManager(t, m, nil) })
	if m.cfg.LogMode != diam.SafeStructuredLog {
		t.Fatalf("LogMode = %v, want SafeStructuredLog", m.cfg.LogMode)
	}
}
