package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/resource"
)

func TestRuntimeSharedAdmission(t *testing.T) {
	r, err := diam.NewRuntime(diam.ServerLimits{MaxConnections: 2, MaxPendingRequests: 1, SaturationPolicy: diam.RejectImmediately}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	settings := testSettings("local.example.net")
	m, err := New(Config{Runtime: r, Settings: settings, Dial: func(context.Context, Endpoint) (net.Conn, error) {
		t.Fatal("dial invoked at capacity")
		return nil, net.ErrClosed
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	accepted := make(chan diam.Conn, 2)
	var wg sync.WaitGroup
	defer wg.Wait()
	for i := range 2 {
		srv := &diam.Server{Dict: settings.Dict, OnNewConnection: func(c diam.Conn) { accepted <- c }}
		if i == 0 {
			if err = m.BindServer(srv); err != nil || srv.Runtime != r {
				t.Fatal(err)
			}
		} else {
			srv.Runtime = r
		}
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		l := &restartScriptListener{conn: a, closed: make(chan struct{})}
		defer func() { _ = srv.Close() }()
		wg.Go(func() { _ = srv.Serve(l) })
		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("listener stalled")
		}
	}
	ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1", Port: 3868}, diam.AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	srv := &diam.Server{Runtime: r}
	if _, err = srv.DialEndpoint(t.Context(), ep); !errors.Is(err, diam.ErrLimitReached) {
		t.Fatal(err)
	}
	if _, err = m.dialEndpoint(t.Context(), Endpoint{Address: "127.0.0.1:3868"}, nil, 1); !errors.Is(err, diam.ErrLimitReached) {
		t.Fatal(err)
	}
	if s := r.Stats(); s.ActiveConnections != 2 || s.Rejections[resource.Connections] != 2 {
		t.Fatal(s)
	}
	permit, err := r.ResourceController().Acquire(t.Context(), nil, resource.Pending, 1, resource.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Send(t.Context(), diam.NewRequest(272, 4, settings.Dict)); !errors.Is(err, diam.ErrLimitReached) {
		t.Fatal(err)
	}
	permit.Release()
}

type abortProbe struct {
	*fakeConn
	onClose func()
}

func (c *abortProbe) Close() { c.onClose(); c.fakeConn.Close() }
func TestRuntimeForcedAbortPool(t *testing.T) {
	r, err := diam.NewRuntime(diam.ServerLimits{MaxAbortWorkers: 4}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m := &Manager{abortPool: r.AbortPool(), sessions: make(map[diam.Conn]*session)}
	var active, peak atomic.Int32
	started := make(chan struct{}, 200)
	release := make(chan struct{})
	done := make(chan struct{}, 200)
	settings := testSettings("local.example.net")
	for range 200 {
		c := &abortProbe{newFakeConn(settings.Dict), func() {
			n := active.Add(1)
			for high := peak.Load(); n > high; high = peak.Load() {
				if peak.CompareAndSwap(high, n) {
					break
				}
			}
			started <- struct{}{}
			<-release
			active.Add(-1)
			done <- struct{}{}
		}}
		m.sessions[c] = &session{m: m, c: c, closed: make(chan struct{})}
	}
	m.forceClose()
	for range 4 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("abort worker stalled")
		}
	}
	close(release)
	for range 200 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("missing abort")
		}
	}
	if peak.Load() != 4 {
		t.Fatal(peak.Load())
	}
}

func TestRuntimeCustomTypedEndpointDialAdmission(t *testing.T) {
	r, err := diam.NewRuntime(diam.ServerLimits{
		MaxConnections:   1,
		SaturationPolicy: diam.RejectImmediately,
	}, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	permit, err := r.ResourceController().Acquire(t.Context(), nil, resource.Connections, 1, resource.Reject)
	if err != nil {
		t.Fatal(err)
	}
	defer permit.Release()
	ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1", Port: 3868}, diam.AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	var dialCalled atomic.Bool
	m, err := New(Config{
		Runtime:  r,
		Settings: testSettings("local.example.net"),
		Dial: func(context.Context, Endpoint) (net.Conn, error) {
			dialCalled.Store(true)
			return nil, errors.New("custom dial should not be called when runtime is full")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeManager(t, m, nil)
	a := &actor{m: m}
	if _, err := m.dialEndpoint(t.Context(), Endpoint{Endpoint: ep}, a, 1); !errors.Is(err, diam.ErrLimitReached) {
		t.Fatalf("dialEndpoint err=%v, want ErrLimitReached", err)
	}
	if dialCalled.Load() {
		t.Fatal("custom dial was invoked despite exhausted runtime connection capacity")
	}
}
