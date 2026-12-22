package peer

import (
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
)

func accountingRuntime(t *testing.T, l diam.ServerLimits) *diam.Runtime {
	t.Helper()
	r, err := diam.NewRuntime(l, diam.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestManagerRuntimeOwnership(t *testing.T) {
	r, other := accountingRuntime(t, diam.ServerLimits{}), accountingRuntime(t, diam.ServerLimits{})
	private := diam.ServerLimits{MaxConnections: 1}
	ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1", Port: 3868}, diam.AllowUnprotectedDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		manager, server *diam.Runtime
		limits          diam.ServerLimits
	}{
		{"server only", nil, r, diam.ServerLimits{}},
		{"private only", nil, nil, private},
		{"manager only", r, nil, diam.ServerLimits{}},
		{"private with manager", r, nil, private},
		{"different", r, other, diam.ServerLimits{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := New(Config{Settings: testSettings("local.example.net"), Runtime: tc.manager})
			if err != nil {
				t.Fatal(err)
			}
			defer closeManager(t, m, nil)
			srv := &diam.Server{Runtime: tc.server, Limits: tc.limits, Dict: m.dictionary()}
			err = m.BindServer(srv)
			if tc.name == "manager only" {
				if err != nil || srv.Runtime != r {
					t.Fatalf("runtime inheritance: %v", err)
				}
			} else if err == nil || srv.Handler != nil {
				t.Errorf("BindServer accepted conflict: %v", err)
			}
			for _, h := range []diam.Handler{m, renewalScriptWrapper{inner: m}} {
				for _, op := range []string{"serve", "endpoint", "adopt"} {
					s := &diam.Server{Handler: h, Runtime: tc.server, Limits: tc.limits, Dict: m.dictionary()}
					l := &restartScriptListener{accepted: true, closed: make(chan struct{})}
					_ = l.Close()
					switch op {
					case "serve":
						err = s.Serve(l)
					case "endpoint":
						err = s.ServeEndpoint(t.Context(), l, ep)
					case "adopt":
						a, b := net.Pipe()
						_ = b.Close()
						_, err = s.AdoptConn(t.Context(), a, ep, diam.RoleServer)
					}
					if err == nil || !strings.Contains(strings.ToLower(err.Error()), "runtime") {
						t.Errorf("%T %s: %v", h, op, err)
					}
					_ = s.Close()
				}
			}
		})
	}
}

func TestManagerNegativeConfiguration(t *testing.T) {
	cfg := Config{Settings: testSettings("local.example.net"), Peers: []PeerConfig{{Host: "a.example.net"}}}
	for _, tc := range []struct {
		target any
		fields string
	}{
		{&cfg.Timers, "Connect CER Closing Write Request Tc TwInit ReconnectMax"},
		{&cfg.Limits, "Events IngressQueue WriteQueue HandlersPerConnection ApplicationQueue PendingPerPeer ObserverQueue RetryWorkers RetryQueue MaxQueuedBytes"},
		{&cfg.Peers[0], "ConnectTimeout CERTimeout ClosingTimeout"},
	} {
		for name := range strings.FieldsSeq(tc.fields) {
			f := reflect.ValueOf(tc.target).Elem().FieldByName(name)
			if !f.IsValid() {
				t.Errorf("missing %s", name)
				continue
			}
			f.SetInt(-1)
			m, err := New(cfg)
			if err == nil {
				closeManager(t, m, nil)
				t.Errorf("accepted negative %s", name)
			}
			f.SetInt(0)
		}
	}
}

func TestProcessEndToEndSequence(t *testing.T) {
	a, _, _ := outboundTestManager(t)
	b, _, _ := outboundTestManager(t)
	start := diam.NextEndToEndID()
	for i, m := range []*Manager{a, b, a, b} {
		got, err := m.nextEndToEndID(t.Context(), time.Second, nil, nil)
		if err != nil || got != start+uint32(i+1) {
			t.Fatalf("allocation %d: %x after %x, %v", i, got, start, err)
		}
	}
	if got := diam.NextEndToEndID(); got != start+5 {
		t.Fatalf("next ID %x after %x", got, start)
	}
	b.cfg.EndToEnd = func() (uint32, error) { return 0, net.ErrClosed }
	if _, err := b.nextEndToEndID(t.Context(), time.Second, nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
