package sm

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/protocol"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func TestCapabilitiesExpiredBeforeRelease(t *testing.T) {
	for _, role := range []diam.Role{diam.RoleClient, diam.RoleServer} {
		name := "initiator"
		if role == diam.RoleServer {
			name = "responder"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, err := diam.NewRuntime(diam.ServerLimits{MaxAbortWorkers: 1}, diam.Timeouts{Capabilities: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				var started, completed, failedTimeout atomic.Int32
				r.Observer = diam.ObserverFunc(func(e diam.Event) {
					switch e.Kind {
					case diam.EventCapabilitiesStarted:
						started.Add(1)
					case diam.EventCapabilitiesCompleted:
						completed.Add(1)
					case diam.EventCapabilitiesFailed:
						if e.Reason == diam.ReasonTimeout {
							failedTimeout.Add(1)
						}
					}
				})
				release := make(chan struct{})
				defer close(release)
				r.AbortPool().Submit(func() { <-release })
				ep, err := diam.NewTCP(diam.Address{Host: "127.0.0.1"}, diam.AllowUnprotectedDevelopment)
				if err != nil {
					t.Fatal(err)
				}
				cli := newLivenessClient(t)
				cli.Runtime = r
				cli.EnableWatchdog = false
				cli.RetransmitInterval = time.Minute
				clientCfg := cloneTestSettings(clientSettings, cli.Dict)
				serverCfg := cloneTestSettings(serverSettings, cli.Dict)
				clientCfg.HostIPAddresses = []datatype.Address{localhostAddress}
				serverCfg.HostIPAddresses = []datatype.Address{localhostAddress}
				cfg := clientCfg
				if role == diam.RoleServer {
					cfg = serverCfg
				}
				var state *acceptedHandshake
				var sm *StateMachine
				var replayed bool
				cfg.OnDWR = func(diam.Conn, *diam.Message) { replayed = true }
				dwr := regressionDWR(t)
				cfg.OnHandshake = func(c diam.Conn, _ *smpeer.Metadata) {
					state = sm.acceptedCore(c, nil, false)
					sm.ServeDIAM(c, dwr)
					state.mu.Lock()
					held := len(state.held)
					state.mu.Unlock()
					if held != 1 {
						t.Errorf("held inputs = %d, want one", held)
					}
					time.Sleep(2 * time.Second)
				}
				cli.Handler = mustNewStateMachine(t, clientCfg, cli.Dict)
				serverSM := mustNewStateMachine(t, serverCfg, cli.Dict)
				sm = cli.Handler
				srv := &diam.Server{Handler: serverSM, Dict: cli.Dict}
				if role == diam.RoleServer {
					sm = serverSM
					srv.Runtime = r
					cli.Runtime = nil
				}
				client, server := net.Pipe()
				accepted, err := srv.AdoptConn(t.Context(), server, ep, diam.RoleServer)
				if err != nil {
					t.Fatal(err)
				}
				defer accepted.Close()
				c, err := cli.AdoptConn(t.Context(), client, ep)
				if c != nil {
					defer c.Close()
				}
				if role == diam.RoleClient && (c != nil || !errors.Is(err, diam.ErrCapabilitiesExpired)) {
					t.Fatalf("dial returned %v, %v", c, err)
				}
				if role == diam.RoleServer && err != nil {
					t.Fatal(err)
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if state == nil || state.phase() != protocol.Closed || replayed || !state.conn.Closed() || r.Stats().Unauthenticated != 0 {
					t.Fatalf("expired release replayed=%t runtime=%+v", replayed, r.Stats())
				}
				if started.Load() != 1 || failedTimeout.Load() != 1 || completed.Load() != 0 {
					t.Fatalf("capabilities observations started=%d failedTimeout=%d completed=%d", started.Load(), failedTimeout.Load(), completed.Load())
				}
			})
		})
	}
}
