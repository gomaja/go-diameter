package diam

import (
	"net"
	"testing"
	"time"
)

func TestRuntimeRetirementClamp(t *testing.T) {
	r := testRuntime(t, ServerLimits{}, Timeouts{Retirement: 2 * time.Second})
	for _, tc := range []struct{ local, want time.Duration }{{0, 2}, {1, 1}, {2, 2}, {3, 2}} {
		s := &Server{Runtime: r, RetirementTimeout: tc.local * time.Second}
		if err := s.initRuntime(); err != nil {
			t.Fatal(err)
		}
		if got := s.retirementTimeout(); got != tc.want*time.Second {
			t.Errorf("local %ds: got %v, want %ds", tc.local, got, tc.want)
		}
	}
}

func TestRuntimeDiscoveryPanicRejectsStartup(t *testing.T) {
	h, _ := protocolPanickingDiscovery("unwrap", nil)
	srv := &Server{Handler: h}
	if err := srv.initRuntime(); err == nil || srv.initRuntime() != err {
		t.Fatal("failed runtime discovery did not seal admission")
	}
}

type testRuntimeWrapper struct {
	rt   *Runtime
	next Handler
}

func (w testRuntimeWrapper) ServeDIAM(Conn, *Message)  {}
func (w testRuntimeWrapper) DiameterRuntime() *Runtime { return w.rt }
func (w testRuntimeWrapper) Unwrap() Handler           { return w.next }

func TestRuntimeWrapperCannotConcealInnerConflict(t *testing.T) {
	r1 := testRuntime(t, ServerLimits{}, Timeouts{})
	r2 := testRuntime(t, ServerLimits{}, Timeouts{})
	srv := &Server{
		Runtime: r1,
		Handler: testRuntimeWrapper{rt: r1, next: testRuntimeWrapper{rt: r2}},
	}
	if err := srv.initRuntime(); err == nil {
		t.Fatal("outer wrapper concealed conflicting inner runtime")
	}
	// Value-type middleware wrapping a non-comparable HandlerFunc must not panic.
	valid := &Server{
		Handler: testRuntimeWrapper{next: HandlerFunc(func(Conn, *Message) {})},
	}
	if err := valid.initRuntime(); err != nil {
		t.Fatalf("value wrapper over HandlerFunc failed initRuntime: %v", err)
	}
}

func TestRuntimeBindingRejectedAfterInit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	srv := &Server{}
	_ = srv.Serve(ln)
	if err := srv.ConfigureHandlerBeforeServe(HandlerFunc(func(Conn, *Message) {}), nil, nil); err == nil {
		t.Fatal("ConfigureHandlerBeforeServe succeeded after Serve initialized runtime")
	}
	srv.Runtime = testRuntime(t, ServerLimits{}, Timeouts{})
	if err := srv.initRuntime(); err == nil {
		t.Fatal("post-init Runtime mutation succeeded")
	}
}
