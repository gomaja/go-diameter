package peer

import (
	"strings"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/sm"
)

func TestNewRejectsStateMachineWatchdogSettings(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*sm.Settings)
		want string
	}{
		{"EnableWatchdog", func(s *sm.Settings) { s.EnableWatchdog = true }, "peer: Settings.EnableWatchdog is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)"},
		{"WatchdogInterval", func(s *sm.Settings) { s.WatchdogInterval = time.Second }, "peer: Settings.WatchdogInterval is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)"},
		{"WatchdogStream", func(s *sm.Settings) { s.WatchdogStream = 3 }, "peer: Settings.WatchdogStream is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)"},
		{"OnWatchdogConnEvent", func(s *sm.Settings) { s.OnWatchdogConnEvent = func(diam.Conn, sm.WatchdogEvent) {} }, "peer: Settings.OnWatchdogConnEvent is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)"},
		{"SelectWatchdog", func(s *sm.Settings) {
			s.SelectWatchdog = func(_ sm.WatchdogPeer, base sm.WatchdogConfig) (sm.WatchdogConfig, error) { return base, nil }
		}, "peer: Settings.SelectWatchdog is not supported; Manager supervises every peer (use Timers.TwInit and OnPeerEvent)"},
		{"EndToEnd", func(s *sm.Settings) { s.EndToEnd = func() (uint32, error) { return 1, nil } }, "peer: Settings.EndToEnd is not supported; use Config.EndToEnd"},
		{"AllowUntrackedAnswers", func(s *sm.Settings) { s.AllowUntrackedAnswers = true }, "peer: Settings.AllowUntrackedAnswers is not supported; Manager correlates answers by pending requests"},
		{"InlineApplicationDispatch", func(s *sm.Settings) { s.InlineApplicationDispatch = true }, "peer: Settings.InlineApplicationDispatch is not supported; Manager dispatches application handlers independently"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Settings: testSettings("local.example.net")}
			tc.set(&cfg.Settings)
			_, err := New(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want %q", err, tc.want)
			}
		})
	}
}
