package dnsdiam

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/peer"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

// DialConfig configures a fresh sm.Client for each candidate. Handler receives
// application messages only after successful discovery admission, through an
// expiry-checked Conn. Settings.OnHandshake runs after the same validation.
// Clock and the Discoverer's Now may be replaced together in tests.
type DialConfig struct {
	// InbandSecurityID is normally omitted (RFC 6733 §6.10). Set it to 1
	// for a peer requiring explicit TLS/DTLS capability advertisement.
	InbandSecurityID      uint32
	Settings              sm.Settings
	Policy                Policy
	Handler               diam.Handler
	Clock                 peer.Clock
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	MaxRetransmits        uint
	RetransmitInterval    time.Duration
	EnableWatchdog        bool
	WatchdogInterval      time.Duration
	WatchdogStream        uint
	Watchdog              *sm.WatchdogConfig
	OnWatchdogEvent       func(sm.WatchdogEvent)
	OnWatchdogConnEvent   func(diam.Conn, sm.WatchdogEvent)
	MaxConcurrentHandlers int
	MaxQueuedHandlers     int
	// SCTPConfig supplies defaults for profiles without their own SCTP.Config.
	SCTPConfig             *diam.SCTPConfig
	SCTPWriteTimeoutPolicy diam.SCTPWriteTimeoutPolicy
	DecodeLimits           diam.DecodeLimits
}

// DialContext discovers, connects and validates CER/CEA before returning a
// usable connection (RFC 6733 §§5.2, 13.1–13.2). It tries candidates and their
// literal addresses in discovery order. Canceling ctx after success has no
// effect. The returned connection expires at the earliest DNS, credential,
// transport or role deadline. Rediscover and dial again to refresh it.
// All four write methods accept complete Diameter frames (Message.WriteTo),
// enforcing the discovered application and requested destination realm.
func (d *Discoverer) DialContext(ctx context.Context, request Request, cfg DialConfig) (diam.Conn, error) {
	if ctx == nil || d == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.SCTPConfig != nil {
		if dtls := cfg.Policy.DTLS; dtls != nil && dtls.SCTP.Config == nil {
			cfg.Policy.DTLS = new(*dtls)
			cfg.Policy.DTLS.SCTP.Config = cfg.SCTPConfig
		}
		if ext := cfg.Policy.External; ext != nil && ext.SCTP.Config == nil {
			cfg.Policy.External = new(*ext)
			cfg.Policy.External.SCTP.Config = cfg.SCTPConfig
		}
	}
	policy, err := cfg.Policy.freeze()
	if err != nil {
		return nil, err
	}
	cfg.Policy = policy
	constraints, err := policy.normalizeConstraints(request)
	if err != nil {
		return nil, err
	}
	request.Transports = constraints.order
	candidates, err := d.Discover(ctx, request)
	if err != nil {
		return nil, err
	}
	var failures []error
	for _, candidate := range candidates {
		spec, err := cfg.Policy.prepare(candidate, d.cfg.Now)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		// DialEndpoint records independent handshake evidence on each connection.
		for _, endpoint := range spec.Peer.Endpoints {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			conn, err := d.dialCandidate(ctx, spec, endpoint.Endpoint, cfg)
			if err == nil {
				return conn, nil
			}
			failures = append(failures, err)
		}
	}
	return nil, errors.Join(append([]error{ErrNoService}, failures...)...)
}

func (d *Discoverer) dialCandidate(ctx context.Context, spec peer.Discovery, endpoint diam.Endpoint, cfg DialConfig) (diam.Conn, error) {
	remaining := spec.ExpiresAt.Sub(d.cfg.Now())
	if remaining <= 0 {
		return nil, ErrExpired
	}
	dialContext, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	ctx = dialContext
	settings := cfg.Settings
	userHandshake := settings.OnHandshake
	type result struct {
		conn *expiryConn
		err  error
	}
	var admission atomic.Pointer[result]
	guard := func(c diam.Conn) *expiryConn {
		value := admission.Load()
		if value == nil || value.conn == nil || value.conn.Closed() {
			c.Close()
			return nil
		}
		return value.conn
	}
	hook := func(user diam.HandlerFunc) diam.HandlerFunc {
		return func(c diam.Conn, m *diam.Message) {
			if checked := guard(c); checked != nil && user != nil {
				user(checked, m)
			}
		}
	}
	settings.OnCER = hook(settings.OnCER)
	settings.OnCEA = hook(settings.OnCEA)
	settings.OnDWR = hook(settings.OnDWR)
	settings.OnDWA = hook(settings.OnDWA)
	if user := settings.OnDPR; user != nil {
		settings.OnDPR = func(c diam.Conn, cause sm.DisconnectCause) {
			if checked := guard(c); checked != nil {
				user(checked, cause)
			}
		}
	}
	var wrappedWatchdogConn func(diam.Conn, sm.WatchdogEvent)
	if cfg.OnWatchdogConnEvent != nil || settings.OnWatchdogConnEvent != nil {
		userClient := cfg.OnWatchdogConnEvent
		userSettings := settings.OnWatchdogConnEvent
		wrappedWatchdogConn = func(c diam.Conn, event sm.WatchdogEvent) {
			checked := guard(c)
			if checked == nil {
				return
			}
			if userClient != nil {
				userClient(checked, event)
			}
			if userSettings != nil {
				userSettings(checked, event)
			}
		}
		if userSettings != nil {
			settings.OnWatchdogConnEvent = func(c diam.Conn, event sm.WatchdogEvent) {
				if checked := guard(c); checked != nil {
					userSettings(checked, event)
				}
			}
		}
	}
	if user := settings.OnProtocolError; user != nil {
		settings.OnProtocolError = func(event diam.ProtocolErrorEvent) {
			value := admission.Load()
			if value != nil && value.conn != nil {
				event.Conn = value.conn
			} else if event.Conn != nil {
				event.Conn = unadmittedConn{event.Conn}
			}
			user(event)
		}
	}
	settings.OnHandshake = func(c diam.Conn, meta *smpeer.Metadata) {
		expires, err := spec.Validate(c, meta)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			admission.Store(&result{err: err})
			c.Close()
			return
		}
		// Keep authorization checks on the dictionary in effect at admission.
		dictionary := c.Dictionary()
		if dictionary == nil {
			dictionary = dict.Default
		}
		admitted := &expiryConn{Conn: c, snapshot: dictionary.Snapshot(), expires: expires, now: d.cfg.Now, application: spec.ApplicationIDs[0], realm: string(spec.Realm), closedCh: make(chan struct{})}
		admission.Store(&result{conn: admitted})
		admitted.arm(cfg.Clock)
		if ctx.Err() != nil {
			admitted.Close()
			return
		}
		if userHandshake != nil {
			userHandshake(admitted, meta.Clone())
		}
	}
	machine, err := sm.New(&settings)
	if err != nil {
		return nil, err
	}
	var wrappedWatchdog *sm.WatchdogConfig
	if cfg.Watchdog != nil {
		wdCopy := *cfg.Watchdog
		if userWD := wdCopy.OnEvent; userWD != nil {
			wdCopy.OnEvent = func(c diam.Conn, event sm.WatchdogEvent) {
				if checked := guard(c); checked != nil {
					userWD(checked, event)
				}
			}
		}
		wrappedWatchdog = &wdCopy
	}
	// Only install the ALL application wrapper when an application Handler is
	// configured; otherwise leave unhandled requests to sm.StateMachine's
	// RFC 6733 §7.1.3 rejection path rather than silently swallowing them.
	// StateMachine holds the CEA dispatch barrier through OnHandshake, so this
	// closure cannot observe an uninitialized admission result.
	if cfg.Handler != nil {
		machine.HandleFunc("ALL", func(c diam.Conn, m *diam.Message) {
			admitted := admission.Load()
			if admitted == nil || admitted.conn == nil || admitted.conn.Closed() {
				c.Close()
				return
			}
			if m.Header.ApplicationID != 0 {
				allowed := false
				for _, app := range spec.ApplicationIDs {
					if app == m.Header.ApplicationID {
						allowed = true
					}
				}
				if !allowed {
					c.Close()
					return
				}
			}
			if admitted.conn.Closed() {
				c.Close()
				return
			}
			cfg.Handler.ServeDIAM(admitted.conn, m)
		})
	}
	client := &sm.Client{
		Dict:                   settings.Dict,
		Handler:                machine,
		Runtime:                cfg.Policy.Runtime,
		ReadTimeout:            cfg.ReadTimeout,
		WriteTimeout:           cfg.WriteTimeout,
		MaxRetransmits:         cfg.MaxRetransmits,
		RetransmitInterval:     cfg.RetransmitInterval,
		EnableWatchdog:         cfg.EnableWatchdog,
		WatchdogInterval:       cfg.WatchdogInterval,
		WatchdogStream:         cfg.WatchdogStream,
		Watchdog:               wrappedWatchdog,
		OnWatchdogEvent:        cfg.OnWatchdogEvent,
		OnWatchdogConnEvent:    wrappedWatchdogConn,
		MaxConcurrentHandlers:  cfg.MaxConcurrentHandlers,
		MaxQueuedHandlers:      cfg.MaxQueuedHandlers,
		InbandSecurityID:       cfg.InbandSecurityID,
		SCTPWriteTimeoutPolicy: cfg.SCTPWriteTimeoutPolicy,
		DecodeLimits:           cfg.DecodeLimits,
	}
	conn, err := client.DialEndpoint(ctx, endpoint)
	if err != nil {
		if admitted := admission.Load(); admitted != nil {
			if admitted.conn != nil {
				admitted.conn.Close()
			}
			if admitted.err != nil {
				return nil, admitted.err
			}
		}
		if errors.Is(err, diam.ErrMutualAuthRequired) || errors.Is(err, diam.ErrUnauthorizedPeer) {
			err = errors.Join(ErrUnauthorized, err)
		}
		return nil, err
	}
	admitted := admission.Load()
	if admitted != nil && admitted.err != nil {
		conn.Close()
		return nil, admitted.err
	}
	if admitted == nil || admitted.conn == nil || admitted.conn.Closed() {
		conn.Close()
		return nil, ErrExpired
	}
	return admitted.conn, nil
}

type expiryConn struct {
	diam.Conn
	snapshot    *dict.Snapshot
	expires     time.Time
	now         func() time.Time
	application uint32
	realm       string
	mu          sync.Mutex
	timer       peer.Timer
	closed      bool
	closedCh    chan struct{}
}

type unadmittedConn struct{ diam.Conn }

func (c unadmittedConn) Unwrap() diam.Conn                                 { return c.Conn }
func (c unadmittedConn) Write([]byte) (int, error)                         { return 0, ErrUnauthorized }
func (c unadmittedConn) WriteStream([]byte, uint) (int, error)             { return 0, ErrUnauthorized }
func (c unadmittedConn) WriteContext(context.Context, []byte) (int, error) { return 0, ErrUnauthorized }
func (c unadmittedConn) WriteStreamContext(context.Context, []byte, uint) (int, error) {
	return 0, ErrUnauthorized
}

func (c *expiryConn) Unwrap() diam.Conn { return c.Conn }
func (c *expiryConn) arm(clock peer.Clock) {
	duration := c.expires.Sub(c.now())
	var timer peer.Timer
	if clock == nil {
		timer = time.AfterFunc(duration, c.Close)
	} else {
		timer = clock.AfterFunc(duration, c.Close)
	}
	c.mu.Lock()
	if c.closed {
		timer.Stop()
	} else {
		c.timer = timer
	}
	c.mu.Unlock()
	// Prefer dispatch-completion lifecycle (DispatchDone) over CloseNotify so
	// early TCP read loss never triggers premature local closure while already-
	// decoded final answers or running handlers are still draining. Actual
	// authorization expiry remains enforced independently by the expiry timer.
	if done := dispatchDone(c.Conn); done != nil {
		go func() {
			select {
			case <-done:
				c.stopTimer()
			case <-c.closedCh:
			}
		}()
	} else if notifier, ok := diam.ConnAs[diam.CloseNotifier](c.Conn); ok {
		go func() {
			select {
			case <-notifier.CloseNotify():
				c.stopTimer()
			case <-c.closedCh:
			}
		}()
	}
}
func dispatchDone(c diam.Conn) <-chan struct{} {
	if dd, ok := diam.ConnAs[interface{ DispatchDone() <-chan struct{} }](c); ok {
		return dd.DispatchDone()
	}
	return nil
}
func (c *expiryConn) stopTimer() {
	c.mu.Lock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
}
func (c *expiryConn) Close() {
	c.mu.Lock()
	alreadyClosed := c.closed
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	if !alreadyClosed && c.closedCh != nil {
		close(c.closedCh)
	}
	c.Conn.Close()
}
func (c *expiryConn) Closed() bool { return !c.now().Before(c.expires) || c.Conn.Closed() }
func (c *expiryConn) Write(p []byte) (int, error) {
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	if err := c.scopeWrite(p); err != nil {
		return 0, err
	}
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	return c.Conn.Write(p)
}
func (c *expiryConn) WriteStream(p []byte, stream uint) (int, error) {
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	if err := c.scopeWrite(p); err != nil {
		return 0, err
	}
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	return c.Conn.WriteStream(p, stream)
}
func (c *expiryConn) WriteContext(ctx context.Context, p []byte) (int, error) {
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	if err := c.scopeWrite(p); err != nil {
		return 0, err
	}
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	return c.Conn.WriteContext(ctx, p)
}
func (c *expiryConn) WriteStreamContext(ctx context.Context, p []byte, stream uint) (int, error) {
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	if err := c.scopeWrite(p); err != nil {
		return 0, err
	}
	if c.Closed() {
		c.Close()
		return 0, ErrExpired
	}
	return c.Conn.WriteStreamContext(ctx, p, stream)
}

// Whole frames (as emitted by Message.WriteTo) permit application/realm scope
// checks before any bytes are sent. Fragmented raw writes are rejected.
func (c *expiryConn) scopeWrite(p []byte) error {
	for len(p) > 0 {
		header, err := diam.DecodeHeader(p)
		if err != nil || header.MessageLength < diam.HeaderLength || uint64(header.MessageLength) > uint64(len(p)) {
			return ErrInvalid
		}
		if header.ApplicationID != 0 && header.ApplicationID != c.application {
			return ErrUnauthorized
		}
		frame := p[:int(header.MessageLength)]
		message, err := diam.ReadMessageWithSnapshot(bytes.NewReader(frame), c.Dictionary(), c.snapshot, diam.DecodeLimits{})
		if err != nil {
			return errors.Join(ErrInvalid, err)
		}
		realms, err := message.FindAVPs(avp.DestinationRealm, 0)
		if err != nil && !errors.Is(err, diam.ErrAVPNotFound) {
			return errors.Join(ErrInvalid, err)
		}
		if header.ApplicationID != 0 && header.CommandFlags&diam.RequestFlag != 0 && len(realms) != 1 {
			return ErrUnauthorized
		}
		for _, realm := range realms {
			value, ok := realm.Data.(datatype.DiameterIdentity)
			name, err := absolute(string(value), false)
			if !ok || err != nil || identityName(name) != identityName(c.realm) {
				return ErrUnauthorized
			}
		}
		p = p[len(frame):]
	}
	return nil
}
