package diam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"reflect"
	"time"

	"github.com/gomaja/go-diameter/diam/internal/observe"
	dtlssctp "github.com/gomaja/go-dtls-sctp"
)

// Observer receives ordered, best-effort lifecycle notifications. Delivery is
// asynchronous. A blocked callback delays only its own queue, even at shutdown.
type Observer interface{ Observe(Event) }
type ObserverFunc func(Event)

func (f ObserverFunc) Observe(e Event) { f(e) }

// ObserverIdentity lets wrappers identify a shared telemetry sink. The method
// runs synchronously and should return a stable, non-nil, comparable key.
type ObserverIdentity interface {
	ObserverIdentity() any
}

func isNilObserver(o Observer) bool {
	if o == nil {
		return true
	}
	v := reflect.ValueOf(o)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// ObserverIdentityKey extracts a comparable, non-nil deduplication key for o,
// safely ignoring typed-nil observers and panicking ObserverIdentity methods.
func ObserverIdentityKey(o Observer) (key any) {
	if isNilObserver(o) {
		return nil
	}
	defer func() {
		if recover() != nil {
			key = nil
		}
	}()
	var k any = o
	if id, ok := o.(ObserverIdentity); ok {
		k = id.ObserverIdentity()
	}
	v := reflect.ValueOf(k)
	if !v.IsValid() || !v.Comparable() {
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Chan, reflect.UnsafePointer:
		if v.IsNil() {
			return nil
		}
	}
	return k
}

func sameObserver(a, b Observer) bool {
	x, y := ObserverIdentityKey(a), ObserverIdentityKey(b)
	return x != nil && x == y
}

type SecuritySummary struct {
	Kind                                     TransportSecurity
	Protocol                                 string
	CipherSuite                              uint16
	MutualAuth, PeerVerified, SCTPAuthActive bool
}

func (s SecurityState) Summary() SecuritySummary {
	v := SecuritySummary{Kind: s.Kind, CipherSuite: s.CipherSuite, MutualAuth: s.MutualAuth, PeerVerified: s.PeerVerified, SCTPAuthActive: s.SCTPAuth == AuthVerified}
	switch {
	case s.Kind == SecurityTLS && s.Version == tls.VersionTLS12:
		v.Protocol = "tls1.2"
	case s.Kind == SecurityTLS && s.Version == tls.VersionTLS13:
		v.Protocol = "tls1.3"
	case s.Kind == SecurityDTLS && s.Version == 0xfefd:
		v.Protocol = "dtls1.2"
	case s.Kind == SecurityDTLS && s.Version == 0xfefc:
		v.Protocol = "dtls1.3"
	}
	return v
}

// Event is a value snapshot. IDs are for local correlation only.
type Event struct {
	Kind                     EventKind
	Layer                    Layer
	Direction                Direction
	Transport                Transport
	Security                 SecuritySummary
	Outcome                  Outcome
	Reason                   Reason
	Resource                 ResourceKind
	ConnectionID, Generation uint64
	Duration                 time.Duration
	Bytes, Current, Limit    int64
	Stream                   uint16
	Streams                  StreamInfo // Negotiated counts at association establishment or restart.
	PPID                     uint32
	Unordered                bool
}
type Layer uint8

const (
	LayerUnknown Layer = iota
	LayerTransport
	LayerSecurity
	LayerSCTP
	LayerDTLS
	LayerFraming
	LayerAdmission
	LayerProtocol
	LayerWatchdog
	LayerPeer
	LayerDuplicate
	LayerLifecycle
	LayerObservation
)

func (v Layer) String() string {
	names := [...]string{
		LayerUnknown:     "unknown",
		LayerTransport:   "transport",
		LayerSecurity:    "security",
		LayerSCTP:        "sctp",
		LayerDTLS:        "dtls",
		LayerFraming:     "framing",
		LayerAdmission:   "admission",
		LayerProtocol:    "protocol",
		LayerWatchdog:    "watchdog",
		LayerPeer:        "peer",
		LayerDuplicate:   "duplicate",
		LayerLifecycle:   "lifecycle",
		LayerObservation: "observation",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type Direction uint8

const (
	DirectionUnknown Direction = iota
	DirectionInbound
	DirectionOutbound
)

func (v Direction) String() string {
	names := [...]string{
		DirectionUnknown:  "unknown",
		DirectionInbound:  "inbound",
		DirectionOutbound: "outbound",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type Outcome uint8

const (
	OutcomeUnknown Outcome = iota
	OutcomeSuccess
	OutcomeFailure
	OutcomeRejected
	OutcomeDropped
)

func (v Outcome) String() string {
	names := [...]string{
		OutcomeUnknown:  "unknown",
		OutcomeSuccess:  "success",
		OutcomeFailure:  "failure",
		OutcomeRejected: "rejected",
		OutcomeDropped:  "dropped",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type ResourceKind uint8

const (
	ResourceNone ResourceKind = iota
	ResourceConnections
	ResourceHandshakes
	ResourceUnauthenticated
	ResourceHandlers
	ResourceQueuedHandlers
	ResourcePendingRequests
	ResourceWriteWaiters
	ResourceBufferedBytes
	ResourceQueuedBytes
)

func (v ResourceKind) String() string {
	names := [...]string{
		ResourceNone:            "none",
		ResourceConnections:     "connections",
		ResourceHandshakes:      "handshakes",
		ResourceUnauthenticated: "unauthenticated",
		ResourceHandlers:        "handlers",
		ResourceQueuedHandlers:  "queued_handlers",
		ResourcePendingRequests: "pending_requests",
		ResourceWriteWaiters:    "write_waiters",
		ResourceBufferedBytes:   "buffered_bytes",
		ResourceQueuedBytes:     "queued_bytes",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type EventKind uint8

const (
	EventUnknown EventKind = iota
	EventDialStarted
	EventDialCompleted
	EventDialFailed
	EventAccepted
	EventRejected
	EventClosed
	EventHandshakeStarted
	EventHandshakeCompleted
	EventHandshakeFailed
	EventAuthenticationRejected
	EventSecurityExpiring
	EventAssociationEstablished
	EventAssociationRestarted
	EventAssociationAborted
	EventStreamCountChanged
	EventAuthNegotiationFailed
	EventSecurityGenerationRetired
	EventRecordLimitReached
	EventMessageRejected
	EventInvalidFrame
	EventInvalidPPID
	EventInvalidStream
	EventLimitReached
	EventQueueFull
	EventAdmissionRejected
	EventCapabilitiesStarted
	EventCapabilitiesCompleted
	EventCapabilitiesFailed
	EventWatchdogRequestSent
	EventWatchdogAnswerReceived
	EventWatchdogSuspect
	EventWatchdogRecovered
	EventWatchdogTimedOut
	EventPeerStateChanged
	EventPeerEligible
	EventPeerIneligible
	EventPeerReconnectScheduled
	EventPeerFailover
	EventDuplicateHit
	EventDuplicateMiss
	EventDuplicateWaiterRejected
	EventDuplicateEvicted
	EventDuplicateReplayFailed
	EventGenerationRetiring
	EventGenerationRetired
	EventShutdownStarted
	EventShutdownCompleted
	EventObserverDropped
	EventObserverFailed
	EventDuplicateAdmissionRejected
	EventPeerPolicyChanged
)

func (v EventKind) String() string {
	names := [...]string{
		EventUnknown:                   "unknown",
		EventDialStarted:               "dial_started",
		EventDialCompleted:             "dial_completed",
		EventDialFailed:                "dial_failed",
		EventAccepted:                  "accepted",
		EventRejected:                  "rejected",
		EventClosed:                    "closed",
		EventHandshakeStarted:          "handshake_started",
		EventHandshakeCompleted:        "handshake_completed",
		EventHandshakeFailed:           "handshake_failed",
		EventAuthenticationRejected:    "authentication_rejected",
		EventSecurityExpiring:          "security_expiring",
		EventAssociationEstablished:    "association_established",
		EventAssociationRestarted:      "association_restarted",
		EventAssociationAborted:        "association_aborted",
		EventStreamCountChanged:        "stream_count_changed",
		EventAuthNegotiationFailed:     "auth_negotiation_failed",
		EventSecurityGenerationRetired: "security_generation_retired",
		EventRecordLimitReached:        "record_limit_reached",
		EventMessageRejected:           "message_rejected",
		EventInvalidFrame:              "invalid_frame",
		EventInvalidPPID:               "invalid_ppid",
		EventInvalidStream:             "invalid_stream",
		EventLimitReached:              "limit_reached",
		EventQueueFull:                 "queue_full",
		EventAdmissionRejected:         "admission_rejected",
		EventCapabilitiesStarted:       "capabilities_started",
		EventCapabilitiesCompleted:     "capabilities_completed",
		EventCapabilitiesFailed:        "capabilities_failed",
		EventWatchdogRequestSent:       "watchdog_request_sent",
		EventWatchdogAnswerReceived:    "watchdog_answer_received",
		EventWatchdogSuspect:           "watchdog_suspect",
		EventWatchdogRecovered:         "watchdog_recovered",
		EventWatchdogTimedOut:          "watchdog_timed_out",
		EventPeerPolicyChanged:         "peer_policy_changed",
		EventPeerStateChanged:          "peer_state_changed",
		EventPeerEligible:              "peer_eligible",
		EventPeerIneligible:            "peer_ineligible",
		EventPeerReconnectScheduled:    "peer_reconnect_scheduled",
		EventPeerFailover:              "peer_failover",
		EventDuplicateHit:              "duplicate_hit",
		EventDuplicateMiss:             "duplicate_miss",
		EventDuplicateWaiterRejected:   "duplicate_waiter_rejected",
		EventDuplicateEvicted:          "duplicate_evicted",
		EventDuplicateReplayFailed:     "duplicate_replay_failed",
		EventGenerationRetiring:        "generation_retiring",
		EventGenerationRetired:         "generation_retired",
		EventShutdownStarted:           "shutdown_started",
		EventShutdownCompleted:         "shutdown_completed",
		EventObserverDropped:           "observer_dropped",
		EventObserverFailed:            "observer_failed",

		EventDuplicateAdmissionRejected: "duplicate_admission_rejected",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type Reason uint8

const (
	ReasonNone Reason = iota
	ReasonCanceled
	ReasonTimeout
	ReasonCapacity
	ReasonQueueFull
	ReasonInvalidConfiguration
	ReasonUnsupportedTransport
	ReasonCertificateMissing
	ReasonCertificateExpired
	ReasonCertificateUntrusted
	ReasonIdentityMismatch
	ReasonMutualAuthRequired
	ReasonSCTPAuthUnavailable
	ReasonAssociationRestart
	ReasonMessageTooLarge
	ReasonInvalidFrame
	ReasonInvalidPPID
	ReasonInvalidStream
	ReasonProtocolRejected
	ReasonRemoteClosed
	ReasonLocalShutdown
	ReasonTransportError
	ReasonInternalError
)

func (v Reason) String() string {
	names := [...]string{
		ReasonNone:                 "none",
		ReasonCanceled:             "canceled",
		ReasonTimeout:              "timeout",
		ReasonCapacity:             "capacity",
		ReasonQueueFull:            "queue_full",
		ReasonInvalidConfiguration: "invalid_configuration",
		ReasonUnsupportedTransport: "unsupported_transport",
		ReasonCertificateMissing:   "certificate_missing",
		ReasonCertificateExpired:   "certificate_expired",
		ReasonCertificateUntrusted: "certificate_untrusted",
		ReasonIdentityMismatch:     "identity_mismatch",
		ReasonMutualAuthRequired:   "mutual_auth_required",
		ReasonSCTPAuthUnavailable:  "sctp_auth_unavailable",
		ReasonAssociationRestart:   "association_restart",
		ReasonMessageTooLarge:      "message_too_large",
		ReasonInvalidFrame:         "invalid_frame",
		ReasonInvalidPPID:          "invalid_ppid",
		ReasonInvalidStream:        "invalid_stream",
		ReasonProtocolRejected:     "protocol_rejected",
		ReasonRemoteClosed:         "remote_closed",
		ReasonLocalShutdown:        "local_shutdown",
		ReasonTransportError:       "transport_error",
		ReasonInternalError:        "internal_error",
	}
	if int(v) >= len(names) {
		return "unknown"
	}
	return names[v]
}

type observerDispatcher = observe.Dispatcher[Event]

func droppedEvent(n uint64) Event {
	return Event{Kind: EventObserverDropped, Layer: LayerObservation, Outcome: OutcomeDropped, Reason: ReasonQueueFull, Current: int64(n)}
}

// ErrQueueFull reports a saturated session queue.
var ErrQueueFull = errors.New("peer: queue full")

// ClassifyReason translates typed errors without formatting their contents.
func ClassifyReason(err error) Reason {
	var restart *TransportRestartError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	var ne net.Error
	var me *MessageError
	var pe *ProtocolError
	switch {
	case err == nil:
		return ReasonNone
	case errors.Is(err, context.Canceled):
		return ReasonCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrCapabilitiesExpired):
		return ReasonTimeout
	case errors.Is(err, ErrQueueFull):
		return ReasonQueueFull
	case errors.Is(err, ErrLimitReached), errors.Is(err, dtlssctp.ErrLimitExceeded):
		return ReasonCapacity
	case errors.Is(err, errDecodeComplexity):
		return ReasonInvalidFrame
	case errors.Is(err, ErrMessageTooLarge), errors.Is(err, dtlssctp.ErrMessageTooLarge), errors.Is(err, ErrDecodeLimit), errors.Is(err, io.ErrShortBuffer):
		return ReasonMessageTooLarge
	case errors.Is(err, ErrInvalidStream), errors.Is(err, dtlssctp.ErrInvalidStream):
		return ReasonInvalidStream
	case errors.Is(err, ErrInvalidPPID):
		return ReasonInvalidPPID
	case errors.Is(err, ErrTLSOverSCTPUnsupported), errors.Is(err, ErrUnsupportedPlatform), errors.Is(err, dtlssctp.ErrUnsupportedPlatform):
		return ReasonUnsupportedTransport
	case errors.Is(err, dtlssctp.ErrAuthRequired), errors.Is(err, dtlssctp.ErrAuthKeyMismatch), errors.Is(err, dtlssctp.ErrAuthKeyUnavailable):
		return ReasonSCTPAuthUnavailable
	case errors.Is(err, ErrCertificateMissing):
		return ReasonCertificateMissing
	case errors.Is(err, ErrMutualAuthRequired):
		return ReasonMutualAuthRequired
	case errors.As(err, &host), errors.Is(err, ErrUnauthorizedPeer):
		return ReasonIdentityMismatch
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			return ReasonCertificateExpired
		}
		return ReasonCertificateUntrusted
	case errors.As(err, &authority):
		return ReasonCertificateUntrusted
	case errors.Is(err, ErrInvalidEndpoint), errors.Is(err, ErrInvalidLimits):
		return ReasonInvalidConfiguration
	case errors.As(err, &restart), errors.Is(err, ErrDTLSAssociationRestart), errors.Is(err, dtlssctp.ErrAssociationRestart):
		return ReasonAssociationRestart
	case errors.Is(err, ErrServerClosed), errors.Is(err, ErrRuntimeClosed), errors.Is(err, ErrConnectionClosing), errors.Is(err, ErrConnectionRetired):
		return ReasonLocalShutdown
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe):
		return ReasonRemoteClosed
	case errors.Is(err, io.ErrUnexpectedEOF):
		return ReasonInvalidFrame
	case errors.As(err, &pe):
		return ReasonProtocolRejected
	case errors.As(err, &me):
		if me.Fatal {
			return ReasonInvalidFrame
		}
		return ReasonProtocolRejected
	case errors.As(err, &ne):
		if ne.Timeout() {
			return ReasonTimeout
		}
		return ReasonTransportError
	}
	return ReasonInternalError
}

// ObserveCapabilities reports a protocol adapter's exchange on its owning
// generation. Only capabilities transitions are accepted.
func ObserveCapabilities(c Conn, k EventKind, reason Reason) {
	w, ok := ConnAs[*response](c)
	if !ok || !w.conn.server.observing() {
		return
	}
	e := Event{Kind: k, Layer: LayerProtocol, Reason: reason}
	switch k {
	case EventCapabilitiesStarted:
		start := time.Now()
		w.conn.capabilitiesStart.Store(&start)
	case EventCapabilitiesCompleted, EventCapabilitiesFailed:
		if start := w.conn.capabilitiesStart.Swap(nil); start != nil {
			e.Duration = max(time.Since(*start), 0)
		}
		e.Outcome = OutcomeSuccess
		if k == EventCapabilitiesFailed {
			e.Outcome = OutcomeFailure
		}
	default:
		return
	}
	w.conn.emit(e)
}

// ConnectionID identifies a physical transport across generation changes.
func ConnectionID(c Conn) uint64 {
	if w, ok := ConnAs[*response](c); ok {
		return w.conn.owner.connID
	}
	return 0
}
