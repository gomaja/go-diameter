package oteldiam

import (
	"context"
	"crypto/tls"
	"errors"

	"github.com/gomaja/go-diameter/diam"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Transport and security attributes. Stream, PPID, generation, message size
// and delivery details are recorded only on spans.
const (
	NetworkTransportKey     = attribute.Key("network.transport")
	TransportKey            = attribute.Key("diameter.transport")
	SecurityKindKey         = attribute.Key("diameter.security.kind")
	SecurityVersionKey      = attribute.Key("diameter.security.version")
	SecurityCipherKey       = attribute.Key("diameter.security.cipher")
	SecurityMutualAuthKey   = attribute.Key("diameter.security.mutual_auth")
	SecurityResumedKey      = attribute.Key("diameter.security.resumed")
	SCTPAuthKey             = attribute.Key("diameter.sctp.auth")
	SCTPStreamIDKey         = attribute.Key("diameter.sctp.stream.id")
	SCTPPPIDKey             = attribute.Key("diameter.sctp.ppid")
	SCTPUnorderedKey        = attribute.Key("diameter.sctp.unordered")
	ConnectionGenerationKey = attribute.Key("diameter.connection.generation")
	MessageSizeKey          = attribute.Key("diameter.message.size")
	WriteDeliveryKey        = attribute.Key("diameter.write.delivery")
	RetirementReasonKey     = attribute.Key("diameter.retirement.reason")
	DirectionKey            = attribute.Key("diameter.direction")
	ReasonKey               = attribute.Key("diameter.reason")
	OutcomeKey              = attribute.Key("diameter.outcome")
	ResourceKey             = attribute.Key("diameter.resource")
	LayerKey                = attribute.Key("diameter.layer")
	StateKey                = attribute.Key("diameter.state")
	QueueKey                = attribute.Key("diameter.queue")
	WorkClassKey            = attribute.Key("diameter.work_class")
	DynamicKey              = attribute.Key("diameter.dynamic")
	PhaseKey                = attribute.Key("diameter.phase")
)

func transportName(k diam.Transport) string {
	switch k {
	case diam.TCP:
		return "tcp"
	case diam.SCTP:
		return "sctp"
	case diam.TLSOverTCP:
		return "tls_tcp"
	case diam.DTLSOverSCTP:
		return "dtls_sctp"
	}
	return "unknown"
}

// A failed handshake may have a known transport but no security state yet.
func securityName(k diam.Transport, s diam.TransportSecurity) string {
	switch s {
	case diam.SecurityExternalIPsec:
		return "external_ipsec"
	case diam.SecurityTLS:
		return "tls"
	case diam.SecurityDTLS:
		return "dtls"
	case diam.SecurityNone:
		switch k {
		case diam.TLSOverTCP:
			return "tls"
		case diam.DTLSOverSCTP:
			return "dtls"
		}
		return "none"
	}
	return "unknown"
}

// CipherSuiteName formats unrecognized IDs as hex. Only export registered names.
var registeredCiphers = func() map[uint16]string {
	m := make(map[uint16]string)
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		m[s.ID] = s.Name
	}
	return m
}()

func cipherName(id uint16) string {
	if name := registeredCiphers[id]; name != "" {
		return name
	}
	return "other"
}

func negotiatedAttrs(k diam.Transport, s diam.SecuritySummary) []attribute.KeyValue {
	version := s.Protocol
	switch version {
	case "tls1.2", "tls1.3", "dtls1.2", "dtls1.3":
	default:
		version = "other"
	}
	auth := "not_applicable"
	if s.SCTPAuthActive {
		auth = "verified"
	} else if k == diam.DTLSOverSCTP || s.Kind == diam.SecurityDTLS {
		auth = "unverified"
	}
	return []attribute.KeyValue{
		SecurityKindKey.String(securityName(k, s.Kind)), SecurityVersionKey.String(version),
		SecurityCipherKey.String(cipherName(s.CipherSuite)), SecurityMutualAuthKey.Bool(s.MutualAuth),
		SCTPAuthKey.String(auth),
	}
}

func transportAttrs(k diam.Transport, s diam.SecuritySummary) []attribute.KeyValue {
	a := []attribute.KeyValue{TransportKey.String(transportName(k))}
	switch k {
	case diam.SCTP, diam.DTLSOverSCTP:
		a = append(a, NetworkTransportKey.String("sctp"))
	case diam.TCP, diam.TLSOverTCP:
		a = append(a, NetworkTransportKey.String("tcp"))
	}
	if s.Kind == diam.SecurityTLS || s.Kind == diam.SecurityDTLS || k.IsSecure() {
		return append(a, negotiatedAttrs(k, s)...)
	}
	return append(a, SecurityKindKey.String(securityName(k, s.Kind)))
}

func writeDelivery(err error) (attribute.KeyValue, bool) {
	if err == nil {
		return WriteDeliveryKey.String("sent"), true
	}
	var w *diam.WriteError
	if !errors.As(err, &w) || w == nil {
		return attribute.KeyValue{}, false
	}
	d := min(w.Delivery, diam.DeliveryUnknown)
	return WriteDeliveryKey.String(d.String()), true
}

func (t *Tracer) appendInboundAttrs(a []attribute.KeyValue, c diam.Conn, m *diam.Message) []attribute.KeyValue {
	size := int64(m.Header.MessageLength)
	a = append(a, MessageSizeKey.Int64(size))
	info := m.TransportInfo()
	var k diam.Transport
	if tc, ok := diam.ConnAs[diam.TransportConn](c); ok {
		k = tc.Transport()
		s := tc.Security()
		a = append(a, transportAttrs(k, s.Summary())...)
		if k.IsSecure() {
			a = append(a, SecurityResumedKey.Bool(s.Resumed))
		}
		if k == diam.SCTP && s.SCTPAuth != diam.AuthNotApplicable {
			auth := "unverified"
			if s.SCTPAuth == diam.AuthVerified {
				auth = "verified"
			}
			a = append(a, SCTPAuthKey.String(auth))
		}
	}
	if k.IsSCTP() || info.PPID != 0 {
		a = append(a, SCTPStreamIDKey.Int(int(info.Stream)), SCTPUnorderedKey.Bool(info.Unordered))
		if info.PPID == diam.DiameterSCTPPPID || info.PPID == diam.DiameterDTLSSCTPPPID {
			a = append(a, SCTPPPIDKey.Int64(int64(info.PPID)))
		}
	}
	// ConnLifecycle exposes the same generation and retirement as Snapshot
	// without querying addresses or locking the pending request table.
	if l, ok := diam.ConnAs[diam.ConnLifecycle](c); ok {
		a = append(a, ConnectionGenerationKey.Int64(int64(l.Generation())))
		switch l.RetirementReason() {
		case diam.SCTPAssociationRestart:
			a = append(a, RetirementReasonKey.String("association_restart"))
		case diam.AcceptedCERRenewal:
			a = append(a, RetirementReasonKey.String("accepted_cer_renewal"))
		}
	}
	if t.metrics != nil && t.metrics.messageSize != nil && size > 0 {
		t.metrics.recordSize(c, diam.DirectionInbound, size)
	}
	return a
}

// Keep exporter failures outside application handling, as for request metrics.
func (m *metricsInstruments) recordSize(c diam.Conn, d diam.Direction, n int64) {
	defer func() { _ = recover() }()
	var k diam.Transport
	if tc, ok := diam.ConnAs[diam.TransportConn](c); ok {
		k = tc.Transport()
	}
	m.messageSize.Record(context.Background(), n, metric.WithAttributeSet(messageLabels(k, d)))
}
