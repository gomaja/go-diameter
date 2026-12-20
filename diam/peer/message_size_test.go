package peer

import (
	"errors"
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
)

type limitedSessionConn struct{ diam.Conn }

func (limitedSessionConn) MaxMessageSize() int       { return diam.MaxDTLSSCTPMessageBytes }
func (limitedSessionConn) Transport() diam.Transport { return diam.DTLSOverSCTP }

func TestMessageSizeAdmissionAndFailover(t *testing.T) {
	m, actors, sessions := outboundTestManager(t)
	small, wide := sessions[0], sessions[1]
	small.c = limitedSessionConn{small.c}
	if err := m.SetRoutes([]Route{{Realm: "example.net", ApplicationID: 4, PeerHosts: []datatype.DiameterIdentity{"a.example.net", "b.example.net"}}}); err != nil {
		t.Fatal(err)
	}
	request := outboundRequest("", "example.net")
	request.AddAVP(diam.NewAVP(avp.UserName, 0, 0, datatype.UTF8String(make([]byte, 16388-request.Len()-8))))
	result := sendAsync(m, t.Context(), request)
	sent := nextWrite(t, wide)
	if sent.Header.CommandFlags&diam.RetransmittedFlag != 0 || sent.Len() != 16388 {
		t.Fatal(sent.Header)
	}
	m.receiveAnswer(wide, sent.Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
	wide.c = limitedSessionConn{wide.c}
	_, err := m.Send(t.Context(), request)
	for _, e := range []error{err, small.send(request, false)} {
		var we *diam.WriteError
		var size *diam.MessageSizeError
		if !errors.As(e, &we) || we.Stage != diam.WriteGate || we.Delivery != diam.NotSent || !errors.As(e, &size) || size.Size != 16388 || !errors.Is(e, diam.ErrMessageTooLarge) {
			t.Fatal(e)
		}
	}
	if len(small.writes) != 0 || actors[0].pendingCount != 0 || small.c.Closed() || wide.c.Closed() {
		t.Fatal("rejection changed session state")
	}
	result = sendAsync(m, t.Context(), outboundRequest("", "example.net"))
	m.receiveAnswer(small, nextWrite(t, small).Answer(diam.Success))
	if r := <-result; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestDuplicateReplaySizeIncludesProxyPath(t *testing.T) {
	now := time.Now()
	d := duplicateSuppressor{cfg: DuplicateSuppressionConfig{MaxAnswerBytes: 65536, MaxBytes: 65536}}
	e := duplicateEntry{state: duplicateReady, answer: make([]byte, 16384), expires: now.Add(time.Minute)}
	if wire, err := d.replayBuffer(limitedSessionConn{}, &e, 4, now); wire != nil || !errors.Is(err, diam.ErrMessageTooLarge) || d.bytes != 0 || e.state != duplicateReady {
		t.Fatalf("replay: %d bytes, %v", len(wire), err)
	}
}
