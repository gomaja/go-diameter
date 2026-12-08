package diam

import (
	"bytes"
	"log"
	"testing"

	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
)

func TestReadMessageUnknownCommandWithoutPlaceholder(t *testing.T) {
	p, err := dict.NewParser()
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)

	const (
		unregisteredApp = 16777216
		unknownCode     = 999
	)
	for _, flags := range []uint8{RequestFlag, 0} {
		m := NewMessage(unknownCode, flags, unregisteredApp, 11, 22, p)
		m.AddAVP(NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sess;1;1")))
		m.AddAVP(NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(Success)))

		var wire bytes.Buffer
		if _, err := m.WriteTo(&wire); err != nil {
			t.Fatalf("flags %#02x: WriteTo: %v", flags, err)
		}
		got, err := ReadMessage(&wire, p)
		if err != nil {
			t.Fatalf("flags %#02x: ReadMessage: %v", flags, err)
		}
		if got.Header.ApplicationID != unregisteredApp || got.Header.CommandCode != unknownCode {
			t.Fatalf("flags %#02x: header = %+v", flags, got.Header)
		}
		if len(got.AVP) != 2 {
			t.Fatalf("flags %#02x: AVPs = %d, want 2", flags, len(got.AVP))
		}
		if cap(got.AVP) != unknownCommandAVPCap {
			t.Fatalf("flags %#02x: cap(AVP) = %d, want %d", flags, cap(got.AVP), unknownCommandAVPCap)
		}
		if got.maxAVPsFor(nil) != unknownCommandAVPCap {
			t.Fatalf("flags %#02x: maxAVPsFor(nil) = %d, want %d", flags, got.maxAVPsFor(nil), unknownCommandAVPCap)
		}
	}
	if logged.Len() > 0 {
		t.Fatalf("decoding unknown command wrote to standard logger: %q", logged.String())
	}
}
