package sm

import (
	"testing"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/dict/creditcontrol"
)

func TestApplicationWriteErrorClosesByteStreamConn(t *testing.T) {
	testDict := newSMTestDictionary(creditcontrol.Dictionary())
	p := newProtocolLocalWire(t, nil, true)

	writeErr := make(chan error, 1)
	closedAfterWrite := make(chan bool, 1)
	p.sm.HandleIdx(diam.CommandIndex{AppID: 1001, Code: 0xeef0, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		ans := m.Answer(diam.Success)
		_, err := ans.WriteTo(c)
		writeErr <- err
		closedAfterWrite <- c.Closed()
		// Return without calling c.Close(); a failed byte-stream write must
		// close the connection itself.
	}))

	p.faults.write.Store(true)
	req := diam.NewMessage(0xeef0, diam.RequestFlag, 1001, 0x9101, 0x9102, testDict)
	p.send(t, req)

	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("application write succeeded, want injected write failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("application handler did not run")
	}
	if !<-closedAfterWrite {
		t.Fatal("Conn.Closed() = false after failed application byte-stream write")
	}
	p.eof(t)
}
