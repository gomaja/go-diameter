package dict_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/gomaja/go-diameter/diam/dict"
)

func TestDictionaryXMLSemanticValidationParity(t *testing.T) {
	invalid := []struct {
		name string
		xml  string
	}{
		{
			"command code overflow 24-bit",
			`<diameter><application id="42"><command code="16777216" name="Big" short="BG"><request/><answer/></command></application></diameter>`,
		},
		{
			"duplicate command rule",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Unsigned32"/></avp><command code="300" name="C" short="C"><request><rule avp="A"/><rule avp="A"/></request><answer/></command></application></diameter>`,
		},
		{
			"negative rule min",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Unsigned32"/></avp><command code="300" name="C" short="C"><request><rule avp="A" min="-1"/></request><answer/></command></application></diameter>`,
		},
		{
			"max below required min",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Unsigned32"/></avp><command code="300" name="C" short="C"><request><rule avp="A" required="true" max="0"/></request><answer/></command></application></diameter>`,
		},
		{
			"conflicting must and must-not",
			`<diameter><application id="42"><avp name="A" code="1" must="M" must-not="M"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"must V without vendor",
			`<diameter><application id="42"><avp name="A" code="1" must="V"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"must-not V with vendor",
			`<diameter><application id="42"><avp name="A" code="1" vendor-id="10415" must-not="V"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"enum items on non-Enumerated",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Unsigned32"><item code="1" name="One"/></data></avp></application></diameter>`,
		},
		{
			"member rules on non-Grouped",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Unsigned32"><rule avp="AVP"/></data></avp></application></diameter>`,
		},
		{
			"AVP code 0",
			`<diameter><application id="42"><avp name="Zero-Code" code="0"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"AVP missing code",
			`<diameter><application id="42"><avp name="Missing-Code"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"AVP empty name",
			`<diameter><application id="42"><avp name="" code="1"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"AVP reserved wildcard name",
			`<diameter><application id="42"><avp name="AVP" code="1"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"AVP malformed name with space",
			`<diameter><application id="42"><avp name="Bad Name" code="1"><data type="Unsigned32"/></avp></application></diameter>`,
		},
		{
			"rule malformed member name",
			`<diameter><application id="42"><avp name="A" code="1"><data type="Grouped"><rule avp="Not Valid"/></data></avp></application></diameter>`,
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			p := new(dict.Parser)
			if err := p.Load(strings.NewReader(tc.xml)); err == nil {
				t.Fatalf("Load unexpectedly accepted %s", tc.name)
			}
		})
	}
}

func TestParserReplaceDropsSupersededSourcesAndBumpsVersion(t *testing.T) {
	p := new(dict.Parser)
	v0 := p.Version()
	xml1 := `<diameter><application id="100" name="First"><avp name="First-AVP" code="1001"><data type="Unsigned32"/></avp></application></diameter>`
	xml2 := `<diameter><application id="200" name="Second"><avp name="Second-AVP" code="2002"><data type="UTF8String"/></avp></application></diameter>`

	if err := p.Load(strings.NewReader(xml1)); err != nil {
		t.Fatal(err)
	}
	v1 := p.Version()
	if v1 <= v0 {
		t.Fatalf("Version did not increment after Load: %d -> %d", v0, v1)
	}
	if err := p.RegisterAVP(300, &dict.AVP{Name: "Reg-AVP", Code: 3003, Data: dict.Data{TypeName: "Unsigned32"}}); err != nil {
		t.Fatal(err)
	}
	v2 := p.Version()

	if err := p.Replace(strings.NewReader(xml2)); err != nil {
		t.Fatal(err)
	}
	v3 := p.Version()
	if v3 <= v2 {
		t.Fatalf("Version did not increment after Replace: %d -> %d", v2, v3)
	}
	if apps := p.Apps(); len(apps) != 1 || apps[0].ID != 200 {
		t.Fatalf("Apps() after Replace = %v, want only app 200", apps)
	}
	if _, err := p.FindAVP(100, 1001, 0); err == nil {
		t.Fatal("superseded AVP from replaced file remained visible")
	}
	if _, err := p.FindAVP(200, 2002, 0); err != nil {
		t.Fatalf("replacement AVP missing: %v", err)
	}
	if _, err := p.FindAVP(300, 3003, 0); err != nil {
		t.Fatalf("programmatic registration lost across Replace: %v", err)
	}

	// Registering an AVP identical to an XML-backed AVP is a no-op per RegisterAVP
	// contract, so a subsequent Replace dropping that XML drops the XML-backed AVP
	// while keeping genuine programmatic registrations.
	if err := p.RegisterAVP(200, &dict.AVP{Name: "Second-AVP", Code: 2002, Data: dict.Data{TypeName: "UTF8String"}}); err != nil {
		t.Fatalf("idempotent RegisterAVP failed: %v", err)
	}
	if err := p.Replace(strings.NewReader(xml1)); err != nil {
		t.Fatalf("Replace back to xml1 failed: %v", err)
	}
	if _, err := p.FindAVP(200, 2002, 0); err == nil {
		t.Fatal("XML-backed AVP from dropped source remained visible after Replace")
	}
	if _, err := p.FindAVP(300, 3003, 0); err != nil {
		t.Fatalf("genuine programmatic registration lost across second Replace: %v", err)
	}
}

func TestParserReplaceRollbackAndConcurrentReaders(t *testing.T) {
	p := new(dict.Parser)
	xmlA := `<diameter><application id="100" name="A"><avp name="Alpha" code="1001"><data type="Unsigned32"/></avp><command code="300" name="Alpha-Cmd" short="AL"><request><rule avp="Alpha" required="true"/></request><answer><rule avp="Alpha" required="true"/></answer></command></application></diameter>`
	xmlB := `<diameter><application id="100" name="B"><avp name="Beta" code="1002"><data type="UTF8String"/></avp><command code="301" name="Beta-Cmd" short="BT"><request><rule avp="Beta" required="true"/></request><answer><rule avp="Beta" required="true"/></answer></command></application></diameter>`

	if err := p.Load(strings.NewReader(xmlA)); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAVP(100, &dict.AVP{Name: "Pinned-AVP", Code: 5000, Data: dict.Data{TypeName: "Unsigned32"}}); err != nil {
		t.Fatal(err)
	}
	before := p.Snapshot()
	beforeVer := p.Version()

	// Conflicting replacement must roll back atomically without changing Snapshot or Version.
	conflictXML := `<diameter><application id="100" name="Bad"><avp name="Pinned-AVP" code="5000"><data type="UTF8String"/></avp></application></diameter>`
	if err := p.Replace(strings.NewReader(conflictXML)); !errors.Is(err, dict.ErrAVPConflict) {
		t.Fatalf("conflicting Replace error = %v, want ErrAVPConflict", err)
	}
	if p.Snapshot() != before || p.Version() != beforeVer {
		t.Fatalf("failed Replace mutated snapshot/version: ver %d -> %d", beforeVer, p.Version())
	}
	// Malformed XML replacement must also roll back atomically.
	if err := p.Replace(strings.NewReader(`<diameter><broken`)); err == nil {
		t.Fatal("malformed Replace unexpectedly succeeded")
	}
	if p.Snapshot() != before || p.Version() != beforeVer {
		t.Fatalf("malformed Replace mutated snapshot/version: ver %d -> %d", beforeVer, p.Version())
	}

	// Concurrent readers must always observe internally consistent snapshots while Replace swaps XMLs.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap := p.Snapshot()
				_, hasAlpha := snap.AVP(100, 1001, 0)
				_, hasBeta := snap.AVP(100, 1002, 0)
				_, errAlphaCmd := snap.FindCommand(100, 300)
				_, errBetaCmd := snap.FindCommand(100, 301)
				if hasAlpha == hasBeta {
					t.Errorf("inconsistent snapshot v%d: hasAlpha=%v hasBeta=%v", snap.Version(), hasAlpha, hasBeta)
					return
				}
				if hasAlpha && errAlphaCmd != nil || hasBeta && errBetaCmd != nil {
					t.Errorf("inconsistent command/AVP snapshot v%d", snap.Version())
					return
				}
			}
		}()
	}
	for i := range 30 {
		src := xmlB
		if i%2 == 1 {
			src = xmlA
		}
		if err := p.Replace(strings.NewReader(src)); err != nil {
			t.Errorf("concurrent Replace %d failed: %v", i, err)
			break
		}
	}
	close(stop)
	wg.Wait()
}
