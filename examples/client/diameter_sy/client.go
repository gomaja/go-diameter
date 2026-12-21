// Copyright 2013-2015 go-diameter authors.  All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Diameter client example. This is by no means a complete client.
// The synthetic initial Sy request demonstrates encoding and exchange; a real
// PCRF also needs an active IP-CAN session (TS 29.219 V19.0.0 §4.4.1).
//
// Use -ssl for TLS over TCP. Supply -cert_file and -key_file together
// if the peer requests a client certificate. Use external protection
// outside an isolated lab when connecting without TLS.
//
// When the client connects, the underlying state machine (diam/sm package)
// performs the handshake (CER/CEA) and returns a connection. If the
// client is configured with watchdog, it automatically sends DWR and
// handles DWA in background.
//
// The -hello command line flag makes the client connect, handshake,
// send a Spending-Limit-Request and wait for its answer.

package main

import (
	"errors"
	"flag"
	"log"
	"math/rand"
	"net/netip"
	"strconv"
	"time"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/dict/sy"
	"github.com/gomaja/go-diameter/diam/sm"
	"github.com/gomaja/go-diameter/diam/sm/smpeer"
)

func main() {
	addr := flag.String("addr", "localhost:3868", "address in form of ip:port to connect to")
	ssl := flag.Bool("ssl", false, "connect using TLS over TCP only")
	host := flag.String("diam_host", "client", "diameter identity host")
	realm := flag.String("diam_realm", "go-diameter", "diameter identity realm")
	certFile := flag.String("cert_file", "", "tls client certificate file (optional)")
	keyFile := flag.String("key_file", "", "tls client key file (optional)")
	hello := flag.Bool("hello", false, "send a SLR message, wait for SLA")
	networkType := flag.String("network_type", "tcp", "tcp or sctp (TLS requires tcp)")
	// vendorID := flag.Uint("vendor", 10415, "Vendor ID")
	// appID := flag.Uint("app", 16777302, "AuthApplicationID")

	flag.Parse()
	if *ssl && *networkType != "tcp" && *networkType != "tcp4" && *networkType != "tcp6" {
		log.Fatal("-ssl requires TCP. See examples/dtls_sctp for DTLS over SCTP")
	}
	if (*certFile == "") != (*keyFile == "") || (!*ssl && *certFile != "") {
		log.Fatal("client credentials require -ssl, -cert_file and -key_file together")
	}
	if len(*addr) == 0 {
		flag.Usage()
	}

	dictionary, err := dict.New(sy.Dictionary())
	if err != nil {
		log.Fatal(err)
	}

	cfg := &sm.Settings{
		Dict:             dictionary,
		OriginHost:       datatype.DiameterIdentity(*host),
		OriginRealm:      datatype.DiameterIdentity(*realm),
		VendorID:         10415,
		ProductName:      "go-diameter",
		OriginStateID:    datatype.Unsigned32(time.Now().Unix()),
		FirmwareRevision: 1,
		HostIPAddresses: []datatype.Address{
			datatype.AddressFromIP(netip.MustParseAddr("127.0.0.1")),
		},
	}

	// Create the state machine (it's a diam.ServeMux) and client.
	mux, err := sm.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	// CER -> for sending
	cli := &sm.Client{
		Dict:               dictionary,
		Handler:            mux,
		MaxRetransmits:     3,
		RetransmitInterval: time.Second,
		EnableWatchdog:     true,
		WatchdogInterval:   6 * time.Second,

		VendorSpecificApplicationID: []*diam.AVP{
			diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(16777302)),
					diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(10415)),
				},
			}),
		},
	}

	// Set message handlers.
	done := make(chan struct{}, 1000)

	mux.Handle("SLA", handleSLA(done))

	connect := func() (diam.Conn, error) {
		return dial(cli, *addr, *certFile, *keyFile, *ssl, *networkType)
	}

	if *hello {
		c, err := connect() // networkType, addr
		if err != nil {
			log.Fatal(err)
		}
		err = sendSLR(c, cfg)
		if err != nil {
			log.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log.Fatal("timeout: no Spending-Limit-Answer received")
		}
		return
	}

	// Makes a persisent connection with back-off.
	log.Println("Use wireshark to see the messages, or try -hello")
	backoff := 1
	for {
		c, err := connect()
		if err != nil {
			log.Println(err)
			backoff *= 2
			if backoff > 20 {
				backoff = 20
			}
			time.Sleep(time.Duration(backoff) * time.Second)
			continue
		}
		log.Println("Client connected, handshake ok")
		backoff = 1
		notifier, ok := diam.ConnAs[diam.CloseNotifier](c)
		if !ok {
			c.Close()
			log.Fatal("connection does not expose CloseNotifier")
		}
		<-notifier.CloseNotify()
		log.Println("Client disconnected")
	}
}

func dial(cli *sm.Client, addr, cert, key string, ssl bool, networkType string) (diam.Conn, error) {
	if ssl {
		return cli.DialNetworkTLS(networkType, addr, cert, key, nil)
	}
	return cli.DialNetwork(networkType, addr)
}

func sendSLR(c diam.Conn, cfg *sm.Settings) error {
	// Get this client's metadata from the connection object,
	// which is set by the state machine after the handshake.
	// It contains the peer's Origin-Host and Realm from the
	// CER/CEA handshake. We use it to populate the AVPs below.
	meta, ok := smpeer.FromContext(c.Context())
	if !ok {
		return errors.New("peer metadata unavailable")
	}
	m, err := newSLR(cfg, meta)
	if err != nil {
		return err
	}
	log.Printf("Sending SLR to %s\n%s", c.RemoteAddr(), m)
	_, err = m.WriteTo(c)
	return err
}

// newSLR builds an initial request using the selected Sy parser.
func newSLR(cfg *sm.Settings, meta *smpeer.Metadata) (*diam.Message, error) {
	sid := "session;" + strconv.Itoa(int(rand.Uint32()))
	m := diam.NewRequest(8388635, 16777302, cfg.Dict) // SLR ID,Diameter Sy ID
	if err := addAVP(m, avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid)); err != nil {
		return nil, err
	}
	// TS 29.219 V19.0.0 §5.6.2 requires the Sy application identifier.
	if err := addAVP(m, avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(16777302)); err != nil {
		return nil, err
	}
	if err := addAVP(m, avp.OriginHost, avp.Mbit, 0, cfg.OriginHost); err != nil {
		return nil, err
	}
	if err := addAVP(m, avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm); err != nil {
		return nil, err
	}
	if err := addAVP(m, avp.DestinationRealm, avp.Mbit, 0, meta.OriginRealm); err != nil {
		return nil, err
	}
	if err := addAVP(m, avp.DestinationHost, avp.Mbit, 0, meta.OriginHost); err != nil {
		return nil, err
	}
	// TS 29.219 V19.0.0 §§5.3.0, 5.3.4: 3GPP Enumerated INITIAL_REQUEST.
	if err := addAVP(m, avp.SLRequestType, avp.Mbit|avp.Vbit, 10415, datatype.Enumerated(0)); err != nil {
		return nil, err
	}
	// TS 29.219 V19.0.0 Table 4.5.1.1/1 requires user identity initially.
	// Table 5.4 preserves Subscription-Id flags; use a synthetic NAI.
	if err := addAVP(m, avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(3)),
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String("subscriber@example.org")),
		},
	}); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func addAVP(m *diam.Message, code uint32, flags uint8, vendor uint32, data datatype.Type) error {
	_, err := m.NewAVP(code, flags, vendor, data)
	return err
}

func handleSLA(done chan struct{}) diam.HandlerFunc {

	return func(c diam.Conn, m *diam.Message) {
		log.Printf("Received SLA from %s\n%s", c.RemoteAddr(), m)
		close(done)
	}
}
