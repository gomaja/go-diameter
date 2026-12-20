// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package smparser

import (
	"fmt"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/parserbridge"
)

func init() { parserbridge.RegisterCEA(fromValidatedCEA) }

// fromValidatedCEA preserves the parser's public error types and partial CEA
// evidence without parsing an already validated core result again.
func fromValidatedCEA(parsed *base.CEA, applications []uint32, err error) (*CEA, error) {
	var cea *CEA
	if parsed != nil {
		cea = (&CEA{
			HostIPAddresses: parsed.HostIPAddresses, ResultCode: parsed.ResultCode,
			OriginHost: parsed.OriginHost, OriginRealm: parsed.OriginRealm,
			OriginStateID: parsed.OriginStateID, VendorID: parsed.VendorID,
			ProductName: parsed.ProductName, SupportedVendorID: parsed.SupportedVendorID,
			AcctApplicationID: parsed.AcctApplicationID, AuthApplicationID: parsed.AuthApplicationID,
			VendorSpecificApplicationID: parsed.VendorSpecificApplicationID,
			FailedAVP:                   parsed.FailedAVP, ErrorMessage: parsed.ErrorMessage, appID: applications,
		}).Clone()
	}
	if failed, ok := err.(*base.ErrFailedResultCode); ok {
		if cea == nil {
			cea, _ = fromValidatedCEA(failed.CEA, nil, nil)
		}
		return cea, &ErrFailedResultCode{CEA: cea.Clone()}
	}
	return cea, adaptError(err)
}

// CEA is a Capabilities-Exchange-Answer message.
// See RFC 6733 section 5.3.2 for details.
type CEA struct {
	HostIPAddresses             []datatype.Address        `avp:"Host-IP-Address"`
	ResultCode                  uint32                    `avp:"Result-Code"`
	OriginHost                  datatype.DiameterIdentity `avp:"Origin-Host"`
	OriginRealm                 datatype.DiameterIdentity `avp:"Origin-Realm"`
	OriginStateID               uint32                    `avp:"Origin-State-Id"`
	VendorID                    uint32                    `avp:"Vendor-Id"`           // Peer's Vendor-Id (RFC 6733 §5.3.2, mandatory).
	ProductName                 string                    `avp:"Product-Name"`        // Peer's Product-Name (RFC 6733 §5.3.2, mandatory).
	SupportedVendorID           []*diam.AVP               `avp:"Supported-Vendor-Id"` // Vendor-Ids the peer supports (RFC 6733 §5.3.2).
	AcctApplicationID           []*diam.AVP               `avp:"Acct-Application-Id"`
	AuthApplicationID           []*diam.AVP               `avp:"Auth-Application-Id"`
	VendorSpecificApplicationID []*diam.AVP               `avp:"Vendor-Specific-Application-Id"`
	FailedAVP                   []*diam.AVP               `avp:"Failed-AVP"`
	ErrorMessage                string                    `avp:"Error-Message"`
	appID                       []uint32                  // List of supported application IDs.
}

// ErrFailedResultCode is returned by Dial or DialTLS when the handshake
// answer (CEA) contains a Result-Code AVP that is not success (2001).
type ErrFailedResultCode struct {
	*CEA
}

// Error implements the error interface.
func (e ErrFailedResultCode) Error() string {
	return fmt.Sprintf("failed Result-Code AVP: %d", e.ResultCode)
}

// Parse decodes and validates a CEA against the local capabilities offered on
// this connection (RFC 6733 §5.3.2), using the same options as CER.Parse.
// Each invocation parses into a fresh state and replaces the receiver so
// reusing a CEA instance never carries fields from an earlier message.
func (cea *CEA) Parse(m *diam.Message, options ParseOptions) error {
	parsed := new(base.CEA)
	err := parsed.Parse(m, base.ParseOptions{Role: base.Role(options.Role), Security: options.Security, Dictionary: options.Dictionary, LocalApplications: options.LocalApplications})
	next := CEA{
		ResultCode:                  parsed.ResultCode,
		HostIPAddresses:             parsed.HostIPAddresses,
		OriginHost:                  parsed.OriginHost,
		OriginRealm:                 parsed.OriginRealm,
		OriginStateID:               parsed.OriginStateID,
		VendorID:                    parsed.VendorID,
		ProductName:                 parsed.ProductName,
		SupportedVendorID:           parsed.SupportedVendorID,
		AcctApplicationID:           parsed.AcctApplicationID,
		AuthApplicationID:           parsed.AuthApplicationID,
		VendorSpecificApplicationID: parsed.VendorSpecificApplicationID,
		FailedAVP:                   parsed.FailedAVP,
		ErrorMessage:                parsed.ErrorMessage,
	}
	if err == nil {
		next.appID = parsed.Applications()
	}
	*cea = next
	if _, ok := err.(*base.ErrFailedResultCode); ok {
		return &ErrFailedResultCode{CEA: cea}
	}
	return adaptError(err)
}

// ValidateAndParse runs full RFC 6733 base header, direction, grammar,
// cardinality, and AVP type validation before semantic CEA parsing.
func (cea *CEA) ValidateAndParse(m *diam.Message, options ParseOptions) error {
	if err := validateBaseCommand(m, diam.CapabilitiesExchange, false); err != nil {
		*cea = CEA{}
		return err
	}
	return cea.Parse(m, options)
}

// Applications return a list of supported Application IDs.
func (cea *CEA) Applications() []uint32 {
	return cea.appID
}

// Clone returns an independent copy of the parsed CEA, including AVPs and
// the application list used by peer metadata.
func (cea *CEA) Clone() *CEA {
	if cea == nil {
		return nil
	}
	copy := *cea
	copy.HostIPAddresses = base.CloneAddresses(cea.HostIPAddresses)
	copy.appID = append([]uint32(nil), cea.appID...)
	copy.SupportedVendorID = base.CloneAVPs(cea.SupportedVendorID)
	copy.AcctApplicationID = base.CloneAVPs(cea.AcctApplicationID)
	copy.AuthApplicationID = base.CloneAVPs(cea.AuthApplicationID)
	copy.VendorSpecificApplicationID = base.CloneAVPs(cea.VendorSpecificApplicationID)
	copy.FailedAVP = base.CloneAVPs(cea.FailedAVP)
	return &copy
}
