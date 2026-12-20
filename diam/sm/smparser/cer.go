// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package smparser

import (
	"slices"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/base"
	"github.com/gomaja/go-diameter/diam/internal/parserbridge"
)

func init() {
	parserbridge.RegisterCER(fromValidatedCER)
}

// CER is a Capabilities-Exchange-Request message.
// See RFC 6733 section 5.3.1 for details.
type CER struct {
	HostIPAddresses             []datatype.Address        `avp:"Host-IP-Address"`
	OriginHost                  datatype.DiameterIdentity `avp:"Origin-Host"`
	OriginRealm                 datatype.DiameterIdentity `avp:"Origin-Realm"`
	OriginStateID               *diam.AVP                 `avp:"Origin-State-Id"`
	InbandSecurityID            *diam.AVP                 `avp:"Inband-Security-Id"`
	AcctApplicationID           []*diam.AVP               `avp:"Acct-Application-Id"`
	AuthApplicationID           []*diam.AVP               `avp:"Auth-Application-Id"`
	VendorSpecificApplicationID []*diam.AVP               `avp:"Vendor-Specific-Application-Id"`
	appID                       []uint32                  // List of supported application IDs.
}

// ParseOptions selects the local capabilities used to validate a CER or CEA.
type ParseOptions struct {
	Role Role
	// Security describes the established transport (RFC 6733 §6.10).
	Security diam.SecurityState
	// Dictionary defaults to the message dictionary when nil (RFC 6733 §5.3).
	Dictionary *dict.Parser
	// LocalApplications overrides dictionary membership when non-nil.
	// An empty slice offers no applications; a peer relay offer still counts
	// as common (RFC 6733 §§2.4, 5.3).
	LocalApplications []uint32
}

// Parse decodes a CER and validates common security and applications
// (RFC 6733 §§5.3, 6.10). AVP errors identify the offending AVP.
// Each invocation parses into a fresh state and replaces the receiver so
// reusing a CER instance never carries fields from an earlier message.
func (cer *CER) Parse(m *diam.Message, options ParseOptions) (failedAVP *diam.AVP, err error) {
	parsed := new(base.CER)
	failedAVP, err = parsed.Parse(m, base.ParseOptions{Role: base.Role(options.Role), Security: options.Security, Dictionary: options.Dictionary, LocalApplications: options.LocalApplications})
	next := CER{
		HostIPAddresses:             parsed.HostIPAddresses,
		OriginHost:                  parsed.OriginHost,
		OriginRealm:                 parsed.OriginRealm,
		OriginStateID:               parsed.OriginStateID,
		InbandSecurityID:            parsed.InbandSecurityID,
		AcctApplicationID:           parsed.AcctApplicationID,
		AuthApplicationID:           parsed.AuthApplicationID,
		VendorSpecificApplicationID: parsed.VendorSpecificApplicationID,
	}
	if err == nil {
		next.appID = parsed.Applications()
	}
	*cer = next
	return failedAVP, adaptError(err)
}

// ValidateAndParse runs full RFC 6733 base header, direction, grammar,
// cardinality, and AVP type validation before semantic CER parsing.
func (cer *CER) ValidateAndParse(m *diam.Message, options ParseOptions) (*diam.AVP, error) {
	if err := validateBaseCommand(m, diam.CapabilitiesExchange, true); err != nil {
		*cer = CER{}
		return err.FailedAVP, err
	}
	return cer.Parse(m, options)
}

// Applications return a list of supported Application IDs.
func (cer *CER) Applications() []uint32 {
	return cer.appID
}

// fromValidatedCER copies an already validated CER and its parsed application
// list into frontend metadata without repeating RFC 6733 §5.3 negotiation.
// The application list preserves parser order and duplicates; it is distinct
// from the complete remote advertisement and the negotiated intersection.
func fromValidatedCER(parsed *base.CER, applications []uint32) *CER {
	if parsed == nil {
		return nil
	}
	return &CER{
		HostIPAddresses:             base.CloneAddresses(parsed.HostIPAddresses),
		OriginHost:                  parsed.OriginHost,
		OriginRealm:                 parsed.OriginRealm,
		OriginStateID:               base.CloneAVP(parsed.OriginStateID),
		InbandSecurityID:            base.CloneAVP(parsed.InbandSecurityID),
		AcctApplicationID:           base.CloneAVPs(parsed.AcctApplicationID),
		AuthApplicationID:           base.CloneAVPs(parsed.AuthApplicationID),
		VendorSpecificApplicationID: base.CloneAVPs(parsed.VendorSpecificApplicationID),
		appID:                       slices.Clone(applications),
	}
}

// Clone returns an independent copy of the parsed CER, including AVPs and
// the application list used by peer metadata.
func (cer *CER) Clone() *CER {
	if cer == nil {
		return nil
	}
	copy := *cer
	copy.HostIPAddresses = base.CloneAddresses(cer.HostIPAddresses)
	copy.appID = append([]uint32(nil), cer.appID...)
	copy.OriginStateID = base.CloneAVP(cer.OriginStateID)
	copy.InbandSecurityID = base.CloneAVP(cer.InbandSecurityID)
	copy.AcctApplicationID = base.CloneAVPs(cer.AcctApplicationID)
	copy.AuthApplicationID = base.CloneAVPs(cer.AuthApplicationID)
	copy.VendorSpecificApplicationID = base.CloneAVPs(cer.VendorSpecificApplicationID)
	return &copy
}
