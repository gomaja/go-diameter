// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package smparser

import (
	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

// DWR is a Device-Watchdog-Request message.
// See RFC 6733 section 5.5.1 for details.
type DWR struct {
	OriginHost    datatype.DiameterIdentity `avp:"Origin-Host"`
	OriginRealm   datatype.DiameterIdentity `avp:"Origin-Realm"`
	OriginStateID *diam.AVP                 `avp:"Origin-State-Id"`
}

// Parse parses and validates the given message, and returns nil when
// all AVPs are ok. Each invocation parses into a fresh state and replaces
// the receiver so reusing a DWR instance never carries stale fields.
func (dwr *DWR) Parse(m *diam.Message) error {
	parsed := new(base.DWR)
	err := parsed.Parse(m)
	*dwr = DWR{
		OriginHost:    parsed.OriginHost,
		OriginRealm:   parsed.OriginRealm,
		OriginStateID: parsed.OriginStateID,
	}
	return adaptError(err)
}

// ValidateAndParse runs full RFC 6733 base header, direction, grammar,
// cardinality, and AVP type validation before semantic DWR parsing.
func (dwr *DWR) ValidateAndParse(m *diam.Message) error {
	if err := validateBaseCommand(m, diam.DeviceWatchdog, true); err != nil {
		*dwr = DWR{}
		return err
	}
	return dwr.Parse(m)
}
