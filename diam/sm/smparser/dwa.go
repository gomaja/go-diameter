// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package smparser

import (
	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

// DWA is a Device-Watchdog-Answer message.
// See RFC 6733 section 5.5.2 for details.
type DWA struct {
	ResultCode    uint32 `avp:"Result-Code"`
	OriginStateID uint32 `avp:"Origin-State-Id"`
}

// Parse parses the given message into a fresh state and replaces the receiver
// so reusing a DWA instance never carries stale fields.
func (dwa *DWA) Parse(m *diam.Message) error {
	parsed := new(base.DWA)
	err := parsed.Parse(m)
	*dwa = DWA{
		ResultCode:    parsed.ResultCode,
		OriginStateID: parsed.OriginStateID,
	}
	return adaptError(err)
}

// ValidateAndParse runs full RFC 6733 base header, direction, grammar,
// cardinality, and AVP type validation before semantic DWA parsing.
func (dwa *DWA) ValidateAndParse(m *diam.Message) error {
	if err := validateBaseCommand(m, diam.DeviceWatchdog, false); err != nil {
		*dwa = DWA{}
		return err
	}
	return dwa.Parse(m)
}
