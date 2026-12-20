// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package smparser

import (
	"fmt"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/internal/base"
)

var (
	// ErrMissingResultCode is returned by Parse when
	// the message does nt contain a Result-Code AVP.
	ErrMissingResultCode = base.ErrMissingResultCode

	// ErrMissingOriginHost identifies an absent Origin-Host AVP. CER.Parse
	// wraps it in a *diam.MessageError with ResultCode 5005 and a Failed-AVP
	// example (RFC 6733 §7.1.5); use errors.Is, not equality.
	ErrMissingOriginHost = base.ErrMissingOriginHost

	// ErrMissingOriginRealm identifies an absent Origin-Realm AVP. CER.Parse
	// wraps it in a *diam.MessageError with ResultCode 5005 and a Failed-AVP
	// example (RFC 6733 §7.1.5); use errors.Is, not equality.
	ErrMissingOriginRealm = base.ErrMissingOriginRealm

	// ErrMissingApplication is returned by Parse when
	// the CER does not contain any Acct-Application-Id or
	// Auth-Application-Id, or their embedded versions in
	// the Vendor-Specific-Application-Id AVP.
	ErrMissingApplication = base.ErrMissingApplication

	// ErrNoCommonSecurity reports that none of the CER or CEA security offers is
	// usable on this transport (RFC 6733 §§5.3, 6.10).
	ErrNoCommonSecurity = base.ErrNoCommonSecurity

	// ErrNoCommonApplication is returned by Parse when the
	// received application IDs do not intersect the local capabilities
	// selected by ParseOptions (RFC 6733 §5.3).
	ErrNoCommonApplication = base.ErrNoCommonApplication
)

// ErrUnexpectedAVP is returned by Parse when the code of the AVP passed
// as AcctApplicationID, AuthApplicationID or VendorSpecificApplicationID
// and its embedded AVPs do not match their names.
type ErrUnexpectedAVP struct {
	AVP *diam.AVP
}

// Error implements the error interface.
func (e *ErrUnexpectedAVP) Error() string {
	return fmt.Sprintf("unexpected AVP: %s", e.AVP)
}

func adaptError(err error) error {
	if unexpected, ok := err.(*base.ErrUnexpectedAVP); ok {
		return &ErrUnexpectedAVP{AVP: unexpected.AVP}
	}
	return err
}

func validateBaseCommand(m *diam.Message, code uint32, request bool) *diam.MessageError {
	if m == nil || m.Header == nil {
		return &diam.MessageError{ResultCode: diam.UnableToComply, Err: fmt.Errorf("nil message or header")}
	}
	if m.Header.Version != 1 {
		return &diam.MessageError{ResultCode: diam.UnsupportedVersion, Err: fmt.Errorf("unsupported Diameter version %d (RFC 6733 §3)", m.Header.Version)}
	}
	if m.Header.MessageLength < diam.HeaderLength || m.Header.MessageLength%4 != 0 || m.Header.MessageLength > 0xffffff {
		return &diam.MessageError{ResultCode: diam.InvalidMessageLength, Err: fmt.Errorf("invalid Diameter message length %d (RFC 6733 §3, Verified Erratum 3805)", m.Header.MessageLength)}
	}
	actualLen, err := safeMessageLength(m)
	if err != nil {
		return &diam.MessageError{ResultCode: diam.InvalidMessageLength, Err: err}
	}
	if uint32(actualLen) != m.Header.MessageLength {
		return &diam.MessageError{ResultCode: diam.InvalidMessageLength, Err: fmt.Errorf("diameter message length %d does not match represented length %d (RFC 6733 §3, Verified Erratum 3805)", m.Header.MessageLength, actualLen)}
	}
	if m.Header.CommandCode != code {
		return &diam.MessageError{ResultCode: diam.CommandUnsupported, Err: fmt.Errorf("unexpected command code %d, want %d", m.Header.CommandCode, code)}
	}
	if (m.Header.CommandFlags&diam.RequestFlag != 0) != request {
		return &diam.MessageError{ResultCode: diam.InvalidHDRBits, Err: fmt.Errorf("unexpected request flag 0x%x for command %d", m.Header.CommandFlags, code)}
	}
	return base.ValidateMessage(m)
}

func safeMessageLength(m *diam.Message) (int, error) {
	total := diam.HeaderLength
	avpPath := make(map[*diam.AVP]bool)
	groupPath := make(map[*diam.GroupedAVP]bool)
	for _, a := range m.AVP {
		n, err := safeAVPLength(a, avpPath, groupPath, 0)
		if err != nil {
			return 0, err
		}
		total += n
		if total > 0xffffff {
			return 0, fmt.Errorf("diameter message length exceeds 24-bit maximum")
		}
	}
	return total, nil
}

func safeAVPLength(a *diam.AVP, avpPath map[*diam.AVP]bool, groupPath map[*diam.GroupedAVP]bool, depth int) (int, error) {
	if a == nil {
		return 0, fmt.Errorf("nil AVP in message")
	}
	if depth > 64 {
		return 0, fmt.Errorf("grouped AVP nesting exceeds maximum depth")
	}
	if avpPath[a] {
		return 0, fmt.Errorf("cyclic AVP reference in message")
	}
	if group, ok := a.Data.(*diam.GroupedAVP); ok {
		if group == nil {
			return a.Len(), nil
		}
		if groupPath[group] {
			return 0, fmt.Errorf("cyclic GroupedAVP reference in message")
		}
		avpPath[a] = true
		groupPath[group] = true
		defer func() {
			delete(avpPath, a)
			delete(groupPath, group)
		}()
		headerLen := 8
		if a.Flags&0x80 != 0 {
			headerLen = 12
		}
		body := 0
		for _, child := range group.AVP {
			n, err := safeAVPLength(child, avpPath, groupPath, depth+1)
			if err != nil {
				return 0, err
			}
			body += n
			if body > 0xffffff {
				return 0, fmt.Errorf("grouped AVP length exceeds 24-bit maximum")
			}
		}
		total := headerLen + body
		if rem := total % 4; rem != 0 {
			total += 4 - rem
		}
		return total, nil
	}
	return a.Len(), nil
}
