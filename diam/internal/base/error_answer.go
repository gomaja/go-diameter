package base

import (
	"fmt"
	"unicode/utf8"

	"github.com/gomaja/go-diameter/diam"
	"github.com/gomaja/go-diameter/diam/avp"
	"github.com/gomaja/go-diameter/diam/datatype"
	"github.com/gomaja/go-diameter/diam/dict"
	"github.com/gomaja/go-diameter/diam/internal/validation"
)

// BuildErrorAnswer constructs RFC 6733 §§6.2 and 7 answers; Verified Errata
// 4615 and 4887 govern Failed-AVP and local Origin-Realm respectively.
func BuildErrorAnswer(request *diam.Message, cfg Settings, resultCode uint32, failedAVPs []*diam.AVP, protocolError bool) (*diam.Message, error) {
	answer := request.Answer(0)
	definitions := answer.DictionarySnapshot()
	// RFC 6733 §§7 and 7.2: application errors such as 5001 clear R and T
	// without E; protocol errors such as 3001 set E. Both copy only P.
	answer.Header.CommandFlags = request.Header.CommandFlags & diam.ProxiableFlag
	// RFC 6733 §2.5 requires zero Application-Id for every CEA/DWA/DPA,
	// including E-bit errors for invalid request headers (§7.1.3).
	if request.Header.CommandCode == diam.CapabilitiesExchange || request.Header.CommandCode == diam.DeviceWatchdog || request.Header.CommandCode == diam.DisconnectPeer {
		answer.Header.ApplicationID = 0
		if !protocolError {
			answer.Header.CommandFlags = 0
		}
	}
	if protocolError {
		answer.Header.CommandFlags |= diam.ErrorFlag
	}
	// RFC 6733 §8.3.2 places Result-Code before the Origin AVPs in RAA.
	if !protocolError {
		if _, err := answer.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode)); err != nil {
			return nil, fmt.Errorf("add Result-Code to Diameter answer: %w", err)
		}
	}

	if _, err := answer.NewAVP(avp.OriginHost, avp.Mbit, 0, cfg.OriginHost); err != nil {
		return nil, fmt.Errorf("add Origin-Host to Diameter error answer: %w", err)
	}
	// RFC 6733 §6.2, Verified Erratum 4887 requires the local Origin-Realm.
	if _, err := answer.NewAVP(avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm); err != nil {
		return nil, fmt.Errorf("add Origin-Realm to Diameter error answer: %w", err)
	}
	if protocolError {
		if _, err := answer.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode)); err != nil {
			return nil, fmt.Errorf("add Result-Code to Diameter error answer: %w", err)
		}
	}
	if cfg.OriginStateID != 0 {
		if _, err := answer.NewAVP(avp.OriginStateID, avp.Mbit, 0, cfg.OriginStateID); err != nil {
			return nil, fmt.Errorf("add Origin-State-Id to Diameter error answer: %w", err)
		}
	}
	if len(failedAVPs) != 0 {
		// RFC 6733 §7.1.5 and Verified Erratum 4615 require one
		// Failed-AVP container; it may retain the Grouped hierarchy.
		failed := &diam.GroupedAVP{AVP: failedAVPs}
		if _, err := answer.NewAVP(avp.FailedAVP, avp.Mbit, 0, failed); err != nil {
			return nil, fmt.Errorf("add Failed-AVP to Diameter error answer: %w", err)
		}
	}
	if !protocolError && request.Header.CommandCode == diam.CapabilitiesExchange {
		// RFC 6733 §5.3.2: even a permanent-error CEA retains its required
		// local capability fields when E is clear.
		addresses, err := capabilityAddresses(cfg)
		if err != nil {
			return nil, fmt.Errorf("find local addresses for error CEA: %w", err)
		}
		for _, address := range addresses {
			if _, err := answer.NewAVP(avp.HostIPAddress, avp.Mbit, 0, address); err != nil {
				return nil, err
			}
		}
		if _, err := answer.NewAVP(avp.VendorID, avp.Mbit, 0, cfg.VendorID); err != nil {
			return nil, err
		}
		if _, err := answer.NewAVP(avp.ProductName, 0, 0, cfg.ProductName); err != nil {
			return nil, err
		}
	}
	// RFC 6733 §§7.2 and 8.3.2: copy Session-Id when the complete answer
	// still fits, and place it first for application-specific answers.
	validationOption := validation.WithoutSessionID()
	for _, sessionID := range request.AVP {
		// RFC 6733 §6.2 refers to the command's Session-Id, not one
		// nested in a Grouped AVP or retained as peer evidence.
		if sessionID == nil || sessionID.Code != avp.SessionID || sessionID.VendorID != 0 {
			continue
		}
		s, ok := sessionID.Data.(datatype.UTF8String)
		if !ok || !utf8.ValidString(string(s)) {
			break // Do not reuse or substitute undecodable/invalid Session-Id evidence (§7.5).
		}
		validationOption = validation.ErrorAnswer{}
		if answer.Len()+sessionID.Len() > diam.MaxMessageLength {
			break
		}
		copied := rebuildAnswerAVP(sessionID, answer.Header.ApplicationID, definitions, 0)
		if copied == nil {
			continue
		}
		answer.InsertAVP(copied)
		break
	}
	// RFC 6733 §§3.2 and 7.1.5: permanent errors keep the application
	// answer grammar. Reconstruct required fields independently of the
	// Failed-AVP evidence above.
	if !protocolError {
		const maxSynthesizedMissingAVPs = 32
		synthesizedAll := false
		for i := 0; i < maxSynthesizedMissingAVPs; i++ {
			validationErr := answer.ValidateErrorAnswer(validationOption)
			if validationErr == nil {
				synthesizedAll = true
				break
			}
			if validationErr.ResultCode != diam.MissingAVP || validationErr.FailedAVP == nil {
				return nil, fmt.Errorf("cannot form valid Diameter error answer: %w", validationErr)
			}
			missing := validationErr.FailedAVP
			synthesized := true
			// RFC 6733 §§3, 6.8, 6.9 and RFC 8506 §3.2. The header is
			// authoritative even if the request supplied a conflicting value.
			if missing.VendorID == 0 && (missing.Code == avp.AuthApplicationID || missing.Code == avp.AcctApplicationID) {
				missing.Data = datatype.Unsigned32(answer.Header.ApplicationID)
				answer.AddAVP(missing)
				continue
			}
			for _, received := range request.AVP {
				if received != nil && received.Code == missing.Code && received.VendorID == missing.VendorID && received.Data != nil {
					if rebuilt := rebuildAnswerAVP(received, answer.Header.ApplicationID, definitions, 0); rebuilt != nil {
						missing = rebuilt
						synthesized = false
						break
					}
				}
			}
			// RFC 6733 §§7.1.5, 7.2, 7.5: if a required command value is
			// unknowable, use the generic permanent-error grammar. Never
			// promote its zero-filled Failed-AVP example to an identifier.
			def, err := definitions.FindAVP(answer.Header.ApplicationID, missing.Code, missing.VendorID)
			if synthesized && err == nil && validation.NeedsRequestValue(def) {
				if resultCode < 5000 || resultCode >= 6000 {
					return nil, fmt.Errorf("cannot reconstruct %s: %w", def.Name, validationErr)
				}
				answer.Header.CommandFlags |= diam.ErrorFlag
				// Preserve the other CCR identifier if it follows the missing
				// field in the answer grammar (RFC 8506 §§3.2, 8.2–8.3).
				if request.Header.CommandCode == diam.CreditControl && missing.Code == avp.CCRequestType && missing.VendorID == 0 {
					number := findTopLevelAVP(request, avp.CCRequestNumber)
					if copied := rebuildAnswerAVP(number, answer.Header.ApplicationID, definitions, 0); copied != nil {
						answer.AddAVP(copied)
					}
				}
				continue
			}
			// RFC 6733 §6.11: a missing VSAI needs one application-ID
			// alternative, not two independent optional members. The header
			// supplies the application even when decoding stopped before VSAI.
			if missing.Code == avp.VendorSpecificApplicationID && missing.VendorID == 0 {
				if group, ok := missing.Data.(*diam.GroupedAVP); ok && group != nil {
					if synthesized {
						if app, err := definitions.App(answer.Header.ApplicationID); err == nil {
							for _, child := range group.AVP {
								if child != nil && child.Code == avp.VendorID && child.VendorID == 0 {
									child.Data = datatype.Unsigned32(app.ApplicationVendor())
								}
							}
						}
					}
					choice := false
					for _, child := range group.AVP {
						if child != nil && child.VendorID == 0 && (child.Code == avp.AuthApplicationID || child.Code == avp.AcctApplicationID) {
							child.Data = datatype.Unsigned32(answer.Header.ApplicationID)
							choice = true
						}
					}
					if !choice {
						code := uint32(avp.AuthApplicationID)
						if app, err := definitions.App(answer.Header.ApplicationID); err == nil && app.Type == "acct" {
							code = avp.AcctApplicationID
						}
						group.AVP = append(group.AVP, diam.NewAVP(code, avp.Mbit, 0, datatype.Unsigned32(answer.Header.ApplicationID)))
					}
				}
			}
			if synthesized {
				normalizeSynthesizedAnswerAVP(missing, answer.Header.ApplicationID, definitions, 0)
			}
			answer.AddAVP(missing)
		}
		if !synthesizedAll {
			if validationErr := answer.ValidateErrorAnswer(validationOption); validationErr != nil {
				if validationErr.ResultCode == diam.MissingAVP {
					return nil, fmt.Errorf("too many missing AVPs in Diameter error answer")
				}
				return nil, fmt.Errorf("cannot form valid Diameter error answer: %w", validationErr)
			}
		}
	} else if validationErr := answer.ValidateErrorAnswer(validationOption); validationErr != nil {
		return nil, fmt.Errorf("cannot form valid Diameter error answer: %w", validationErr)
	}

	return answer, nil
}

// normalizeSynthesizedAnswerAVP replaces raw zero-filled Address placeholders
// produced for RFC 6733 §7.5 Failed-AVP reporting with a valid zero-valued
// IPv4 Address (0.0.0.0) when synthesizing required fields of the answer body
// itself, including inside required Grouped AVPs.
func normalizeSynthesizedAnswerAVP(a *diam.AVP, appID uint32, definitions *dict.Snapshot, depth int) {
	if a == nil || definitions == nil || depth > definitions.MaxGroupedDepth() {
		return
	}
	if a.Code == avp.FailedAVP && a.VendorID == 0 {
		return
	}
	def, err := definitions.FindAVP(appID, a.Code, a.VendorID)
	if err != nil {
		return
	}
	switch def.Data.Type {
	case datatype.AddressType:
		if _, raw := a.Data.(datatype.Unknown); raw {
			a.Data = datatype.Address{Family: datatype.AddressFamilyIPv4, Value: []byte{0, 0, 0, 0}}
		}
	case datatype.GroupedType:
		if group, ok := a.Data.(*diam.GroupedAVP); ok && group != nil {
			for _, child := range group.AVP {
				normalizeSynthesizedAnswerAVP(child, appID, definitions, depth+1)
			}
		}
	}
}

// BuildMinimalPermanentErrorAnswer constructs an E-clear RFC 6733 §§6.2 and 7.1.5 (Erratum 4887)
// permanent-failure answer for a command absent from the dictionary, placing a
// valid request Session-Id first when it fits within MaxMessageLength.
func BuildMinimalPermanentErrorAnswer(m *diam.Message, cfg Settings, code uint32) *diam.Message {
	answer := m.Answer(code)
	answer.Header.CommandFlags = m.Header.CommandFlags & diam.ProxiableFlag
	answer.AddAVP(diam.NewAVP(avp.OriginHost, avp.Mbit, 0, cfg.OriginHost))
	answer.AddAVP(diam.NewAVP(avp.OriginRealm, avp.Mbit, 0, cfg.OriginRealm))
	if cfg.OriginStateID != 0 {
		answer.AddAVP(diam.NewAVP(avp.OriginStateID, avp.Mbit, 0, cfg.OriginStateID))
	}
	if sid := findTopLevelAVP(m, avp.SessionID); sid != nil {
		if s, ok := sid.Data.(datatype.UTF8String); ok && utf8.ValidString(string(s)) {
			copied := diam.NewAVP(avp.SessionID, avp.Mbit, 0, s)
			if answer.Len()+copied.Len() <= diam.MaxMessageLength {
				answer.InsertAVP(copied)
			}
		}
	}
	return answer
}

func findTopLevelAVP(m *diam.Message, code uint32) *diam.AVP {
	if m == nil {
		return nil
	}
	for _, a := range m.AVP {
		if a != nil && a.Code == code && a.VendorID == 0 && a.Flags&avp.Vbit == 0 {
			return a
		}
	}
	return nil
}

// FitErrorAnswer trims optional diagnostics only on locally generated errors.
// Preserve mandatory command fields and the entire Proxy-Info path (RFC 6733
// §§6.2, 7.2, 7.5). Never edit a message already visible to observers.
func FitErrorAnswer(c diam.Conn, m *diam.Message) *diam.Message {
	maximum := diam.MaxMessageSize(c)
	if maximum == 0 || m.Header.CommandFlags&diam.RequestFlag != 0 || m.Len() <= maximum {
		return m
	}
	result := findTopLevelAVP(m, avp.ResultCode)
	if result == nil {
		return m
	}
	code, ok := result.Data.(datatype.Unsigned32)
	if !ok || code < 3000 {
		return m
	}
	candidate := *m
	header := *m.Header
	candidate.Header = &header
	candidate.AVP = append([]*diam.AVP(nil), m.AVP...)
	for _, id := range []uint32{avp.FailedAVP, avp.SessionID} {
		if candidate.DeleteAVP(id, 0) == 0 || candidate.Len() > maximum {
			continue
		}
		if _, err := candidate.DictionarySnapshot().FindCommand(header.ApplicationID, header.CommandCode); err == nil {
			if candidate.ValidateErrorAnswer(validation.WithoutSessionID()) != nil {
				return m
			}
		}
		return &candidate
	}
	return m
}
