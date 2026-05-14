package sddl

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// SDDL ACE-type two-letter codes, [MS-DTYP] §2.5.1.1.
var aceTypeToCode = map[uint8]string{
	aceTypeAccessAllowed:             "A",
	aceTypeAccessDenied:              "D",
	aceTypeSystemAudit:               "AU",
	aceTypeSystemAlarm:               "AL",
	aceTypeAccessAllowedObject:       "OA",
	aceTypeAccessDeniedObject:        "OD",
	aceTypeSystemAuditObject:         "OU",
	aceTypeSystemAlarmObject:         "OL",
	aceTypeAccessAllowedCallback:     "XA",
	aceTypeAccessDeniedCallback:      "XD",
	aceTypeAccessAllowedCallbackObj:  "ZA",
	aceTypeSystemAuditCallback:       "XU",
	aceTypeSystemMandatoryLabel:      "ML",
	aceTypeSystemResourceAttribute:   "RA",
	aceTypeSystemScopedPolicyID:      "SP",
	aceTypeAccessFilterCallback:      "FL",
}

var codeToACEType = func() map[string]uint8 {
	m := make(map[string]uint8, len(aceTypeToCode))
	for k, v := range aceTypeToCode {
		m[v] = k
	}
	return m
}()

// ACE-flag two-letter codes. Emitted in this canonical order; parser accepts
// any order. Note that bit 0x40 has two interpretations (SA on audit ACEs,
// TP on TRUST_LABEL ACEs); we emit "SA" because audit is overwhelmingly more
// common in practice.
type aceFlagEntry struct {
	code string
	bit  uint8
}

var aceFlagEmitOrder = []aceFlagEntry{
	{"OI", aceFlagObjectInherit},
	{"CI", aceFlagContainerInherit},
	{"NP", aceFlagNoPropagateInherit},
	{"IO", aceFlagInheritOnly},
	{"ID", aceFlagInherited},
	{"CR", aceFlagCritical},
	{"SA", aceFlagSuccessfulAccess},
	{"FA", aceFlagFailedAccess},
}

var aceFlagParseCodes = func() map[string]uint8 {
	m := make(map[string]uint8, len(aceFlagEmitOrder)+1)
	for _, e := range aceFlagEmitOrder {
		m[e.code] = e.bit
	}
	// "TP" is an alias for the SA bit on TRUST_LABEL ACEs.
	m["TP"] = aceFlagSuccessfulAccess
	return m
}()

func formatACEFlags(f uint8) string {
	var b strings.Builder
	for _, e := range aceFlagEmitOrder {
		if f&e.bit != 0 {
			b.WriteString(e.code)
		}
	}
	return b.String()
}

func parseACEFlags(in string) (uint8, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return 0, nil
	}
	if len(in)%2 != 0 {
		return 0, fmt.Errorf("sddl: ACE flags %q has odd length (expected pairs of letters)", in)
	}
	var f uint8
	for i := 0; i < len(in); i += 2 {
		code := in[i : i+2]
		bit, ok := aceFlagParseCodes[code]
		if !ok {
			return 0, fmt.Errorf("sddl: unknown ACE flag code %q", code)
		}
		f |= bit
	}
	return f, nil
}

// sddlString renders an ACE in SDDL syntax:
//
//	(type;flags;rights;object_guid;inherited_object_guid;account_sid[;conditional])
//
// For unmodelled ACE types (those without aceTypeToCode entries) we fall back
// to a hexadecimal escape of the entire body, which is non-standard but
// preserves information for inspection. In practice we don't emit those for
// real Windows traffic.
func (a *ace) sddlString() string {
	code, ok := aceTypeToCode[a.aceType]
	if !ok {
		return fmt.Sprintf("(unknown-ace-type=0x%02X;%s;raw=%x)",
			a.aceType, formatACEFlags(a.aceFlags), a.body)
	}
	mask, objFlags, objectType, inheritGUID, principal, trailing, err := a.decodeBody()
	if err != nil {
		return fmt.Sprintf("(malformed-ace=%s;%s;raw=%x;err=%v)",
			code, formatACEFlags(a.aceFlags), a.body, err)
	}
	var b strings.Builder
	b.WriteByte('(')
	b.WriteString(code)
	b.WriteByte(';')
	b.WriteString(formatACEFlags(a.aceFlags))
	b.WriteByte(';')
	b.WriteString(formatMask(mask))
	b.WriteByte(';')
	if isObjectACE(a.aceType) {
		if objFlags&objFlagObjectTypePresent != 0 {
			b.WriteString(guidString(objectType))
		}
		b.WriteByte(';')
		if objFlags&objFlagInheritedObjectTypePresent != 0 {
			b.WriteString(guidString(inheritGUID))
		}
		b.WriteByte(';')
	} else {
		// Two empty positions to match the canonical six-segment form.
		b.WriteString(";;")
	}
	if principal != nil {
		b.WriteString(principal.sddlString())
	}
	if len(trailing) > 0 {
		// Callback ACE conditional expression or resource attribute payload.
		// We emit it as a hex blob inside a final segment so round-trip is
		// lossless without us having to model the conditional grammar.
		b.WriteString(";#")
		for _, c := range trailing {
			b.WriteString(fmt.Sprintf("%02x", c))
		}
	}
	b.WriteByte(')')
	return b.String()
}

// guidString formats 16 bytes of a Microsoft GUID in the canonical
// 8-4-4-4-12 textual form, with the first three fields little-endian and the
// last two big-endian (the on-wire convention).
func guidString(g []byte) string {
	if len(g) != 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(g[0:4])
	d2 := binary.LittleEndian.Uint16(g[4:6])
	d3 := binary.LittleEndian.Uint16(g[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}

// parseGUID is the inverse of guidString — accepts canonical 8-4-4-4-12 form
// (case-insensitive, with or without braces) and returns 16 little/big-endian
// bytes per Microsoft's on-wire convention.
func parseGUID(in string) ([]byte, error) {
	s := strings.TrimSpace(in)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	if len(s) != 36 {
		return nil, fmt.Errorf("sddl: GUID %q: expected 36 chars (8-4-4-4-12), got %d", in, len(s))
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, fmt.Errorf("sddl: GUID %q: malformed dashes", in)
	}
	var d1u, d2u, d3u uint64
	if _, err := fmt.Sscanf(s[0:8], "%x", &d1u); err != nil {
		return nil, fmt.Errorf("sddl: GUID %q field 1: %w", in, err)
	}
	if _, err := fmt.Sscanf(s[9:13], "%x", &d2u); err != nil {
		return nil, fmt.Errorf("sddl: GUID %q field 2: %w", in, err)
	}
	if _, err := fmt.Sscanf(s[14:18], "%x", &d3u); err != nil {
		return nil, fmt.Errorf("sddl: GUID %q field 3: %w", in, err)
	}
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out[0:4], uint32(d1u))
	binary.LittleEndian.PutUint16(out[4:6], uint16(d2u))
	binary.LittleEndian.PutUint16(out[6:8], uint16(d3u))
	for i, j := 0, 19; i < 2; i, j = i+1, j+2 {
		var v uint64
		if _, err := fmt.Sscanf(s[j:j+2], "%x", &v); err != nil {
			return nil, fmt.Errorf("sddl: GUID %q field 4 byte %d: %w", in, i, err)
		}
		out[8+i] = byte(v)
	}
	for i, j := 0, 24; i < 6; i, j = i+1, j+2 {
		var v uint64
		if _, err := fmt.Sscanf(s[j:j+2], "%x", &v); err != nil {
			return nil, fmt.Errorf("sddl: GUID %q field 5 byte %d: %w", in, i, err)
		}
		out[10+i] = byte(v)
	}
	return out, nil
}
