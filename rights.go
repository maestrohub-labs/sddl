package sddl

import (
	"fmt"
	"strconv"
	"strings"
)

// Access-mask short codes from [MS-DTYP] §2.4.4.13 and §2.5.1.1.
//
// In SDDL the rights field of an ACE string is a concatenation of two-letter
// codes (e.g. "FAGW") or, when the resulting mask can't be cleanly expressed
// in short codes, a single hexadecimal value (e.g. "0x1F019F"). We support
// both directions.

const (
	maskGenericRead    uint32 = 0x80000000
	maskGenericWrite   uint32 = 0x40000000
	maskGenericExecute uint32 = 0x20000000
	maskGenericAll     uint32 = 0x10000000

	maskMaximumAllowed uint32 = 0x02000000
	maskAccessSystem   uint32 = 0x01000000

	maskSynchronize uint32 = 0x00100000
	maskWriteOwner  uint32 = 0x00080000
	maskWriteDAC    uint32 = 0x00040000
	maskReadControl uint32 = 0x00020000
	maskDelete      uint32 = 0x00010000

	// Directory service rights, [MS-DTYP] §2.4.4.13
	maskDSCreateChild   uint32 = 0x00000001
	maskDSDeleteChild   uint32 = 0x00000002
	maskDSActrlList     uint32 = 0x00000004
	maskDSSelfWrite     uint32 = 0x00000008
	maskDSReadProp      uint32 = 0x00000010
	maskDSWriteProp     uint32 = 0x00000020
	maskDSDeleteTree    uint32 = 0x00000040
	maskDSListObject    uint32 = 0x00000080
	maskDSControlAccess uint32 = 0x00000100

	// Composite file rights
	maskFileAllAccess     uint32 = 0x001F01FF
	maskFileGenericRead   uint32 = 0x00120089
	maskFileGenericWrite  uint32 = 0x00120116
	maskFileGenericExec   uint32 = 0x001200A0

	// Composite key rights
	maskKeyAllAccess uint32 = 0x000F003F
	maskKeyRead      uint32 = 0x00020019
	maskKeyWrite     uint32 = 0x00020006
	maskKeyExecute   uint32 = 0x00020019 // alias of KeyRead

	// Mandatory label policy
	maskMLNoReadUp    uint32 = 0x00000001
	maskMLNoWriteUp   uint32 = 0x00000002
	maskMLNoExecuteUp uint32 = 0x00000004
)

type rightEntry struct {
	code string
	bits uint32
}

// Composite codes listed first, so when emitting we prefer to fold a set of
// bits into a single short code. Order within each group matters for the
// emitter's greedy match.
var compositeRights = []rightEntry{
	{"FA", maskFileAllAccess},
	{"KA", maskKeyAllAccess},
	{"FR", maskFileGenericRead},
	{"FW", maskFileGenericWrite},
	{"FX", maskFileGenericExec},
	{"KR", maskKeyRead}, // alias for KX
	{"KW", maskKeyWrite},
}

var singleRights = []rightEntry{
	{"GA", maskGenericAll},
	{"GR", maskGenericRead},
	{"GW", maskGenericWrite},
	{"GX", maskGenericExecute},
	{"WO", maskWriteOwner},
	{"WD", maskWriteDAC},
	{"RC", maskReadControl},
	{"SD", maskDelete},
	{"CR", maskDSControlAccess},
	{"LO", maskDSListObject},
	{"DT", maskDSDeleteTree},
	{"WP", maskDSWriteProp},
	{"RP", maskDSReadProp},
	{"SW", maskDSSelfWrite},
	{"LC", maskDSActrlList},
	{"DC", maskDSDeleteChild},
	{"CC", maskDSCreateChild},
	{"NX", maskMLNoExecuteUp},
	{"NW", maskMLNoWriteUp},
	{"NR", maskMLNoReadUp},
}

// codeToMask is the union of every recognised two-letter rights code, used
// by the parser. Aliases (KX == KR by bit value) are accepted on parse but
// the emitter never produces them.
var codeToMask = func() map[string]uint32 {
	m := make(map[string]uint32, len(compositeRights)+len(singleRights)+2)
	for _, e := range compositeRights {
		m[e.code] = e.bits
	}
	for _, e := range singleRights {
		m[e.code] = e.bits
	}
	m["KX"] = maskKeyExecute // alias of KR
	return m
}()

// formatMask emits the SDDL rendering of an ACCESS_MASK. Greedy: try every
// composite code; if it's a subset of remaining bits, consume those bits.
// Then try every single-bit code. If any bits are still set, fall back to
// "0xXXXXXXXX" form (the spec requires the round-trip to be lossless, and
// hex always is).
func formatMask(m uint32) string {
	rem := m
	var parts []string
	for _, e := range compositeRights {
		if e.bits != 0 && rem&e.bits == e.bits {
			parts = append(parts, e.code)
			rem &^= e.bits
		}
	}
	for _, e := range singleRights {
		if e.bits != 0 && rem&e.bits == e.bits {
			parts = append(parts, e.code)
			rem &^= e.bits
		}
	}
	if rem != 0 {
		// Some bits couldn't be expressed as short codes — emit the whole mask
		// as hex for lossless round-trip.
		return fmt.Sprintf("0x%x", m)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "")
}

// parseMask interprets the rights field of an ACE string. Accepts a pure hex
// form "0x..." or a concatenation of two-letter codes.
func parseMask(in string) (uint32, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return 0, nil
	}
	if strings.HasPrefix(in, "0x") || strings.HasPrefix(in, "0X") {
		v, err := strconv.ParseUint(in[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("sddl: rights mask %q: %w", in, err)
		}
		return uint32(v), nil
	}
	if len(in)%2 != 0 {
		return 0, fmt.Errorf("sddl: rights field %q has odd length (expected pairs of letters)", in)
	}
	var mask uint32
	for i := 0; i < len(in); i += 2 {
		code := in[i : i+2]
		bits, ok := codeToMask[code]
		if !ok {
			return 0, fmt.Errorf("sddl: unknown rights code %q", code)
		}
		mask |= bits
	}
	return mask, nil
}
