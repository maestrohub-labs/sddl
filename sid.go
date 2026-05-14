package sddl

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// parseSID decodes a SID starting at offset 0 of data. It returns the parsed
// SID and the number of bytes it consumed.
//
// Layout per [MS-DTYP] §2.4.2.2:
//
//	UCHAR Revision
//	UCHAR SubAuthorityCount  (0..15)
//	UCHAR IdentifierAuthority[6]  (big-endian 48-bit integer)
//	DWORD SubAuthority[SubAuthorityCount]  (little-endian, each 4 bytes)
func parseSID(data []byte) (*sid, int, error) {
	if len(data) < sidMinSize {
		return nil, 0, errAt(0, "SID truncated: need at least %d bytes, have %d", sidMinSize, len(data))
	}
	rev := data[0]
	if rev != 1 {
		return nil, 0, errAt(0, "SID revision %d not supported (must be 1)", rev)
	}
	cnt := int(data[1])
	if cnt > sidMaxSubAuthCnt {
		return nil, 0, errAt(1, "SID SubAuthorityCount %d exceeds max %d", cnt, sidMaxSubAuthCnt)
	}
	size := sidMinSize + cnt*4
	if len(data) < size {
		return nil, 0, errAt(0, "SID truncated: declared size %d, have %d", size, len(data))
	}
	s := &sid{
		revision:     rev,
		subAuthority: make([]uint32, cnt),
	}
	copy(s.identifierAuthority[:], data[2:8])
	for i := 0; i < cnt; i++ {
		s.subAuthority[i] = binary.LittleEndian.Uint32(data[8+i*4 : 12+i*4])
	}
	return s, size, nil
}

// binarySize returns the number of bytes this SID occupies on the wire.
func (s *sid) binarySize() int {
	return sidMinSize + len(s.subAuthority)*4
}

// appendBinary appends the wire encoding of this SID to dst and returns the
// extended slice.
func (s *sid) appendBinary(dst []byte) []byte {
	dst = append(dst, s.revision, byte(len(s.subAuthority)))
	dst = append(dst, s.identifierAuthority[:]...)
	var buf [4]byte
	for _, sub := range s.subAuthority {
		binary.LittleEndian.PutUint32(buf[:], sub)
		dst = append(dst, buf[:]...)
	}
	return dst
}

// numericString returns the SID in the canonical S-R-I-S1-S2-... form per
// [MS-DTYP] §2.4.2.1. The IdentifierAuthority is a 48-bit big-endian integer;
// if it fits in 32 bits it is shown in decimal, otherwise in hex (the form
// Microsoft uses).
func (s *sid) numericString() string {
	authBig := uint64(s.identifierAuthority[0])<<40 |
		uint64(s.identifierAuthority[1])<<32 |
		uint64(s.identifierAuthority[2])<<24 |
		uint64(s.identifierAuthority[3])<<16 |
		uint64(s.identifierAuthority[4])<<8 |
		uint64(s.identifierAuthority[5])
	var b strings.Builder
	b.WriteString("S-")
	b.WriteString(strconv.FormatUint(uint64(s.revision), 10))
	b.WriteByte('-')
	if authBig >= (uint64(1) << 32) {
		b.WriteString("0x")
		b.WriteString(strconv.FormatUint(authBig, 16))
	} else {
		b.WriteString(strconv.FormatUint(authBig, 10))
	}
	for _, sub := range s.subAuthority {
		b.WriteByte('-')
		b.WriteString(strconv.FormatUint(uint64(sub), 10))
	}
	return b.String()
}

// sddlString returns the short SDDL alias for this SID if one exists,
// otherwise the numeric S-R-I-... form.
func (s *sid) sddlString() string {
	if code, ok := sidToCode[s.canonicalKey()]; ok {
		return code
	}
	return s.numericString()
}

// canonicalKey returns a stable string used as a map key for short-code
// lookup. We use the numeric S-... form so that two SIDs with identical
// authority and sub-authorities collide deterministically.
func (s *sid) canonicalKey() string {
	return s.numericString()
}

// parseSIDString parses a textual SID — either a two-letter SDDL alias or a
// numeric "S-1-5-32-544" form — into a *sid.
func parseSIDString(in string) (*sid, error) {
	if in == "" {
		return nil, fmt.Errorf("sddl: empty SID")
	}
	if numeric, ok := codeToSID[in]; ok {
		return parseNumericSID(numeric)
	}
	if !strings.HasPrefix(in, "S-") && !strings.HasPrefix(in, "s-") {
		return nil, fmt.Errorf("sddl: unknown SID alias or malformed SID string: %q", in)
	}
	return parseNumericSID(in)
}

// parseNumericSID parses "S-R-I-S1-S2-..." into a *sid.
func parseNumericSID(in string) (*sid, error) {
	parts := strings.Split(in, "-")
	if len(parts) < 3 {
		return nil, fmt.Errorf("sddl: malformed numeric SID %q", in)
	}
	if !(parts[0] == "S" || parts[0] == "s") {
		return nil, fmt.Errorf("sddl: SID must start with S-")
	}
	rev64, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return nil, fmt.Errorf("sddl: SID revision %q: %w", parts[1], err)
	}
	authStr := parts[2]
	var auth uint64
	if strings.HasPrefix(authStr, "0x") || strings.HasPrefix(authStr, "0X") {
		auth, err = strconv.ParseUint(authStr[2:], 16, 64)
	} else {
		auth, err = strconv.ParseUint(authStr, 10, 64)
	}
	if err != nil {
		return nil, fmt.Errorf("sddl: SID identifier authority %q: %w", authStr, err)
	}
	if auth >= (uint64(1) << 48) {
		return nil, fmt.Errorf("sddl: SID identifier authority %q exceeds 48 bits", authStr)
	}
	subs := parts[3:]
	if len(subs) > sidMaxSubAuthCnt {
		return nil, fmt.Errorf("sddl: SID has %d sub-authorities (max %d)", len(subs), sidMaxSubAuthCnt)
	}
	s := &sid{revision: byte(rev64), subAuthority: make([]uint32, len(subs))}
	s.identifierAuthority[0] = byte(auth >> 40)
	s.identifierAuthority[1] = byte(auth >> 32)
	s.identifierAuthority[2] = byte(auth >> 24)
	s.identifierAuthority[3] = byte(auth >> 16)
	s.identifierAuthority[4] = byte(auth >> 8)
	s.identifierAuthority[5] = byte(auth)
	for i, p := range subs {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("sddl: SID sub-authority %q: %w", p, err)
		}
		s.subAuthority[i] = uint32(v)
	}
	return s, nil
}
