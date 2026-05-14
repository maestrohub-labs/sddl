package sddl

import (
	"encoding/binary"
	"fmt"
)

// ACE flag bits, [MS-DTYP] §2.4.4.1.
const (
	aceFlagObjectInherit      uint8 = 0x01
	aceFlagContainerInherit   uint8 = 0x02
	aceFlagNoPropagateInherit uint8 = 0x04
	aceFlagInheritOnly        uint8 = 0x08
	aceFlagInherited          uint8 = 0x10
	aceFlagCritical           uint8 = 0x20
	aceFlagSuccessfulAccess   uint8 = 0x40
	aceFlagFailedAccess       uint8 = 0x80
)

// Object-flag bits inside object-style ACEs ([MS-DTYP] §2.4.4.3).
const (
	objFlagObjectTypePresent          uint32 = 0x00000001
	objFlagInheritedObjectTypePresent uint32 = 0x00000002
)

// isObjectACE reports whether an ACE type carries the Flags/ObjectType/
// InheritedObjectType triple.
func isObjectACE(t uint8) bool {
	switch t {
	case aceTypeAccessAllowedObject,
		aceTypeAccessDeniedObject,
		aceTypeSystemAuditObject,
		aceTypeSystemAlarmObject,
		aceTypeAccessAllowedCallbackObj,
		aceTypeAccessDeniedCallbackObj,
		aceTypeSystemAuditCallbackObject,
		aceTypeSystemAlarmCallbackObject:
		return true
	}
	return false
}

// hasMaskAndSID reports whether the body of this ACE type begins with a
// 32-bit access mask followed (eventually) by a SID — true for every
// modelled ACE type. Unrecognised types are treated as opaque (body bytes
// preserved verbatim) by the binary path.
func hasMaskAndSID(t uint8) bool {
	return t <= aceTypeMaxValid
}

// parseACE consumes one ACE starting at offset 0 of data. Returns the parsed
// ACE and number of bytes consumed (== aceSize).
func parseACE(data []byte) (*ace, int, error) {
	if len(data) < aceHeaderSize {
		return nil, 0, errAt(0, "ACE truncated: need at least %d bytes for header, have %d", aceHeaderSize, len(data))
	}
	a := &ace{
		aceType:  data[0],
		aceFlags: data[1],
		aceSize:  binary.LittleEndian.Uint16(data[2:4]),
	}
	if int(a.aceSize) < aceHeaderSize {
		return nil, 0, errAt(2, "ACE size %d shorter than 4-byte header", a.aceSize)
	}
	if int(a.aceSize) > len(data) {
		return nil, 0, errAt(2, "ACE size %d exceeds available %d bytes", a.aceSize, len(data))
	}
	// Preserve the post-header body verbatim. We additionally parse mask,
	// optional GUIDs and SID for modelled types so the string form can use
	// them; unknown types just keep `body` for round-trip.
	bodyLen := int(a.aceSize) - aceHeaderSize
	a.body = make([]byte, bodyLen)
	copy(a.body, data[aceHeaderSize:int(a.aceSize)])
	return a, int(a.aceSize), nil
}

// appendBinary serializes the ACE to dst (header + body verbatim).
func (a *ace) appendBinary(dst []byte) []byte {
	dst = append(dst, a.aceType, a.aceFlags)
	var sz [2]byte
	binary.LittleEndian.PutUint16(sz[:], a.aceSize)
	dst = append(dst, sz[:]...)
	dst = append(dst, a.body...)
	return dst
}

// decodeBody extracts mask / GUIDs / SID / trailing-data from a.body. Used by
// the string emitter and by future mutation APIs. Returns an error only if
// the body is malformed for a modelled ACE type.
//
// Returned components:
//
//	mask        — access mask (0 if not applicable)
//	objFlags    — present only for object ACEs
//	objectType  — GUID, present if objFlags bit 1 set
//	inheritGUID — GUID, present if objFlags bit 2 set
//	principal   — SID
//	trailing    — bytes after the SID (callback application data, resource
//	              attribute payload, etc.). Preserved verbatim for round-trip.
func (a *ace) decodeBody() (mask uint32, objFlags uint32, objectType, inheritGUID []byte, principal *sid, trailing []byte, err error) {
	if !hasMaskAndSID(a.aceType) {
		// Unmodelled type — body is opaque to us.
		return 0, 0, nil, nil, nil, a.body, nil
	}
	body := a.body
	off := 0
	if len(body) < 4 {
		return 0, 0, nil, nil, nil, nil, errAt(0, "ACE body truncated reading mask (have %d bytes)", len(body))
	}
	mask = binary.LittleEndian.Uint32(body[off : off+4])
	off += 4
	if isObjectACE(a.aceType) {
		if len(body) < off+4 {
			return 0, 0, nil, nil, nil, nil, errAt(off, "object ACE truncated reading flags")
		}
		objFlags = binary.LittleEndian.Uint32(body[off : off+4])
		off += 4
		if objFlags&objFlagObjectTypePresent != 0 {
			if len(body) < off+16 {
				return 0, 0, nil, nil, nil, nil, errAt(off, "object ACE truncated reading ObjectType GUID")
			}
			objectType = body[off : off+16]
			off += 16
		}
		if objFlags&objFlagInheritedObjectTypePresent != 0 {
			if len(body) < off+16 {
				return 0, 0, nil, nil, nil, nil, errAt(off, "object ACE truncated reading InheritedObjectType GUID")
			}
			inheritGUID = body[off : off+16]
			off += 16
		}
	}
	s, sidBytes, sidErr := parseSID(body[off:])
	if sidErr != nil {
		return 0, 0, nil, nil, nil, nil, fmt.Errorf("sddl: ACE body SID at offset %d: %w", off, sidErr)
	}
	principal = s
	off += sidBytes
	if off < len(body) {
		trailing = body[off:]
	}
	return mask, objFlags, objectType, inheritGUID, principal, trailing, nil
}
