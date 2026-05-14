package sddl

import (
	"encoding/binary"
	"fmt"
)

// FromBinary parses a self-relative SECURITY_DESCRIPTOR per [MS-DTYP] §2.4.6.
//
// The returned descriptor preserves a defensive copy of the input bytes. A
// subsequent call to Binary() returns those bytes verbatim, giving a
// byte-for-byte round-trip for descriptors that have not been re-built via
// FromString.
func FromBinary(data []byte) (*SecurityDescriptor, error) {
	if len(data) < sdHeaderSize {
		return nil, errAt(0, "SECURITY_DESCRIPTOR truncated: need %d bytes for header, have %d", sdHeaderSize, len(data))
	}
	sd := &SecurityDescriptor{
		revision: data[0],
		sbz1:     data[1],
		control:  binary.LittleEndian.Uint16(data[2:4]),
	}
	if sd.revision != 1 {
		return nil, errAt(0, "SECURITY_DESCRIPTOR revision %d not supported (must be 1)", sd.revision)
	}
	if sd.control&ctlSelfRelative == 0 {
		return nil, errAt(2, "SECURITY_DESCRIPTOR is not in self-relative form (SE_SELF_RELATIVE bit clear)")
	}

	offOwner := binary.LittleEndian.Uint32(data[4:8])
	offGroup := binary.LittleEndian.Uint32(data[8:12])
	offSACL := binary.LittleEndian.Uint32(data[12:16])
	offDACL := binary.LittleEndian.Uint32(data[16:20])

	if offOwner != 0 {
		s, _, err := parseSID(sliceAt(data, offOwner))
		if err != nil {
			return nil, wrapAt(int(offOwner), "owner SID", err)
		}
		sd.owner = s
	}
	if offGroup != 0 {
		s, _, err := parseSID(sliceAt(data, offGroup))
		if err != nil {
			return nil, wrapAt(int(offGroup), "group SID", err)
		}
		sd.group = s
	}
	if offSACL != 0 {
		if sd.control&ctlSACLPresent == 0 {
			return nil, errAt(12, "SACL offset set but SE_SACL_PRESENT bit clear")
		}
		a, _, err := parseACL(sliceAt(data, offSACL))
		if err != nil {
			return nil, wrapAt(int(offSACL), "SACL", err)
		}
		sd.sacl = a
	}
	if offDACL != 0 {
		if sd.control&ctlDACLPresent == 0 {
			return nil, errAt(16, "DACL offset set but SE_DACL_PRESENT bit clear")
		}
		a, _, err := parseACL(sliceAt(data, offDACL))
		if err != nil {
			return nil, wrapAt(int(offDACL), "DACL", err)
		}
		sd.dacl = a
	}

	// Defensive copy so Binary() can return the exact original bytes.
	sd.raw = make([]byte, len(data))
	copy(sd.raw, data)
	return sd, nil
}

// Binary returns the self-relative wire encoding of the descriptor. If the
// descriptor was produced by FromBinary and not subsequently rebuilt, the
// returned bytes are byte-for-byte identical to the FromBinary input.
func (sd *SecurityDescriptor) Binary() []byte {
	if sd.raw != nil {
		out := make([]byte, len(sd.raw))
		copy(out, sd.raw)
		return out
	}
	return sd.encode()
}

// encode serializes the descriptor from its parsed fields. Layout decisions
// (component order after the header) follow Microsoft's own canonical
// ordering: Owner, Group, SACL, DACL.
//
// Convention: SE_X_DEFAULTED control bits are NOT set for absent components.
// This matches Microsoft's RawSecurityDescriptor.GetBinaryForm() output and
// the bits real Windows-emitted descriptors carry (verified against the
// fixtures in testdata/real/).
func (sd *SecurityDescriptor) encode() []byte {
	control := sd.control | ctlSelfRelative
	if sd.sacl != nil {
		control |= ctlSACLPresent
	} else {
		control &^= ctlSACLPresent
	}
	if sd.dacl != nil {
		control |= ctlDACLPresent
	} else {
		control &^= ctlDACLPresent
	}

	// Compute layout.
	off := uint32(sdHeaderSize)
	var (
		ownerOff, groupOff, saclOff, daclOff uint32
		ownerBytes, groupBytes               []byte
		saclBytes, daclBytes                 []byte
	)
	if sd.owner != nil {
		ownerOff = off
		ownerBytes = sd.owner.appendBinary(nil)
		off += uint32(len(ownerBytes))
	}
	if sd.group != nil {
		groupOff = off
		groupBytes = sd.group.appendBinary(nil)
		off += uint32(len(groupBytes))
	}
	if sd.sacl != nil {
		saclOff = off
		saclBytes = sd.sacl.appendBinary(nil)
		off += uint32(len(saclBytes))
	}
	if sd.dacl != nil {
		daclOff = off
		daclBytes = sd.dacl.appendBinary(nil)
		off += uint32(len(daclBytes))
	}

	out := make([]byte, 0, off)
	out = append(out, sd.revision, sd.sbz1)
	var buf [4]byte
	binary.LittleEndian.PutUint16(buf[:2], control)
	out = append(out, buf[:2]...)
	binary.LittleEndian.PutUint32(buf[:], ownerOff)
	out = append(out, buf[:]...)
	binary.LittleEndian.PutUint32(buf[:], groupOff)
	out = append(out, buf[:]...)
	binary.LittleEndian.PutUint32(buf[:], saclOff)
	out = append(out, buf[:]...)
	binary.LittleEndian.PutUint32(buf[:], daclOff)
	out = append(out, buf[:]...)
	out = append(out, ownerBytes...)
	out = append(out, groupBytes...)
	out = append(out, saclBytes...)
	out = append(out, daclBytes...)
	return out
}

// sliceAt returns data[off:] if off is within bounds, otherwise an empty
// slice (which the SID/ACL parsers will reject with a clear error).
func sliceAt(data []byte, off uint32) []byte {
	if int(off) > len(data) {
		return nil
	}
	return data[int(off):]
}

// helper used in tests / String emitter — keep here to keep fmt imported when
// nothing else uses it yet.
var _ = fmt.Sprintf
