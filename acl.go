package sddl

import (
	"encoding/binary"
)

// ACL revision values, [MS-DTYP] §2.4.5.
const (
	aclRevision   byte = 2
	aclRevisionDS byte = 4 // used when object/compound/callback ACEs are present
)

// parseACL consumes a full ACL (header + AceCount ACEs) starting at offset 0
// of data. Returns the parsed ACL and the number of bytes consumed (the
// AclSize from the header).
func parseACL(data []byte) (*acl, int, error) {
	if len(data) < aclHeaderSize {
		return nil, 0, errAt(0, "ACL truncated: need %d bytes for header, have %d", aclHeaderSize, len(data))
	}
	a := &acl{
		revision: data[0],
		sbz1:     data[1],
		size:     binary.LittleEndian.Uint16(data[2:4]),
		sbz2:     binary.LittleEndian.Uint16(data[6:8]),
	}
	aceCount := binary.LittleEndian.Uint16(data[4:6])
	if int(a.size) < aclHeaderSize {
		return nil, 0, errAt(2, "ACL size %d shorter than 8-byte header", a.size)
	}
	if int(a.size) > len(data) {
		return nil, 0, errAt(2, "ACL size %d exceeds available %d bytes", a.size, len(data))
	}
	a.aces = make([]*ace, 0, aceCount)
	off := aclHeaderSize
	for i := 0; i < int(aceCount); i++ {
		if off >= int(a.size) {
			return nil, 0, errAt(off, "ACL: expected %d ACEs but ran out of body at ACE #%d", aceCount, i)
		}
		entry, n, err := parseACE(data[off:int(a.size)])
		if err != nil {
			return nil, 0, wrapAt(off, "parsing ACE", err)
		}
		a.aces = append(a.aces, entry)
		off += n
	}
	// Any trailing bytes between the last ACE and a.size are padding (rare
	// but permitted by [MS-DTYP] §2.4.5). We don't preserve padding contents;
	// the emitter recomputes size from header + ACEs so padding is dropped.
	return a, int(a.size), nil
}

// binarySize returns the total wire size of this ACL (header + ACE bodies),
// excluding any trailing padding the original might have had.
func (a *acl) binarySize() int {
	n := aclHeaderSize
	for _, e := range a.aces {
		n += int(e.aceSize)
	}
	return n
}

// appendBinary serializes the ACL header and its ACEs to dst.
func (a *acl) appendBinary(dst []byte) []byte {
	size := uint16(a.binarySize())
	dst = append(dst, a.revision, a.sbz1)
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], size)
	dst = append(dst, buf[:]...)
	binary.LittleEndian.PutUint16(buf[:], uint16(len(a.aces)))
	dst = append(dst, buf[:]...)
	binary.LittleEndian.PutUint16(buf[:], a.sbz2)
	dst = append(dst, buf[:]...)
	for _, e := range a.aces {
		dst = e.appendBinary(dst)
	}
	return dst
}
