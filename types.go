// Package sddl implements parsing and serialization of the Windows
// SECURITY_DESCRIPTOR binary wire format and the SDDL textual representation,
// as defined in [MS-DTYP] §2.4 and §2.5.1.
//
// The package is a clean-room implementation written from the public
// Microsoft Open Specifications document [MS-DTYP].
package sddl

// Control flag bits for the 16-bit Control field of a SECURITY_DESCRIPTOR
// in self-relative form. See [MS-DTYP] §2.4.6.
const (
	ctlOwnerDefaulted     uint16 = 0x0001
	ctlGroupDefaulted     uint16 = 0x0002
	ctlDACLPresent        uint16 = 0x0004
	ctlDACLDefaulted      uint16 = 0x0008
	ctlSACLPresent        uint16 = 0x0010
	ctlSACLDefaulted      uint16 = 0x0020
	ctlDACLTrusted        uint16 = 0x0040
	ctlServerSecurity     uint16 = 0x0080
	ctlDACLAutoInheritReq uint16 = 0x0100
	ctlSACLAutoInheritReq uint16 = 0x0200
	ctlDACLAutoInherited  uint16 = 0x0400
	ctlSACLAutoInherited  uint16 = 0x0800
	ctlDACLProtected      uint16 = 0x1000
	ctlSACLProtected      uint16 = 0x2000
	ctlRMControlValid     uint16 = 0x4000
	ctlSelfRelative       uint16 = 0x8000
)

// SECURITY_DESCRIPTOR header size in self-relative form: 20 bytes.
const sdHeaderSize = 20

// ACL header size: 8 bytes. See [MS-DTYP] §2.4.5.
const aclHeaderSize = 8

// ACE header size: 4 bytes. See [MS-DTYP] §2.4.4.1.
const aceHeaderSize = 4

// SID upper bound: revision(1) + count(1) + identifier authority(6) +
// SubAuthorityCount * 4. SubAuthorityCount is one byte but capped at 15
// per [MS-DTYP] §2.4.2.2, giving a max of 8 + 15*4 = 68 bytes.
const (
	sidMinSize        = 8
	sidMaxSubAuthCnt  = 15
	sidIdentifierAuth = 6
)

// ACE type byte values. See [MS-DTYP] §2.4.4.1.
const (
	aceTypeAccessAllowed              uint8 = 0x00
	aceTypeAccessDenied               uint8 = 0x01
	aceTypeSystemAudit                uint8 = 0x02
	aceTypeSystemAlarm                uint8 = 0x03
	aceTypeAccessAllowedCompound      uint8 = 0x04
	aceTypeAccessAllowedObject        uint8 = 0x05
	aceTypeAccessDeniedObject         uint8 = 0x06
	aceTypeSystemAuditObject          uint8 = 0x07
	aceTypeSystemAlarmObject          uint8 = 0x08
	aceTypeAccessAllowedCallback      uint8 = 0x09
	aceTypeAccessDeniedCallback       uint8 = 0x0A
	aceTypeAccessAllowedCallbackObj   uint8 = 0x0B
	aceTypeAccessDeniedCallbackObj    uint8 = 0x0C
	aceTypeSystemAuditCallback        uint8 = 0x0D
	aceTypeSystemAlarmCallback        uint8 = 0x0E
	aceTypeSystemAuditCallbackObject  uint8 = 0x0F
	aceTypeSystemAlarmCallbackObject  uint8 = 0x10
	aceTypeSystemMandatoryLabel       uint8 = 0x11
	aceTypeSystemResourceAttribute    uint8 = 0x12
	aceTypeSystemScopedPolicyID       uint8 = 0x13
	aceTypeAccessFilterCallback       uint8 = 0x14
	aceTypeMaxValid                   uint8 = aceTypeAccessFilterCallback
)

// SecurityDescriptor represents a Windows SECURITY_DESCRIPTOR in self-relative
// form, as exchanged by SMB2/3 NT_SET_INFO and NT_QUERY_INFO operations.
//
// The descriptor is treated as opaque: callers obtain one via FromBinary and
// pass it back to Binary for serialization. There is intentionally no exposed
// mutation API in this package version; if a callsite needs to inspect or
// modify components (owner, group, DACL/SACL, ACEs), extend this package
// rather than poking at unexported fields by reflection.
type SecurityDescriptor struct {
	// raw holds a defensive copy of the validated wire bytes. Binary returns
	// a defensive copy of this slice; the round-trip is byte-for-byte exact.
	raw []byte

	// Parsed components. Currently package-private; exposed via methods only
	// if a real callsite needs them. Kept around so future accessors don't
	// have to re-parse on every call.
	revision byte
	sbz1     byte
	control  uint16
	owner    *sid
	group    *sid
	sacl     *acl
	dacl     *acl
}

// sid is the parsed form of a SECURITY_IDENTIFIER as defined in
// [MS-DTYP] §2.4.2.2.
type sid struct {
	revision            byte
	identifierAuthority [sidIdentifierAuth]byte // 48-bit big-endian
	subAuthority        []uint32                // up to sidMaxSubAuthCnt entries
}

// acl is the parsed form of an ACL header plus its ACEs, per
// [MS-DTYP] §2.4.5.
type acl struct {
	revision byte
	sbz1     byte
	size     uint16 // total size on the wire, including header and trailing ACEs
	sbz2     uint16
	aces     []*ace
}

// ace is the parsed form of an ACE header plus body, per [MS-DTYP] §2.4.4.
// The body interpretation depends on aceType; for unmodelled types (object
// ACEs, callback ACEs, resource attribute ACEs, etc.) the raw body bytes are
// preserved verbatim so they round-trip without loss.
type ace struct {
	aceType  uint8
	aceFlags uint8
	aceSize  uint16 // total size on the wire, including 4-byte header

	// body holds the post-header bytes verbatim. Preserving them as a slice
	// keeps round-trip exact for every ACE type without us having to model
	// each one individually.
	body []byte
}
