package sddl

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// hx is a test helper that decodes a hex string with optional whitespace
// into bytes; panics on error (test-only).
func hx(s string) []byte {
	s = strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// minimalSelfRelative builds the smallest valid SECURITY_DESCRIPTOR: just
// the 20-byte header with SE_SELF_RELATIVE set and all offsets zero.
// Matches Microsoft's RawSecurityDescriptor output for an empty descriptor.
func minimalSelfRelative() []byte {
	return hx("01 00 00 80 00000000 00000000 00000000 00000000")
}

func TestFromBinary_Minimal(t *testing.T) {
	in := minimalSelfRelative()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	if sd.revision != 1 {
		t.Errorf("revision = %d, want 1", sd.revision)
	}
	if sd.control&ctlSelfRelative == 0 {
		t.Errorf("SE_SELF_RELATIVE bit not set")
	}
	if sd.owner != nil || sd.group != nil || sd.sacl != nil || sd.dacl != nil {
		t.Errorf("expected all components nil for minimal SD")
	}
}

func TestFromBinary_RoundTripIdentity_Minimal(t *testing.T) {
	in := minimalSelfRelative()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	got := sd.Binary()
	if !bytes.Equal(got, in) {
		t.Errorf("Binary() != input\nin:  %x\nout: %x", in, got)
	}
}

func TestFromBinary_RejectsBadRevision(t *testing.T) {
	in := minimalSelfRelative()
	in[0] = 99
	if _, err := FromBinary(in); err == nil {
		t.Fatalf("expected error for revision=99, got nil")
	}
}

func TestFromBinary_RejectsAbsoluteForm(t *testing.T) {
	in := minimalSelfRelative()
	in[2] = 0  // clear control byte 0
	in[3] = 0  // clear control byte 1 (SE_SELF_RELATIVE)
	if _, err := FromBinary(in); err == nil {
		t.Fatalf("expected error for absolute form, got nil")
	}
}

func TestFromBinary_RejectsTruncatedHeader(t *testing.T) {
	if _, err := FromBinary([]byte{0x01, 0x00, 0x00, 0x80}); err == nil {
		t.Fatalf("expected error for truncated header, got nil")
	}
}

// withOwnerOnly builds a SD whose Owner is the well-known Administrators SID
// (S-1-5-32-544). The descriptor has no Group, no DACL, no SACL.
//
// Bytes (handcrafted from [MS-DTYP] §2.4.6):
//
//	header (20 bytes):
//	  01           revision
//	  00           Sbz1
//	  00 80        control = SE_SELF_RELATIVE (0x8000), little-endian
//	  14 00 00 00  OffsetOwner = 20
//	  00 00 00 00  OffsetGroup = 0
//	  00 00 00 00  OffsetSacl = 0
//	  00 00 00 00  OffsetDacl = 0
//	owner SID (16 bytes, S-1-5-32-544):
//	  01           Revision
//	  02           SubAuthorityCount
//	  00 00 00 00 00 05   IdentifierAuthority (5 = NT)
//	  20 00 00 00  SubAuthority[0] = 32
//	  20 02 00 00  SubAuthority[1] = 544
func withOwnerOnly() []byte {
	// Microsoft-style: control = SE_SELF_RELATIVE only (0x8000).
	return hx(
		"01 00 00 80" +
			"14 00 00 00" +
			"00 00 00 00" +
			"00 00 00 00" +
			"00 00 00 00" +
			"01 02 00 00 00 00 00 05" +
			"20 00 00 00" +
			"20 02 00 00")
}

func TestFromBinary_OwnerSID(t *testing.T) {
	in := withOwnerOnly()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	if sd.owner == nil {
		t.Fatal("expected owner SID, got nil")
	}
	want := "S-1-5-32-544"
	if got := sd.owner.numericString(); got != want {
		t.Errorf("owner SID = %s, want %s", got, want)
	}
}

func TestFromBinary_RoundTripIdentity_OwnerOnly(t *testing.T) {
	in := withOwnerOnly()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	got := sd.Binary()
	if !bytes.Equal(got, in) {
		t.Errorf("Binary() != input\nin:  %x\nout: %x", in, got)
	}
}

// fileACLDescriptor builds a representative file ACL:
//
//	Owner = BA (S-1-5-32-544)
//	Group = SY (S-1-5-18)
//	DACL with one ACE: ACCESS_ALLOWED for BU (S-1-5-32-545) granting FA (0x001F01FF)
//	No SACL.
func fileACLDescriptor() []byte {
	// Compute offsets:
	//   header:   20 bytes (offset 0)
	//   owner BA: 16 bytes -> offset 20
	//   group SY: 12 bytes -> offset 36
	//   DACL:     header(8) + ACE(24) = 32 bytes -> offset 48
	// total: 80 bytes
	// Microsoft-style: control = SE_SELF_RELATIVE | SE_DACL_PRESENT = 0x8004.
	return hx(
		"01 00 04 80" +
			"14 00 00 00" + // OffsetOwner = 20
			"24 00 00 00" + // OffsetGroup = 36
			"00 00 00 00" + // OffsetSacl = 0
			"30 00 00 00" + // OffsetDacl = 48
			// Owner SID: BA (S-1-5-32-544), 16 bytes
			"01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00" +
			// Group SID: SY (S-1-5-18), 12 bytes
			"01 01 00 00 00 00 00 05  12 00 00 00" +
			// DACL header: rev=2, sbz=0, size=0x0020 (32 = 8 header + 24 ACE), aceCount=1, sbz2=0
			"02 00 20 00 01 00 00 00" +
			// ACE: type=0 (ACCESS_ALLOWED), flags=0, size=0x0018 (24 = 4 hdr + 4 mask + 16 SID),
			// mask=0x001F01FF, SID=BA (16 bytes)
			"00 00 18 00 FF 01 1F 00  01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00")
}

func TestFromBinary_FileACL(t *testing.T) {
	in := fileACLDescriptor()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	if sd.owner == nil || sd.owner.numericString() != "S-1-5-32-544" {
		t.Errorf("owner: %v", sd.owner)
	}
	if sd.group == nil || sd.group.numericString() != "S-1-5-18" {
		t.Errorf("group: %v", sd.group)
	}
	if sd.dacl == nil {
		t.Fatal("DACL nil")
	}
	if len(sd.dacl.aces) != 1 {
		t.Fatalf("DACL ACE count = %d, want 1", len(sd.dacl.aces))
	}
	mask, _, _, _, principal, trailing, err := sd.dacl.aces[0].decodeBody()
	if err != nil {
		t.Fatalf("decodeBody: %v", err)
	}
	if mask != 0x001F01FF {
		t.Errorf("ACE mask = 0x%x, want 0x001F01FF", mask)
	}
	if principal == nil || principal.numericString() != "S-1-5-32-544" {
		t.Errorf("ACE SID: %v", principal)
	}
	if len(trailing) != 0 {
		t.Errorf("unexpected trailing data: %x", trailing)
	}
}

func TestFromBinary_RoundTripIdentity_FileACL(t *testing.T) {
	in := fileACLDescriptor()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	got := sd.Binary()
	if !bytes.Equal(got, in) {
		t.Errorf("Binary() != input\nin:  %x\nout: %x", in, got)
	}
}

// EncodeFromParsed verifies the "re-build from parsed fields" path (used
// when FromString is called) produces a byte-equal result for a descriptor
// originally parsed from binary, by force-clearing the raw cache.
func TestSecurityDescriptor_EncodeFromParsed(t *testing.T) {
	in := fileACLDescriptor()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	sd.raw = nil // force re-encode from fields
	got := sd.Binary()
	if !bytes.Equal(got, in) {
		t.Errorf("re-encoded bytes differ\nin:  %x\nout: %x", in, got)
	}
}

func TestSID_NumericString(t *testing.T) {
	cases := []struct {
		bytes []byte
		want  string
	}{
		{hx("01 01 00 00 00 00 00 05  12 00 00 00"), "S-1-5-18"},
		{hx("01 01 00 00 00 00 00 01  00 00 00 00"), "S-1-1-0"},
		{hx("01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00"), "S-1-5-32-544"},
		{hx("01 00 00 00 00 00 00 03"), "S-1-3"},
	}
	for _, tc := range cases {
		s, _, err := parseSID(tc.bytes)
		if err != nil {
			t.Errorf("parseSID(%x): %v", tc.bytes, err)
			continue
		}
		if got := s.numericString(); got != tc.want {
			t.Errorf("numericString() = %q, want %q", got, tc.want)
		}
	}
}

func TestSID_RoundTrip(t *testing.T) {
	inputs := [][]byte{
		hx("01 01 00 00 00 00 00 05  12 00 00 00"),                  // SY
		hx("01 01 00 00 00 00 00 01  00 00 00 00"),                  // WD
		hx("01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00"),     // BA
		hx("01 05 00 00 00 00 00 05  15 00 00 00  01 02 03 04  05 06 07 08  09 0A 0B 0C  E8 03 00 00"), // domain-ish
	}
	for _, in := range inputs {
		s, _, err := parseSID(in)
		if err != nil {
			t.Errorf("parseSID(%x): %v", in, err)
			continue
		}
		got := s.appendBinary(nil)
		if !bytes.Equal(got, in) {
			t.Errorf("SID round-trip mismatch\nin:  %x\nout: %x", in, got)
		}
	}
}

func TestRights_RoundTrip(t *testing.T) {
	cases := []uint32{
		0,
		0x001F01FF, // FA
		0x00120089, // FR
		0x80000000, // GR
		0x10000000, // GA
		0xF0000000, // GR|GW|GX|GA — composite
		0x00040000, // WD only
		0x000001FF, // mix of low bits
		0xDEADBEEF, // arbitrary; falls back to hex
	}
	for _, in := range cases {
		s := formatMask(in)
		got, err := parseMask(s)
		if err != nil {
			t.Errorf("parseMask(%q) for mask 0x%x: %v", s, in, err)
			continue
		}
		if got != in {
			t.Errorf("mask 0x%x -> %q -> 0x%x", in, s, got)
		}
	}
}
