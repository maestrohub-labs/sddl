package sddl

import (
	"strings"
	"testing"
)

func TestString_Minimal(t *testing.T) {
	sd, err := FromBinary(minimalSelfRelative())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	if got := sd.String(); got != "" {
		t.Errorf("String() = %q, want empty (no owner/group/DACL/SACL)", got)
	}
}

func TestString_OwnerOnly(t *testing.T) {
	sd, err := FromBinary(withOwnerOnly())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	want := "O:BA"
	if got := sd.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestString_FileACL(t *testing.T) {
	sd, err := FromBinary(fileACLDescriptor())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	// Owner BA, Group SY, DACL with one ALLOW(FA) for BA.
	// Canonical ACE form: (A;;FA;;;BA)
	want := "O:BAG:SYD:(A;;FA;;;BA)"
	if got := sd.String(); got != want {
		t.Errorf("String() mismatch\n got  %q\n want %q", got, want)
	}
}

func TestStringIndent_FileACL(t *testing.T) {
	sd, err := FromBinary(fileACLDescriptor())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	got := sd.StringIndent(2)
	// Expect three lines, each prefixed with "  ".
	wantLines := []string{
		"  O:BA",
		"  G:SY",
		"  D:(A;;FA;;;BA)",
	}
	want := strings.Join(wantLines, "\n")
	if got != want {
		t.Errorf("StringIndent(2):\n got:  %q\n want: %q", got, want)
	}
}

// daclWithProtectedFlag builds an SD with the DACL protected bit set, so we
// can verify the SDDL flag emission emits "P" in the DACL section.
func daclWithProtectedFlag() []byte {
	// Like fileACLDescriptor but with SE_DACL_PROTECTED (0x1000) added.
	// Control = SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_DACL_PROTECTED = 0x9004.
	return hx(
		"01 00 04 90" +
			"14 00 00 00" + "24 00 00 00" + "00 00 00 00" + "30 00 00 00" +
			"01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00" +
			"01 01 00 00 00 00 00 05  12 00 00 00" +
			"02 00 20 00 01 00 00 00" +
			"00 00 18 00 FF 01 1F 00  01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00")
}

func TestString_DACLProtectedFlag(t *testing.T) {
	sd, err := FromBinary(daclWithProtectedFlag())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	want := "O:BAG:SYD:P(A;;FA;;;BA)"
	if got := sd.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

// auditACE builds an SD with a SACL containing a SYSTEM_AUDIT ACE that
// fires on successful access (SA flag).
func auditDescriptor() []byte {
	// Header(20) + owner BA(16) + group SY(12) + SACL(8 + 24) = 80 bytes.
	// Microsoft-style: control = SE_SELF_RELATIVE | SE_SACL_PRESENT = 0x8010.
	return hx(
		"01 00 10 80" +
			"14 00 00 00" + // OffsetOwner = 20
			"24 00 00 00" + // OffsetGroup = 36
			"30 00 00 00" + // OffsetSacl  = 48
			"00 00 00 00" + // OffsetDacl  = 0
			"01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00" + // owner BA
			"01 01 00 00 00 00 00 05  12 00 00 00" + // group SY
			"02 00 20 00 01 00 00 00" + // SACL: rev=2 sbz=0 size=0x20 ace_count=1 sbz2=0
			// ACE: type=0x02 (SYSTEM_AUDIT), flags=0x40 (SA), size=0x18,
			// mask=0x001F01FF (FA), SID=BA
			"02 40 18 00 FF 01 1F 00  01 02 00 00 00 00 00 05  20 00 00 00  20 02 00 00")
}

func TestString_AuditACE(t *testing.T) {
	sd, err := FromBinary(auditDescriptor())
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	want := "O:BAG:SYS:(AU;SA;FA;;;BA)"
	if got := sd.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestString_RoundTripIdentity_Audit(t *testing.T) {
	in := auditDescriptor()
	sd, err := FromBinary(in)
	if err != nil {
		t.Fatalf("FromBinary: %v", err)
	}
	got := sd.Binary()
	if string(got) != string(in) {
		t.Errorf("audit Binary() != input\nin:  %x\nout: %x", in, got)
	}
}
