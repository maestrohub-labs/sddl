package sddl

import (
	"bytes"
	"strings"
	"testing"
)

func TestFromString_OwnerOnly(t *testing.T) {
	sd, err := FromString("O:BA")
	if err != nil {
		t.Fatalf("FromString: %v", err)
	}
	if sd.owner == nil || sd.owner.numericString() != "S-1-5-32-544" {
		t.Errorf("owner: %v", sd.owner)
	}
	if sd.group != nil || sd.dacl != nil || sd.sacl != nil {
		t.Errorf("unexpected non-owner components present")
	}
}

func TestFromString_FullFileACL(t *testing.T) {
	in := "O:BAG:SYD:(A;;FA;;;BA)"
	sd, err := FromString(in)
	if err != nil {
		t.Fatalf("FromString: %v", err)
	}
	if sd.owner == nil || sd.owner.numericString() != "S-1-5-32-544" {
		t.Errorf("owner: %v", sd.owner)
	}
	if sd.group == nil || sd.group.numericString() != "S-1-5-18" {
		t.Errorf("group: %v", sd.group)
	}
	if sd.dacl == nil || len(sd.dacl.aces) != 1 {
		t.Fatalf("DACL: %v", sd.dacl)
	}
	mask, _, _, _, principal, _, err := sd.dacl.aces[0].decodeBody()
	if err != nil {
		t.Fatalf("decodeBody: %v", err)
	}
	if mask != 0x001F01FF {
		t.Errorf("mask = 0x%x, want 0x001F01FF", mask)
	}
	if principal.numericString() != "S-1-5-32-544" {
		t.Errorf("principal: %v", principal)
	}
}

func TestRoundTrip_StringIdempotent(t *testing.T) {
	cases := []string{
		"O:BA",
		"O:BAG:SY",
		"O:BAG:SYD:(A;;FA;;;BA)",
		"O:BAG:SYD:(A;;FR;;;BU)(A;;FA;;;BA)",
		"O:BAG:SYD:P(A;;FA;;;BA)",
		"O:BAG:SYD:(A;OICI;FA;;;BA)",
		"O:BAG:SYS:(AU;SA;FA;;;BA)",
		"O:SYG:SYD:AI(A;;FA;;;SY)",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			sd, err := FromString(in)
			if err != nil {
				t.Fatalf("FromString(%q): %v", in, err)
			}
			s1 := sd.String()
			sd2, err := FromString(s1)
			if err != nil {
				t.Fatalf("FromString(round1=%q): %v", s1, err)
			}
			s2 := sd2.String()
			if s1 != s2 {
				t.Errorf("not idempotent on String\n round1: %q\n round2: %q", s1, s2)
			}
		})
	}
}

func TestRoundTrip_FromStringToBinary(t *testing.T) {
	// FromString(s).Binary() should equal the canonical bytes that
	// FromBinary expects.
	cases := []struct {
		s    string
		want []byte
	}{
		{"O:BA", withOwnerOnly()},
		{"O:BAG:SYD:(A;;FA;;;BA)", fileACLDescriptor()},
		{"O:BAG:SYD:P(A;;FA;;;BA)", daclWithProtectedFlag()},
		{"O:BAG:SYS:(AU;SA;FA;;;BA)", auditDescriptor()},
	}
	for _, tc := range cases {
		t.Run(tc.s, func(t *testing.T) {
			sd, err := FromString(tc.s)
			if err != nil {
				t.Fatalf("FromString: %v", err)
			}
			got := sd.Binary()
			if !bytes.Equal(got, tc.want) {
				t.Errorf("Binary() mismatch\n in:   %s\n got:  %x\n want: %x", tc.s, got, tc.want)
			}
		})
	}
}

func TestRoundTrip_BinaryStringBinary(t *testing.T) {
	for _, in := range [][]byte{
		minimalSelfRelative(),
		withOwnerOnly(),
		fileACLDescriptor(),
		daclWithProtectedFlag(),
		auditDescriptor(),
	} {
		sd, err := FromBinary(in)
		if err != nil {
			t.Fatalf("FromBinary: %v", err)
		}
		s := sd.String()
		sd2, err := FromString(s)
		if err != nil {
			t.Fatalf("FromString(%q): %v", s, err)
		}
		got := sd2.Binary()
		if !bytes.Equal(got, in) {
			t.Errorf("Binary->String->Binary mismatch for %q\n in:  %x\n out: %x", s, in, got)
		}
	}
}

func TestFromString_RejectsDuplicateSection(t *testing.T) {
	_, err := FromString("O:BAO:SY")
	if err == nil || !strings.Contains(err.Error(), "appears more than once") {
		t.Errorf("expected duplicate-section error, got %v", err)
	}
}

func TestFromString_RejectsUnbalancedParens(t *testing.T) {
	_, err := FromString("O:BAG:SYD:(A;;FA;;;BA")
	if err == nil {
		t.Fatalf("expected error for unbalanced parens, got nil")
	}
}

func TestFromString_UnknownACEType(t *testing.T) {
	_, err := FromString("O:BAG:SYD:(ZZ;;FA;;;BA)")
	if err == nil {
		t.Fatalf("expected error for unknown ACE type, got nil")
	}
}
