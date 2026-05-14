package sddl

import (
	"strings"
)

// String renders the SECURITY_DESCRIPTOR in SDDL textual form per [MS-DTYP]
// §2.5.1. Sections appear in the canonical order O, G, D, S; each is omitted
// if its source component is absent. The result is a single line.
func (sd *SecurityDescriptor) String() string {
	var b strings.Builder
	if sd.owner != nil {
		b.WriteString("O:")
		b.WriteString(sd.owner.sddlString())
	}
	if sd.group != nil {
		b.WriteString("G:")
		b.WriteString(sd.group.sddlString())
	}
	if sd.dacl != nil {
		b.WriteString("D:")
		writeACLBody(&b, sd.dacl, sd.daclFlags())
	}
	if sd.sacl != nil {
		b.WriteString("S:")
		writeACLBody(&b, sd.sacl, sd.saclFlags())
	}
	return b.String()
}

// StringIndent returns the same SDDL representation as String, but with each
// top-level section ("O:", "G:", "D:", "S:") placed on its own line and
// every line prefixed by `margin` spaces. Useful when emitting into logs or
// configuration files.
func (sd *SecurityDescriptor) StringIndent(margin int) string {
	pad := strings.Repeat(" ", margin)
	var parts []string
	if sd.owner != nil {
		parts = append(parts, pad+"O:"+sd.owner.sddlString())
	}
	if sd.group != nil {
		parts = append(parts, pad+"G:"+sd.group.sddlString())
	}
	if sd.dacl != nil {
		var b strings.Builder
		b.WriteString(pad)
		b.WriteString("D:")
		writeACLBody(&b, sd.dacl, sd.daclFlags())
		parts = append(parts, b.String())
	}
	if sd.sacl != nil {
		var b strings.Builder
		b.WriteString(pad)
		b.WriteString("S:")
		writeACLBody(&b, sd.sacl, sd.saclFlags())
		parts = append(parts, b.String())
	}
	return strings.Join(parts, "\n")
}

// writeACLBody appends an ACL's SDDL representation (flag tokens followed by
// each ACE in parentheses) to b.
func writeACLBody(b *strings.Builder, a *acl, flags string) {
	b.WriteString(flags)
	for _, e := range a.aces {
		b.WriteString(e.sddlString())
	}
}

// daclFlags returns the SDDL flag tokens (P/AR/AI) derived from the DACL-
// related control bits.
func (sd *SecurityDescriptor) daclFlags() string {
	var b strings.Builder
	if sd.control&ctlDACLProtected != 0 {
		b.WriteByte('P')
	}
	if sd.control&ctlDACLAutoInheritReq != 0 {
		b.WriteString("AR")
	}
	if sd.control&ctlDACLAutoInherited != 0 {
		b.WriteString("AI")
	}
	return b.String()
}

// saclFlags returns the SDDL flag tokens derived from the SACL-related
// control bits.
func (sd *SecurityDescriptor) saclFlags() string {
	var b strings.Builder
	if sd.control&ctlSACLProtected != 0 {
		b.WriteByte('P')
	}
	if sd.control&ctlSACLAutoInheritReq != 0 {
		b.WriteString("AR")
	}
	if sd.control&ctlSACLAutoInherited != 0 {
		b.WriteString("AI")
	}
	return b.String()
}
