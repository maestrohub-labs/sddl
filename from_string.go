package sddl

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// FromString parses an SDDL string per [MS-DTYP] §2.5.1 into a
// SecurityDescriptor. The returned descriptor is in self-relative form;
// calling Binary on it produces the corresponding wire encoding.
//
// Sections (O:, G:, D:, S:) may appear in any order; each at most once.
// ACL flag tokens (P, AR, AI) are recognised and set the appropriate
// SECURITY_DESCRIPTOR control bits. Conditional expressions in callback
// ACEs are preserved verbatim as ApplicationData when supplied in the
// hex-escape form "#<hex>".
func FromString(in string) (*SecurityDescriptor, error) {
	sections, err := splitSections(in)
	if err != nil {
		return nil, err
	}
	sd := &SecurityDescriptor{
		revision: 1,
		control:  ctlSelfRelative,
	}
	for _, sec := range sections {
		switch sec.kind {
		case 'O':
			s, err := parseSIDString(sec.body)
			if err != nil {
				return nil, fmt.Errorf("sddl: owner: %w", err)
			}
			sd.owner = s
		case 'G':
			s, err := parseSIDString(sec.body)
			if err != nil {
				return nil, fmt.Errorf("sddl: group: %w", err)
			}
			sd.group = s
		case 'D':
			flags, aces, err := parseACLSection(sec.body)
			if err != nil {
				return nil, fmt.Errorf("sddl: DACL: %w", err)
			}
			sd.control |= ctlDACLPresent
			if flags&aclFlagProtected != 0 {
				sd.control |= ctlDACLProtected
			}
			if flags&aclFlagAutoInheritReq != 0 {
				sd.control |= ctlDACLAutoInheritReq
			}
			if flags&aclFlagAutoInherited != 0 {
				sd.control |= ctlDACLAutoInherited
			}
			sd.dacl = &acl{
				revision: aclRevisionFor(aces),
				size:     0, // filled in by appendBinary
				aces:     aces,
			}
		case 'S':
			flags, aces, err := parseACLSection(sec.body)
			if err != nil {
				return nil, fmt.Errorf("sddl: SACL: %w", err)
			}
			sd.control |= ctlSACLPresent
			if flags&aclFlagProtected != 0 {
				sd.control |= ctlSACLProtected
			}
			if flags&aclFlagAutoInheritReq != 0 {
				sd.control |= ctlSACLAutoInheritReq
			}
			if flags&aclFlagAutoInherited != 0 {
				sd.control |= ctlSACLAutoInherited
			}
			sd.sacl = &acl{
				revision: aclRevisionFor(aces),
				aces:     aces,
			}
		}
	}
	return sd, nil
}

const (
	aclFlagProtected      = 1 << 0
	aclFlagAutoInheritReq = 1 << 1
	aclFlagAutoInherited  = 1 << 2
)

// section is one O:/G:/D:/S: component of an SDDL string, with its body
// (everything after the marker up to the next marker or end of input).
type section struct {
	kind byte // 'O', 'G', 'D', 'S'
	body string
}

// splitSections walks the SDDL string and emits sections in the order they
// appear. It respects parentheses (a "D:" or "S:" inside an ACE parenthesis
// is body content, not a new section).
func splitSections(in string) ([]section, error) {
	var out []section
	depth := 0
	mark := -1 // start of current section body
	var kind byte
	flush := func(end int) {
		if mark >= 0 {
			out = append(out, section{kind: kind, body: in[mark:end]})
		}
	}
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return nil, fmt.Errorf("sddl: unbalanced ')' at offset %d", i)
			}
			depth--
		case 'O', 'G', 'D', 'S':
			if depth == 0 && i+1 < len(in) && in[i+1] == ':' {
				// Top-level section marker. Check it's at start of input or
				// immediately after the previous section's body.
				flush(i)
				kind = c
				mark = i + 2 // skip "X:"
				i++          // consume the ':'
				continue
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("sddl: unbalanced parentheses (depth %d at end)", depth)
	}
	flush(len(in))
	// Validate: at most one section per kind.
	seen := map[byte]bool{}
	for _, s := range out {
		if seen[s.kind] {
			return nil, fmt.Errorf("sddl: section %c: appears more than once", s.kind)
		}
		seen[s.kind] = true
	}
	return out, nil
}

// parseACLSection parses "<flags><(ace1)(ace2)...>" — the body that follows
// "D:" or "S:". Returns the parsed flag bits plus the ACEs.
func parseACLSection(body string) (uint16, []*ace, error) {
	flagsEnd := strings.IndexByte(body, '(')
	if flagsEnd < 0 {
		flagsEnd = len(body)
	}
	flagStr := body[:flagsEnd]
	flags, err := parseACLFlags(flagStr)
	if err != nil {
		return 0, nil, err
	}
	aces, err := parseACEList(body[flagsEnd:])
	if err != nil {
		return 0, nil, err
	}
	return flags, aces, nil
}

func parseACLFlags(in string) (uint16, error) {
	in = strings.TrimSpace(in)
	var f uint16
	for len(in) > 0 {
		switch {
		case strings.HasPrefix(in, "P"):
			f |= aclFlagProtected
			in = in[1:]
		case strings.HasPrefix(in, "AR"):
			f |= aclFlagAutoInheritReq
			in = in[2:]
		case strings.HasPrefix(in, "AI"):
			f |= aclFlagAutoInherited
			in = in[2:]
		case strings.HasPrefix(in, "NO_ACCESS_CONTROL"):
			// Legal SDDL token; we recognise it but it doesn't map to a
			// control bit in our model. Ignored on parse.
			in = in[len("NO_ACCESS_CONTROL"):]
		default:
			return 0, fmt.Errorf("sddl: unrecognised ACL flag near %q", in)
		}
	}
	return f, nil
}

// parseACEList scans a series of "(ace_string)" entries.
func parseACEList(in string) ([]*ace, error) {
	var out []*ace
	for len(in) > 0 {
		if in[0] != '(' {
			return nil, fmt.Errorf("sddl: expected '(' at start of ACE, got %q", in[:1])
		}
		end, err := findMatchingParen(in)
		if err != nil {
			return nil, err
		}
		body := in[1:end]
		entry, err := parseACEString(body)
		if err != nil {
			return nil, fmt.Errorf("sddl: ACE %q: %w", body, err)
		}
		out = append(out, entry)
		in = in[end+1:]
	}
	return out, nil
}

// findMatchingParen returns the index of the ')' that closes the '(' at
// position 0 of in.
func findMatchingParen(in string) (int, error) {
	if len(in) == 0 || in[0] != '(' {
		return 0, fmt.Errorf("sddl: findMatchingParen: input does not start with '('")
	}
	depth := 0
	for i := 0; i < len(in); i++ {
		switch in[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, fmt.Errorf("sddl: unclosed '(' (depth %d at end)", depth)
}

// parseACEString parses the body of a single ACE between (...). The fields
// are six semicolon-separated values; an optional 7th value (with a leading
// '#') may carry application data as a hex escape for round-trip.
func parseACEString(body string) (*ace, error) {
	fields := splitACEFields(body)
	if len(fields) < 6 {
		return nil, fmt.Errorf("expected at least 6 fields (type;flags;rights;obj;inh_obj;sid), got %d", len(fields))
	}
	t, ok := codeToACEType[fields[0]]
	if !ok {
		return nil, fmt.Errorf("unknown ACE type %q", fields[0])
	}
	f, err := parseACEFlags(fields[1])
	if err != nil {
		return nil, err
	}
	mask, err := parseMask(fields[2])
	if err != nil {
		return nil, err
	}
	var objectType, inheritedObjectType []byte
	if fields[3] != "" {
		objectType, err = parseGUID(fields[3])
		if err != nil {
			return nil, fmt.Errorf("ObjectType: %w", err)
		}
	}
	if fields[4] != "" {
		inheritedObjectType, err = parseGUID(fields[4])
		if err != nil {
			return nil, fmt.Errorf("InheritedObjectType: %w", err)
		}
	}
	principal, err := parseSIDString(fields[5])
	if err != nil {
		return nil, fmt.Errorf("ACE SID: %w", err)
	}
	var trailing []byte
	if len(fields) >= 7 {
		raw := strings.TrimSpace(fields[6])
		if strings.HasPrefix(raw, "#") {
			trailing, err = hex.DecodeString(raw[1:])
			if err != nil {
				return nil, fmt.Errorf("trailing data hex: %w", err)
			}
		} else if raw != "" {
			return nil, fmt.Errorf("unsupported 7th ACE field %q (only #<hex> currently accepted)", raw)
		}
	}

	// Encode the body bytes per the appropriate ACE shape.
	body4 := encodeACEBody(t, mask, objectType, inheritedObjectType, principal, trailing)
	total := uint16(aceHeaderSize + len(body4))
	return &ace{
		aceType:  t,
		aceFlags: f,
		aceSize:  total,
		body:     body4,
	}, nil
}

// encodeACEBody assembles the post-header body for an ACE based on its type.
func encodeACEBody(t uint8, mask uint32, objectType, inheritedObjectType []byte, principal *sid, trailing []byte) []byte {
	var buf []byte
	var w [4]byte
	binary.LittleEndian.PutUint32(w[:], mask)
	buf = append(buf, w[:]...)
	if isObjectACE(t) {
		var of uint32
		if objectType != nil {
			of |= objFlagObjectTypePresent
		}
		if inheritedObjectType != nil {
			of |= objFlagInheritedObjectTypePresent
		}
		binary.LittleEndian.PutUint32(w[:], of)
		buf = append(buf, w[:]...)
		if objectType != nil {
			buf = append(buf, objectType...)
		}
		if inheritedObjectType != nil {
			buf = append(buf, inheritedObjectType...)
		}
	}
	buf = principal.appendBinary(buf)
	buf = append(buf, trailing...)
	return buf
}

// splitACEFields splits an ACE body string by ';' at top level. Parentheses
// (which may appear inside conditional expressions) are tracked so they
// aren't broken up.
func splitACEFields(body string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ';':
			if depth == 0 {
				out = append(out, body[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, body[start:])
	return out
}

// aclRevisionFor chooses the ACL revision based on the ACE set. Object ACEs
// require ACL_REVISION_DS (4); otherwise the default ACL_REVISION (2) is fine.
func aclRevisionFor(aces []*ace) byte {
	for _, a := range aces {
		if isObjectACE(a.aceType) {
			return aclRevisionDS
		}
	}
	return aclRevision
}
