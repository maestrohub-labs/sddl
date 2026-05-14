package sddl

import (
	"bytes"
	"testing"
)

// FuzzFromBinary stresses FromBinary with arbitrary byte sequences. The
// requirements:
//
//  1. No panics for any input.
//  2. If FromBinary succeeds, Binary() must return bytes that re-parse and
//     re-serialize to the same value (byte-stable round-trip from the
//     defensive raw cache).
//
// Run with: `go test -run=^$ -fuzz=FuzzFromBinary -fuzztime=30s`
func FuzzFromBinary(f *testing.F) {
	// Seed corpus: the same fixtures the unit tests use, so the fuzzer has
	// real coverage of the parser before mutating randomly.
	f.Add(minimalSelfRelative())
	f.Add(withOwnerOnly())
	f.Add(fileACLDescriptor())
	f.Add(daclWithProtectedFlag())
	f.Add(auditDescriptor())

	f.Fuzz(func(t *testing.T, data []byte) {
		sd, err := FromBinary(data)
		if err != nil {
			return // valid: parser rejected malformed input
		}
		if sd == nil {
			t.Fatalf("FromBinary returned (nil, nil) for input %x", data)
		}
		b1 := sd.Binary()
		if !bytes.Equal(b1, data) {
			t.Fatalf("Binary() not byte-equal to FromBinary input\n in:  %x\n out: %x", data, b1)
		}
		// Re-parse the emitted bytes — must succeed and round-trip again.
		sd2, err := FromBinary(b1)
		if err != nil {
			t.Fatalf("re-parse of own Binary() failed: %v\n bytes: %x", err, b1)
		}
		b2 := sd2.Binary()
		if !bytes.Equal(b1, b2) {
			t.Fatalf("second round-trip diverged\n first:  %x\n second: %x", b1, b2)
		}
	})
}

// FuzzFromString hammers FromString with arbitrary text. The requirements:
//
//  1. No panics for any input.
//  2. If FromString succeeds, Binary() must produce a parseable result that
//     in turn round-trips byte-stably through FromBinary→Binary.
func FuzzFromString(f *testing.F) {
	seeds := []string{
		"",
		"O:BA",
		"O:BAG:SYD:(A;;FA;;;BA)",
		"O:BAG:SYD:(A;OICI;FR;;;BU)(A;;FA;;;BA)",
		"O:BAG:SYD:P(A;;FA;;;BA)S:(AU;SA;FA;;;BA)",
		"O:BAG:SYD:(A;;0xdeadbeef;;;S-1-5-21-1-2-3-4-5)",
		"O:BAG:SYD:(A;OICIIO;FA;;;CO)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		sd, err := FromString(s)
		if err != nil {
			return
		}
		if sd == nil {
			t.Fatalf("FromString returned (nil, nil) for input %q", s)
		}
		b1 := sd.Binary()
		sd2, err := FromBinary(b1)
		if err != nil {
			t.Fatalf("Binary() output failed FromBinary: %v\n input string: %q\n bytes: %x", err, s, b1)
		}
		b2 := sd2.Binary()
		if !bytes.Equal(b1, b2) {
			t.Fatalf("binary round-trip diverged\n first:  %x\n second: %x", b1, b2)
		}
	})
}
