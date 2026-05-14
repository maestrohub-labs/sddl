package sddl

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReal_RoundTrip exercises every captured Windows SECURITY_DESCRIPTOR
// fixture through the full round-trip set. Fixtures come in pairs:
//   - testdata/real/<name>.hex   — wire bytes (hex-encoded)
//   - testdata/real/<name>.sddl  — the SDDL string Windows emits for those bytes
//
// We assert:
//   1. FromBinary(b).Binary() == b                  (byte-exact preservation)
//   2. FromString(sddl).Binary() parses + serialises (sanity on FromString)
//   3. FromBinary(b).String() round-trips through FromString back to bytes
//      that Windows would also accept (we check via re-parse + Binary,
//      with the published-from-Windows binary as the reference).
func TestReal_RoundTrip(t *testing.T) {
	entries, err := os.ReadDir("testdata/real")
	if err != nil {
		t.Skipf("no real fixtures present: %v", err)
		return
	}
	cases := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".hex") {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".hex")
		t.Run(base, func(t *testing.T) {
			cases++
			hexBytes, err := os.ReadFile(filepath.Join("testdata/real", base+".hex"))
			if err != nil {
				t.Fatalf("read .hex: %v", err)
			}
			b, err := hex.DecodeString(strings.TrimSpace(string(hexBytes)))
			if err != nil {
				t.Fatalf("decode hex: %v", err)
			}
			var winSDDL string
			if sddlBytes, err := os.ReadFile(filepath.Join("testdata/real", base+".sddl")); err == nil {
				winSDDL = strings.TrimSpace(string(sddlBytes))
			}

			// 1. FromBinary preserves bytes exactly.
			sd, err := FromBinary(b)
			if err != nil {
				t.Fatalf("FromBinary: %v\n bytes: %x", err, b)
			}
			if got := sd.Binary(); !bytes.Equal(got, b) {
				t.Errorf("FromBinary→Binary not byte-exact\n in:  %x\n out: %x", b, got)
			}

			// 2. String emit yields something parseable.
			ourSDDL := sd.String()
			t.Logf("Windows SDDL: %s", winSDDL)
			t.Logf("Our    SDDL: %s", ourSDDL)
			sdFromOur, err := FromString(ourSDDL)
			if err != nil {
				t.Fatalf("FromString(our own emit) failed: %v\n string: %s", err, ourSDDL)
			}

			// 3. FromString of the Windows SDDL, if present, must give bytes
			//    that, when parsed by FromBinary, yield the same parsed
			//    structure (modulo the SE_X_DEFAULTED informational bits we
			//    might add and Windows may not have set).
			if winSDDL != "" {
				sdFromWin, err := FromString(winSDDL)
				if err != nil {
					t.Fatalf("FromString(Windows SDDL) failed: %v\n string: %s", err, winSDDL)
				}
				winBin := sdFromWin.Binary()
				// Round-trip the Windows-derived bytes again — must parse.
				if _, err := FromBinary(winBin); err != nil {
					t.Errorf("our FromString(WinSDDL).Binary() unparseable: %v\n bytes: %x", err, winBin)
				}
				// Compare against original bytes — allow the SE_X_DEFAULTED
				// control-bit divergence (informational; Windows doesn't set
				// these but our encoder does).
				if !bytesEqualIgnoringDefaultedBits(winBin, b) {
					t.Errorf("FromString(WinSDDL) does not match real bytes\n real Windows: %x\n our re-emit:  %x", b, winBin)
				}
			}

			// And our own string→re-encode round-trip should be byte-stable.
			roundTrip := sdFromOur.Binary()
			if !bytes.Equal(roundTrip, sd.Binary()) {
				t.Errorf("our String→FromString→Binary not byte-stable\n first:  %x\n second: %x", sd.Binary(), roundTrip)
			}
		})
	}
	if cases == 0 {
		t.Skip("no .hex fixtures found in testdata/real/")
	}
}

// bytesEqualIgnoringDefaultedBits returns true if two SECURITY_DESCRIPTOR
// wire encodings are identical except possibly for the SE_*_DEFAULTED bits
// in the 16-bit control word. Used when comparing our emit to Windows's
// emit, since Windows omits those bits and our encoder sets them.
func bytesEqualIgnoringDefaultedBits(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) < sdHeaderSize {
		return bytes.Equal(a, b)
	}
	// Mask out OWNER_DEFAULTED|GROUP_DEFAULTED|DACL_DEFAULTED|SACL_DEFAULTED
	// (low byte of control field) = 0x01|0x02|0x08|0x20 = 0x2B
	const ignoreMask = byte(0x2B)
	for i := 0; i < len(a); i++ {
		if i == 2 {
			if (a[i] &^ ignoreMask) != (b[i] &^ ignoreMask) {
				return false
			}
			continue
		}
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
