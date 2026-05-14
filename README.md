# sddl

[![Go Reference](https://pkg.go.dev/badge/github.com/maestrohub-labs/sddl.svg)](https://pkg.go.dev/github.com/maestrohub-labs/sddl)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Apache-2.0 Go library for parsing and serialising the Windows
`SECURITY_DESCRIPTOR` binary wire format and the SDDL textual representation.
Implemented from the publicly published Microsoft Open Specifications
document [[MS-DTYP] Windows Data Types](https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp/).

## Install

```bash
go get github.com/maestrohub-labs/sddl
```

## Usage

```go
import "github.com/maestrohub-labs/sddl"

// Parse a self-relative SECURITY_DESCRIPTOR from its wire bytes
sd, err := sddl.FromBinary(b)
if err != nil { ... }

// Round-trip through the wire form
bytes := sd.Binary()

// Or work in SDDL textual form
sd2, err := sddl.FromString("O:BAG:SYD:(A;;FA;;;BA)")
fmt.Println(sd2.String())          // single-line canonical form
fmt.Println(sd2.StringIndent(2))   // indented, one section per line
```

## Scope

Implements the full SDDL grammar per [MS-DTYP] §2.5.1:

- Self-relative `SECURITY_DESCRIPTOR` (§2.4.6)
- `ACL` and `ACE` headers and bodies (§2.4.4, §2.4.5)
- `SID` (§2.4.2) — including the well-known SDDL alias table (§2.4.2.4)
- Access-mask short codes (`FA`, `FR`, `FW`, `GA`, `WD`, …) per §2.4.4.13
- Object-style ACEs (with `ObjectType` / `InheritedObjectType` GUIDs)
- DACL / SACL protection and auto-inherit flags (`P`, `AR`, `AI`)
- Audit ACEs (`SA`, `FA` flags), mandatory-label ACEs (`ML`), resource-attribute ACEs (`RA`), scoped-policy ACEs (`SP`)
- Callback-style ACEs preserve their `ApplicationData` payload verbatim for lossless round-trip

## Compatibility & verification

`FromBinary(b).Binary() == b` is guaranteed byte-exact for any successfully
parsed wire input. `FromString` and `String` produce outputs verified against
Microsoft's own `RawSecurityDescriptor.GetBinaryForm()`.

The package ships with:

- Spec-driven unit tests
- Round-trip property tests on binary and string forms
- Native Go fuzz targets for `FromBinary` and `FromString`
- Captured real-world Windows fixtures in `testdata/real/`

Run the tests:

```bash
go test ./...
go test -run=^$ -fuzz=FuzzFromBinary -fuzztime=30s ./...
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
