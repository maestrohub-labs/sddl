package sddl

import "fmt"

type parseError struct {
	what string
	at   int
	err  error
}

func (e *parseError) Error() string {
	if e.err != nil {
		return fmt.Sprintf("sddl: %s at offset %d: %v", e.what, e.at, e.err)
	}
	return fmt.Sprintf("sddl: %s at offset %d", e.what, e.at)
}

func (e *parseError) Unwrap() error { return e.err }

func errAt(at int, format string, args ...any) error {
	return &parseError{what: fmt.Sprintf(format, args...), at: at}
}

func wrapAt(at int, what string, err error) error {
	return &parseError{what: what, at: at, err: err}
}
