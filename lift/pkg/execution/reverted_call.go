// Made by tools/lift from pkg/execution/reverted_call.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"errors"
)

// chainReadError is a failure to READ the chain while verifying an attempt, as opposed to a verdict
// that the attempt is not the member's failure. A caller must not treat it as a verdict: it says
// nothing about the attempt, and the answer may be different a moment later.
type chainReadError struct{ err error }

func (e *chainReadError) Error() string { return e.err.Error() }

func (e *chainReadError) Unwrap() error { return e.err }

func readErr(err error) error { return &chainReadError{err: err} }

// IsChainReadError reports whether err is a failed chain read rather than a verdict.
func IsChainReadError(err error) bool {
	var r *chainReadError
	return errors.As(err, &r)
}
