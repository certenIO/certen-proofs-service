// Made by tools/lift from pkg/kernel/intents/observe.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package intents

import (
)

// Leg states (INTENT_WIRE section 4).
const (
	StateCertifying = "certifying"
	StateSettling   = "settling"
	StateSettled    = "settled"
	StateExpired    = "expired"
	StateRefused    = "refused"
)

// ReasonExecutedAfterWindow is section 2's late-signature expiry.
const ReasonExecutedAfterWindow = "executed_after_window"
