// Made by tools/lift from pkg/execution/leg_calls.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"encoding/hex"
	"strings"
)

// decodeHexBytes decodes a hex string (with or without "0x" prefix) into bytes.
// "" and "0x" decode to an empty (non-nil) slice. RB-1: used to parse the raw
// executionPayload.callData so keccak256(result) matches the producer's dataHash.
func decodeHexBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if s == "" {
		return []byte{}, nil
	}
	return hex.DecodeString(s)
}
