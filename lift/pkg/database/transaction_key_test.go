// Made by tools/lift from pkg/database/transaction_key_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package database

import (
	"strings"
	"testing"
)

func TestTransactionHashKey(t *testing.T) {
	hash := strings.Repeat("0e", 32)
	for input, want := range map[string]string{
		"acc://" + hash + "@spk-cust-tcl1.acme/data": hash,
		"acc://" + strings.ToUpper(hash) + "@x.acme": hash,
		hash:                        hash,
		strings.ToUpper(hash):       hash,
		"  " + hash + "\n":          hash,
		"acc://" + hash:             "acc://" + hash, // no principal: not a transaction ID
		"acc://" + hash[:62] + "@x": "acc://" + hash[:62] + "@x",
		"acc://not-a-hash@x.acme":   "acc://not-a-hash@x.acme",
		"0x" + hash:                 "0x" + hash,
		"records_tx_Mixed-Case":     "records_tx_Mixed-Case",
		"":                          "",
	} {
		if got := TransactionHashKey(input); got != want {
			t.Errorf("TransactionHashKey(%q) = %q, want %q", input, got, want)
		}
	}
}
