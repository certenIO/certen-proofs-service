package main

import "strings"

// parts are what the service does only with a setting of its own, by that setting. Without it the service starts all the same, and says so.
var parts = map[string]string{
	"OUTCOME_DATABASE_URL":      "kernel payments",
	"OUTCOME_EVIDENCE_URL":      "the evidence files of kernel payments",
	"PROOF_REQUESTS":            "ending proof requests here",
	"IDENTITY_DATABASE_URL":     "the identities of signed-in users",
	"IDENTITY_ACCUMULATE_NODES": "proving an identity on Accumulate",
}

// partsOff says in one line which of them are off, for want of which setting. It gives no value: some hold a password.
func partsOff(env func(string) string) string {
	var off []string
	for _, name := range []string{"OUTCOME_DATABASE_URL", "OUTCOME_EVIDENCE_URL", "PROOF_REQUESTS", "IDENTITY_DATABASE_URL", "IDENTITY_ACCUMULATE_NODES"} {
		if env(name) == "" {
			off = append(off, parts[name]+" ("+name+" is not set)")
		}
	}
	if off == nil {
		return "All parts are on"
	}
	return "Off: " + strings.Join(off, ", ")
}
