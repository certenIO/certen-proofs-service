package worker

import (
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The gate compares every part of what the separate verifier says of declared effects with what the worker says.
func TestTheGateComparesTheEffects(t *testing.T) {
	t.Parallel()
	hash := func(c string) string { return "0x" + strings.Repeat(c, 64) }
	l := store.Leg{Key: store.Key{ChainID: base, Kernel: "0xab", Kind: 1, TxHash: hash("1")}}
	s := store.State{Status: "executed", Block: 7, Time: 8, BlockHash: "0x07", Leaf: "0x08", Tx: "0x09", Authorization: "proven_on_chain", Evidence: hash("5")}
	const (
		one, two = `"0x6666666666666666666666666666666666666666666666666666666666666666"`, `"0x7777777777777777777777777777777777777777777777777777777777777777"`
		wrapped  = `"wrapped_execution"`
	)
	unmet, unreadable, met := s, s, s
	unmet.Effect, unmet.Declaration, unmet.Unmet = "unmet", hash("6"), "0,3"
	unreadable.Effect, unreadable.Why = "unprovable", "invalid_declaration"
	met.Effect, met.Declaration = "met", hash("6")
	for _, x := range []struct {
		name                           string
		is                             store.State
		declaration, verdict, which, y string
		same                           bool
	}{
		{"the same", unmet, one, "unmet", "0,3", "null", true},
		{"another declaration", unmet, two, "unmet", "0,3", "null", false},
		{"no declaration", unmet, "null", "unmet", "0,3", "null", false},
		{"other effects", unmet, one, "unmet", "0", "null", false},
		{"no effects", unmet, one, "unmet", "", "null", false},
		{"another verdict", unmet, one, "met", "0,3", "null", false},
		{"with a reason", unmet, one, "unmet", "0,3", wrapped, false},
		{"unreadable", unreadable, "null", "unprovable", "", `"invalid_declaration"`, true},
		{"unreadable, for another reason", unreadable, "null", "unprovable", "", wrapped, false},
		{"unreadable, for none", unreadable, "null", "unprovable", "", "null", false},
		{"unreadable, but with its hash", unreadable, one, "unprovable", "", `"invalid_declaration"`, false},
		{"met", met, one, "met", "", "null", true},
		{"met, with an empty reason", met, one, "met", "", `""`, false},
	} {
		line := `{"verdict":"verified","reason":null,"evidenceHash":"` + s.Evidence + `","actionKey":{"chainId":"84532","kernel":"0xab","kind":1,"legIndex":0,"txHash":"` + l.TxHash +
			`"},"outcome":{"status":"executed","reason":null,"leaf":"0x08","authorization":"proven_on_chain","transaction":"0x09","block":{"hash":"0x07","number":"7","timestamp":"8"}},` +
			`"effects":{"declaration":` + x.declaration + `,"verdict":"` + x.verdict + `","which":[` + x.which + `],"why":` + x.y + `}}`
		if err := SaysTheSame([]byte(line), l, x.is); (err == nil) != x.same {
			t.Errorf("%s: %v", x.name, err)
		}
	}
}
