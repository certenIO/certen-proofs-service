package entry

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func h(c string) string { return "0x" + strings.Repeat(c, 64) }

var key = store.Key{ChainID: 84532, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: h("1")}

func ran() store.State {
	return store.State{Phase: store.Verified, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 5, Time: 99, BlockHash: h("2"), Tx: h("3"), Leaf: h("4"), Evidence: h("5"), Size: 7}
}

func not(reason string) store.State {
	s := ran()
	s.Status, s.Reason, s.Effect, s.Tx, s.Authorization = "not_executed", reason, "not_executed", "", "verifier_not_in_release"
	return s
}

// The one form of DESIGN 1.1, written out by hand.
const golden = `{"core":{"actionKey":{"chainId":"84532","kernel":"0xabababababababababababababababababababab","kind":1,"legIndex":2,"txHash":"0x1111111111111111111111111111111111111111111111111111111111111111"},` +
	`"effects":{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null},` +
	`"evidence":{"format":"zkev/1","location":"zkev/1/5555555555555555555555555555555555555555555555555555555555555555","sha256":"0x5555555555555555555555555555555555555555555555555555555555555555","size":"7"},` +
	`"outcome":{"authorization":"proven_on_chain","block":{"hash":"0x2222222222222222222222222222222222222222222222222222222222222222","number":"5","timestamp":"99"},"leaf":"0x4444444444444444444444444444444444444444444444444444444444444444","reason":null,"status":"executed","transaction":"0x3333333333333333333333333333333333333333333333333333333333333333"},` +
	`"outcomeProof":null},"format":"certen-exec-result/1","module":"evm","signatures":[]}`

func TestGolden(t *testing.T) {
	b, err := encode(ofState(key, 2, ran()))
	if err != nil || string(b) != golden {
		t.Fatalf("%v\n%s\n%s", err, b, golden)
	}
	if _, err := canon.Parse(b); err != nil {
		t.Fatal(err)
	}
	for _, s := range []store.State{ran(), not("epoch_moved"), not("after_tx_unused"), not("window_passed")} {
		b, err := encode(ofState(key, 0, s))
		if err != nil {
			t.Fatal(err)
		}
		o, err := Read(b)
		if err != nil || o.Key != key || !o.Same(0, s) || o.State.Evidence != s.Evidence || o.State.Size != 7 || string(o.Bytes) != string(b) || o.Hash != Hash(b) {
			t.Errorf("%+v %v", o, err)
		}
		if o.Same(1, s) {
			t.Error("another leg number is the same")
		}
		// how far the worker is, who it is and when: none of it is in the bytes
		x := s
		x.Phase, x.Detail, x.File, x.Final, x.Retry, x.Refused = "writing", "d", "f", true, 5, "b"
		if again, _ := encode(ofState(key, 0, x)); string(again) != string(b) {
			t.Error("the bytes hold more than the outcome")
		}
	}
}

func TestReaderRefuses(t *testing.T) {
	for name, x := range map[string][2]string{
		"a space":                 {`{"core":`, `{ "core":`},
		"an end":                  {`"signatures":[]}`, `"signatures":[]} `},
		"a signature":             {`"signatures":[]`, `"signatures":["x"]`},
		"another key":             {`"outcomeProof":null`, `"outcomeProof":null,"x":1`},
		"a key twice":             {`"kind":1`, `"kind":1,"kind":1`},
		"a key in another case":   {`"kind":1`, `"Kind":1`},
		"a missing key":           {`"why":null`, `"wh":null`},
		"an outcome proof":        {`"outcomeProof":null`, `"outcomeProof":"x"`},
		"chain as a number":       {`"chainId":"84532"`, `"chainId":84532`},
		"chain with a zero":       {`"chainId":"84532"`, `"chainId":"084532"`},
		"chain 0":                 {`"chainId":"84532"`, `"chainId":"0"`},
		"chain above 64 bits":     {`"chainId":"84532"`, `"chainId":"18446744073709551616"`},
		"kernel in capitals":      {`0xabab`, `0xABab`},
		"kind 3":                  {`"kind":1`, `"kind":3`},
		"kind as a string":        {`"kind":1`, `"kind":"1"`},
		"kind as a float":         {`"kind":1`, `"kind":1.0`},
		"leg 16":                  {`"legIndex":2`, `"legIndex":16`},
		"leg -1":                  {`"legIndex":2`, `"legIndex":-1`},
		"a short hash":            {`"txHash":"0x11`, `"txHash":"0x1`},
		"another place":           {`"location":"zkev/1/55`, `"location":"zkev/1/65`},
		"another format":          {`"format":"zkev/1"`, `"format":"zkev/2"`},
		"size 0":                  {`"size":"7"`, `"size":"0"`},
		"size as a number":        {`"size":"7"`, `"size":7`},
		"a reason and a run":      {`"reason":null`, `"reason":"window_passed"`},
		"no run, but executed":    {`"transaction":"` + h("3") + `"`, `"transaction":null`},
		"another status":          {`"status":"executed"`, `"status":"done"`},
		"not executed, but a run": {`"status":"executed"`, `"status":"not_executed"`},
		"another authorization":   {`"proven_on_chain"`, `"proven"`},
		"met without declaration": {`"no_effect_declared"`, `"met"`},
		"verdict of no run":       {`"no_effect_declared"`, `"not_executed"`},
		"unmet of none":           {`"which":[]`, `"which":[1]`},
		"which is null":           {`"which":[]`, `"which":null`},
		"a why":                   {`"why":null`, `"why":"wrapped_execution"`},
		"a declaration":           {`"declaration":null`, `"declaration":"` + h("6") + `"`},
		"block as a number":       {`"number":"5"`, `"number":5`},
		"time below zero":         {`"timestamp":"99"`, `"timestamp":"-99"`},
	} {
		s := strings.Replace(golden, x[0], x[1], 1)
		if s == golden {
			t.Fatal("no such text: ", name)
		}
		if _, err := Read([]byte(s)); err == nil || errors.Is(err, ErrOther) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, s := range []string{"", "x", "null", "[]", strings.Replace(golden, `"evm"`, `"midnight"`, 1), strings.Replace(golden, "result/1", "result/2", 1)} {
		if _, err := Read([]byte(s)); !errors.Is(err, ErrOther) {
			t.Errorf("%.30s: %v", s, err)
		}
	}
	// what later versions may say of effects is read, though nothing here writes it
	d := `"declaration":"` + h("6") + `"`
	for x, good := range map[string]bool{
		d + `,"verdict":"met","which":[],"why":null`:                                        true,
		d + `,"verdict":"only_slots_declared","which":[],"why":null`:                        true,
		d + `,"verdict":"unmet","which":[0,3],"why":null`:                                   true,
		d + `,"verdict":"unprovable","which":[],"why":"wrapped_execution"`:                  true,
		d + `,"verdict":"unmet","which":[],"why":null`:                                      false,
		d + `,"verdict":"unmet","which":[3,0],"why":null`:                                   false,
		d + `,"verdict":"unmet","which":[3,3],"why":null`:                                   false,
		d + `,"verdict":"unprovable","which":[],"why":null`:                                 false,
		d + `,"verdict":"unprovable","which":[],"why":"other"`:                              false,
		`"declaration":null,"verdict":"unprovable","which":[],"why":"invalid_declaration"`:  true,
		d + `,"verdict":"unprovable","which":[],"why":"invalid_declaration"`:                false, // it can be read, or it has no hash
		`"declaration":null,"verdict":"unprovable","which":[],"why":"wrapped_execution"`:    false,
		`"declaration":null,"verdict":"unprovable","which":[0],"why":"invalid_declaration"`: false,
		`"declaration":null,"verdict":"unmet","which":[0],"why":"invalid_declaration"`:      false,
		`"declaration":null,"verdict":"met","which":[],"why":"invalid_declaration"`:         false,
	} {
		if _, err := Read([]byte(strings.Replace(golden, `"declaration":null,"verdict":"no_effect_declared","which":[],"why":null`, x, 1))); (err == nil) != good {
			t.Errorf("%s: %v", x, err)
		}
	}
	if k, ok := Broken([]byte(strings.Replace(golden, `"kind":1`, `"kind":1,"x":2`, 1))); !ok || k != key {
		t.Error("a broken entry does not name its leg: ", k, ok)
	}
	if _, ok := Broken([]byte(`{"core":{}}`)); ok {
		t.Error("a leg out of nothing")
	}
}

// What a state says of declared effects is in the bytes, is read as the same, and is not the same as anything else.
func TestEffectsOfAState(t *testing.T) {
	with := func(effect, declaration, unmet, why string) store.State {
		s := ran()
		s.Effect, s.Declaration, s.Unmet, s.Why = effect, declaration, unmet, why
		return s
	}
	good := map[string]store.State{
		`{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null}`:                    ran(),
		`{"declaration":"` + h("6") + `","verdict":"met","which":[],"why":null}`:                       with("met", h("6"), "", ""),
		`{"declaration":"` + h("7") + `","verdict":"met","which":[],"why":null}`:                       with("met", h("7"), "", ""),
		`{"declaration":"` + h("6") + `","verdict":"unmet","which":[0,11],"why":null}`:                 with("unmet", h("6"), "0,11", ""),
		`{"declaration":"` + h("6") + `","verdict":"unmet","which":[0],"why":null}`:                    with("unmet", h("6"), "0", ""),
		`{"declaration":"` + h("6") + `","verdict":"unprovable","which":[],"why":"wrapped_execution"}`: with("unprovable", h("6"), "", "wrapped_execution"),
		`{"declaration":null,"verdict":"unprovable","which":[],"why":"invalid_declaration"}`:           with("unprovable", "", "", "invalid_declaration"),
		`{"declaration":"` + h("6") + `","verdict":"only_slots_declared","which":[],"why":null}`:       with("only_slots_declared", h("6"), "", ""),
	}
	for want, s := range good {
		b, err := encode(ofState(key, 2, s))
		if err != nil || !strings.Contains(string(b), `"effects":`+want+`,`) {
			t.Fatalf("%v\n%s\n%s", err, b, want)
		}
		o, err := Read(b)
		if err != nil {
			t.Fatal(err)
		}
		for other, x := range good {
			if o.Same(2, x) != (other == want) {
				t.Errorf("%s is the same as %s: %v", want, other, other != want)
			}
		}
	}
	for name, s := range map[string]store.State{
		"met and unmet":              with("met", h("6"), "1", ""),
		"numbers that are none":      with("unmet", h("6"), "a", ""),
		"a number in another form":   with("unmet", h("6"), "00", ""),
		"numbers out of order":       with("unmet", h("6"), "3,1", ""),
		"unmet of nothing":           with("unmet", "", "0", ""),
		"a declaration and no word":  with("no_effect_declared", h("6"), "", ""),
		"a declaration without hash": with("met", "0x12", "", ""),
	} {
		if b, err := encode(ofState(key, 2, s)); err == nil {
			t.Errorf("%s: %s", name, b)
		}
	}
}

func TestOfNeedsTheGate(t *testing.T) {
	if e, err := Of(nil); err == nil || e != nil {
		t.Fatal("an entry from nothing")
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(golden))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := Read(b)
		if err != nil {
			return
		}
		if !json.Valid(b) || string(o.Bytes) != string(b) {
			t.Fatal("another form was taken")
		}
	})
}
