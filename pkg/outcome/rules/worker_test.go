package rules

import "testing"

// SetOf is the set in force during the epoch that the leg names, or the present one when the kernel never had that epoch.
func TestSetOf(t *testing.T) {
	a, b, c := Verifier{"A1", "x"}, Verifier{"A2", "x"}, Verifier{"A3", "x"}
	core := Core{Created: Log{Number: 1, Event: Event{Create: &Create{Set: []Verifier{a, b}}}}}
	word := func(s string) string {
		return "0x" + "00000000000000000000000000000000000000000000000000000000000000"[:62] + s
	}
	step := ControlStep{Number: 5, TxHash: word("01"), Salt: word("02"), Changes: []Change{{Remove: "A1"}, {Add: &c}}}
	core.Controls = []ControlStep{step}
	after := NextEpoch("0", step.Salt, step.TxHash)
	for epoch, want := range map[string]Slots{"0": {a, b}, after: {c, b}, word("ff"): {c, b}} {
		if got := SetOf(Leg{Epoch: epoch}, core); got != want {
			t.Errorf("epoch %s: %+v", epoch, got)
		}
	}
	set := SetOf(Leg{Epoch: "0"}, core)
	if !set.Has(Row{Adapter: "A1", CodeHash: "x"}) || set.Has(Row{Adapter: "A1", CodeHash: "y"}) || set.Has(Row{Adapter: "A3", CodeHash: "x"}) {
		t.Error("Has")
	}
	core.Controls[0].Changes = []Change{{Remove: "A9"}}
	if SetOf(Leg{Epoch: "0"}, core) != (Slots{}) || SetOf(Leg{}, Core{}) != (Slots{}) {
		t.Error("an impossible history has a set")
	}
	rs := []Release{{ValidFrom: 10}, {ValidFrom: 20}}
	for at, want := range map[uint64]uint64{5: 10, 19: 10, 20: 20} {
		if got := InForce(rs, at).ValidFrom; got != want {
			t.Errorf("at %d: %d", at, got)
		}
	}
}
