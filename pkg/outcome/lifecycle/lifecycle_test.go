package lifecycle

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

func leg(i int, phase, status, reason string) Leg {
	l := Leg{LegIndex: i, ChainID: "84532", Phase: phase, Status: status, Reason: reason}
	switch phase {
	case "verified", "writing", "written":
		l.CoreSHA256, l.FileSHA256 = "0xc0", "0xf1"
	}
	return l
}

// DESIGN 2.1: the state of a leg, and whether it is proven, for every phase that the store takes.
func TestTheStateOfALeg(t *testing.T) {
	for name, x := range map[string]struct {
		leg    Leg
		state  string
		proven bool
	}{
		"not served here":              {Leg{ChainID: "6436001"}, "", false},
		"nothing known":                {leg(0, "waiting", "", ""), Certifying, false},
		"held before an answer":        {leg(0, "held", "", ""), Certifying, false},
		"seen":                         {leg(0, "seen", "executed", ""), Settling, false},
		"observed, block not certain":  {leg(0, "observed", "executed", ""), Settling, false},
		"held, block not certain":      {leg(0, "held", "not_executed", "window_passed"), Settling, false},
		"observed":                     {Leg{Phase: "observed", Status: "executed", Final: true}, Settled, false},
		"observed, did not run":        {Leg{Phase: "observed", Status: "not_executed", Final: true}, Expired, false},
		"evidence built, not verified": {Leg{Phase: "evidence_built", Status: "executed", CoreSHA256: "0xc0", FileSHA256: "0xf1"}, Settled, false},
		"held after it was built":      {Leg{Phase: "held", Status: "executed", Final: true, CoreSHA256: "0xc0", FileSHA256: "0xf1"}, Settled, false},
		"verified":                     {leg(0, "verified", "executed", ""), Settled, true},
		"verified without a file":      {Leg{Phase: "verified", Status: "executed", CoreSHA256: "0xc0"}, Settled, false},
		"writing":                      {leg(0, "writing", "not_executed", "epoch_moved"), Expired, true},
		"written":                      {leg(0, "written", "executed", ""), Settled, true},
	} {
		if s, p := x.leg.State(), x.leg.Proven(); s != x.state || p != x.proven {
			t.Errorf("%s: %q %v", name, s, p)
		}
		raw, err := json.Marshal([]Leg{x.leg})
		var back []map[string]any
		if err != nil || json.Unmarshal(raw, &back) != nil || back[0]["proven"] != x.proven || x.state != "" && back[0]["state"] != x.state || back[0]["phase"] != x.leg.Phase {
			t.Errorf("%s: %s %v", name, raw, err)
		}
	}
}

// DESIGN 2.2.
func TestTheStatusOfAPayment(t *testing.T) {
	ran, not := leg(0, "written", "executed", ""), leg(1, "written", "not_executed", "window_passed")
	for name, x := range map[string]struct {
		legs    []Leg
		status  string
		message string
		ended   bool
	}{
		"nothing known":                         {[]Leg{leg(0, "waiting", "", "")}, InProcess, "", false},
		"seen":                                  {[]Leg{leg(0, "seen", "executed", "")}, IsSettling, "", false},
		"one written, one open":                 {[]Leg{ran, leg(1, "waiting", "", "")}, IsSettling, "", false},
		"one written, one that nobody here has": {[]Leg{ran, {LegIndex: 1, ChainID: "6436001"}}, IsSettling, "", false},
		"ran, evidence verified, not written":   {[]Leg{leg(0, "verified", "executed", "")}, ProofPending, "", false},
		"one written, one verified":             {[]Leg{ran, leg(1, "verified", "executed", "")}, ProofPending, "", false},
		"did not run, not written":              {[]Leg{leg(0, "verified", "not_executed", "epoch_moved")}, IsSettling, "", false},
		"written":                               {[]Leg{ran}, Complete, "", true},
		"one ran and one did not":               {[]Leg{ran, not}, Partial, "kernel_partial: leg1@84532=window_passed", true},
		"none ran":                              {[]Leg{leg(0, "written", "not_executed", "after_tx_unused"), not}, HasExpired, "kernel_expired: leg0@84532=after_tx_unused; leg1@84532=window_passed", true},
		"no leg":                                {nil, InProcess, "", false},
	} {
		p := Payment{Legs: x.legs, Updated: time.Unix(7, 0)}
		s, m := p.Status()
		if s != x.status || m != x.message || (p.Ended() != nil) != x.ended {
			t.Errorf("%s: %s %q %v", name, s, m, p.Ended())
		}
	}
	if (Payment{Legs: []Leg{ran, leg(1, "evidence_built", "executed", "")}}).Proven() || (Payment{}).Proven() || !(Payment{Legs: []Leg{ran, not}}).Proven() {
		t.Error("a payment is proven when every leg is, and only then")
	}
}

func TestWhoseAPaymentIs(t *testing.T) {
	p := Payment{TxHash: strings.Repeat("ab", 32), Principal: "acc://Shop.acme/kernel"}
	for name, is := range map[string]bool{"acc://shop.acme": true, "shop.acme": true, "acc:/shop.acme/": true, "ACC://SHOP.ACME/KERNEL": true, "acc://shop.acme/kernel": true,
		"": false, "acc://": false, "acc://shop.acme/other": false, "hop.acme": false, "shop.acme.x": false, "kernel": false} {
		if p.Of(name) != is {
			t.Errorf("%q: %v", name, !is)
		}
	}
	if (Payment{}).Of("") {
		t.Error("no name is somebody")
	}
}

// write_back_tx is the end of the chain on the account, when that says what holds, and nothing otherwise.
func TestTheEntryThatSaysWhatHolds(t *testing.T) {
	state := func(name string) *store.State {
		return &store.State{Evidence: name, Status: "executed", File: "file " + name}
	}
	gone := func(hash string) store.Correction {
		return store.Correction{About: store.Replaced, Hash: hash, Found: "x"}
	}
	now := func(name string) store.Correction {
		return store.Correction{About: store.Outcome, Hash: name, State: state(name), Blocks: []store.Block{{Hash: name}}}
	}
	back := store.Correction{About: store.Restored, Hash: "a"}
	row := func(position uint64, hash, corrects, says string) store.WriteBack {
		return store.WriteBack{State: store.Landed, Position: position, EntryHash: hash, Corrects: corrects, Evidence: says, Tx: "tx " + hash}
	}
	b, a2, b2 := row(2, "e2", "e1", "b"), row(3, "e3", "e2", "a"), row(4, "e4", "e3", "b")
	toB, toA := []store.Correction{gone("a"), now("b")}, []store.Correction{gone("a"), now("b"), gone("b"), back}
	again := append(slices.Clone(toA), gone("a"), now("b"))
	for name, x := range map[string]struct {
		lines       []store.Correction
		rows        []store.WriteBack
		want, first string
	}{
		"not corrected yet": {toB, nil, "", "tx e1"},
		"corrected":         {toB, []store.WriteBack{b}, "tx e2", "tx e1"},
		"the first again, and the account is wrong": {toA, []store.WriteBack{b}, "", ""},
		"the first again, corrected":                {toA, []store.WriteBack{b, a2}, "tx e3", ""},
		"the first again, never corrected":          {toA, nil, "tx e1", ""},
		"the second again, and not told":            {again, []store.WriteBack{b, a2}, "", "tx e1"},
		"the second again":                          {again, []store.WriteBack{b, a2, b2}, "tx e4", "tx e1"},
		"a fork":                                    {toB, []store.WriteBack{b, row(5, "e9", "e1", "c")}, "tx e2", "tx e1"},
		"the first entry says it":                   {toB, []store.WriteBack{{State: store.Landed, Position: 1, EntryHash: "e1", Evidence: "b", Tx: "tx e1"}}, "tx e1", ""},
	} {
		l := Leg{Status: "executed", WriteBackTx: "tx e1", CoreSHA256: "a", FileSHA256: "file a"}
		l.correct(x.lines, "a", "e1", x.rows)
		first := ""
		if l.First != nil {
			first = l.First.WriteBackTx
		}
		if l.WriteBackTx != x.want || first != x.first {
			t.Errorf("%s: %q, and first %q", name, l.WriteBackTx, first)
		}
	}
}

// The first outcome holds with a file that was made again: the leg names that one, with the core and the entry of before, and there is no first outcome beside it.
func TestTheFileThatWasMadeAgain(t *testing.T) {
	l := Leg{Phase: "written", Status: "executed", WriteBackTx: "t1", CoreSHA256: "a", FileSHA256: "file a"}
	now := store.State{Phase: store.Verified, Status: "executed", Evidence: "a", File: "file 2", BlockHash: "b"}
	l.correct([]store.Correction{{ID: 1, About: store.Outcome, Hash: "b", State: &now}}, "a", "e1", nil)
	if l.FileSHA256 != "file 2" || l.CoreSHA256 != "a" || l.WriteBackTx != "t1" || l.First != nil {
		t.Fatalf("%+v", l)
	}
	l = Leg{Phase: "held", Status: "executed"} // it is not proven, and so names no file
	if l.correct([]store.Correction{{ID: 1, About: store.Outcome, Hash: "b", State: &now}}, "a", "", nil); l.FileSHA256 != "" {
		t.Fatalf("%+v", l)
	}
}
