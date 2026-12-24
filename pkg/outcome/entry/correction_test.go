package entry

import (
	"errors"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func corrected() Correction {
	is := not("window_passed")
	is.Block, is.Time, is.BlockHash, is.Evidence = 6, 100, h("6"), h("7")
	return Correction{Said: Said{Key: key, Index: 2, State: is}, Corrects: Hash([]byte(golden)), Was: ran(), Number: 5, Gone: h("2"), Found: h("8")}
}

// The one form of a correction, written out by hand.
var goldenCorrection = `{"core":{"actionKey":{"chainId":"84532","kernel":"0xabababababababababababababababababababab","kind":1,"legIndex":2,"txHash":"` + h("1") + `"},` +
	`"corrects":"` + Hash([]byte(golden)) + `",` +
	`"effects":{"declaration":null,"verdict":"not_executed","which":[],"why":null},` +
	`"evidence":{"format":"zkev/1","location":"zkev/1/` + h("7")[2:] + `","sha256":"` + h("7") + `","size":"7"},` +
	`"outcome":{"authorization":"verifier_not_in_release","block":{"hash":"` + h("6") + `","number":"6","timestamp":"100"},"leaf":"` + h("4") + `","reason":"window_passed","status":"not_executed","transaction":null},` +
	`"outcomeProof":null,"replacedBlock":{"found":"` + h("8") + `","hash":"` + h("2") + `","number":"5"},` +
	`"was":{"effects":{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null},` +
	`"evidence":{"format":"zkev/1","location":"zkev/1/` + h("5")[2:] + `","sha256":"` + h("5") + `","size":"7"},` +
	`"outcome":{"authorization":"proven_on_chain","block":{"hash":"` + h("2") + `","number":"5","timestamp":"99"},"leaf":"` + h("4") + `","reason":null,"status":"executed","transaction":"` + h("3") + `"}}},` +
	`"format":"certen-exec-correction/1","module":"evm","signatures":[]}`

func TestGoldenCorrection(t *testing.T) {
	b, err := corrected().encode()
	if err != nil || string(b) != goldenCorrection {
		t.Fatalf("%v\n%s\n%s", err, b, goldenCorrection)
	}
	if _, err := canon.Parse(b); err != nil {
		t.Fatal(err)
	}
	c, err := ReadCorrection(b)
	first, _ := Read([]byte(golden))
	if err != nil || c.Hash != Hash(b) || !c.Same(2, corrected().State) || !c.Follows(first) {
		t.Fatalf("%+v %v", c, err)
	}
	// A reader of before knows neither the format nor the word, and passes it over; the first entry reads as ever.
	if _, err := Read(b); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	if _, err := ReadCorrection([]byte(golden)); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	for name, x := range map[string][2]string{
		"a space":         {`{"core":`, `{ "core":`},
		"another key":     {`"outcomeProof":null`, `"outcomeProof":null,"x":1`},
		"no entry before": {`"corrects":"0x`, `"corrects":"`},
		"the same block, and it did not decide the outcome before": {`"replacedBlock":{"found":"` + h("8") + `","hash":"` + h("2"), `"replacedBlock":{"found":"` + h("9") + `","hash":"` + h("9")},
		"a block number with a zero":                               {`"number":"5"},"was"`, `"number":"05"},"was"`},
		"the same evidence":                                        {h("7")[2:], h("5")[2:]},
		"was says two things":                                      {`"reason":null`, `"reason":"window_passed"`},
		"was has another key":                                      {`"was":{`, `"was":{"a":1,`},
	} {
		bad := strings.ReplaceAll(goldenCorrection, x[0], x[1])
		if bad == goldenCorrection {
			t.Fatal(name)
		}
		if _, err := ReadCorrection([]byte(bad)); err == nil || errors.Is(err, ErrOther) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A person has ruled, and no block was replaced: the correction names the block that decided the outcome before, twice.
func TestACorrectionByARuling(t *testing.T) {
	c := corrected()
	c.Found = c.Gone
	b, err := c.encode()
	want := strings.Replace(goldenCorrection, `"found":"`+h("8"), `"found":"`+h("2"), 1)
	if err != nil || string(b) != want {
		t.Fatalf("%v\n%s\n%s", err, b, want)
	}
	first, _ := Read([]byte(golden))
	if is, err := ReadCorrection(b); err != nil || is.Gone != is.Found || Newest(first, []Correction{is}).Hash != is.Hash {
		t.Fatalf("%+v %v", is, err)
	}
	c.Number++
	if _, err := c.encode(); err == nil {
		t.Fatal("another block than that of the outcome before")
	}
}

func TestNewest(t *testing.T) {
	first, _ := Read([]byte(golden))
	one, _ := ReadCorrection([]byte(goldenCorrection))
	next := corrected()
	next.State.Evidence, next.State.BlockHash = h("9"), h("a")
	next.Corrects, next.Was, next.Gone, next.Found = one.Hash, one.State, h("6"), h("b")
	b, err := next.encode()
	if err != nil {
		t.Fatal(err)
	}
	two, err := ReadCorrection(b)
	if err != nil {
		t.Fatal(err)
	}
	liar := two
	liar.Was = ran()
	unnamed, twisted := two, two
	unnamed.Corrects = first.Hash
	twisted.Was.Block++
	rival := corrected() // of the same entry, with another outcome, and what follows it
	rival.State.Evidence = h("c")
	b, _ = rival.encode()
	rival, _ = ReadCorrection(b)
	after := corrected()
	after.State.Evidence, after.Corrects, after.Was = h("d"), rival.Hash, rival.State
	b, _ = after.encode()
	after, _ = ReadCorrection(b)
	back := Correction{Said: Said{Key: key, Index: 2, State: ran()}, Corrects: one.Hash, Was: one.State, Number: 6, Gone: h("6"), Found: h("2")} // the first outcome again
	b, _ = back.encode()
	back, _ = ReadCorrection(b)
	again := corrected() // and the second one, with the evidence of before
	again.Corrects, again.Was = back.Hash, back.State
	b, _ = again.encode()
	again, _ = ReadCorrection(b)
	elsewhere := one
	elsewhere.Key.ChainID++
	for name, x := range map[string]struct {
		list []Correction
		want string
	}{
		"none":                              {nil, first.Hash},
		"one":                               {[]Correction{one}, one.Hash},
		"two":                               {[]Correction{one, two}, two.Hash},
		"a copy":                            {[]Correction{one, two, one}, two.Hash},
		"the second alone":                  {[]Correction{two}, first.Hash},
		"the second before the first":       {[]Correction{two, one}, one.Hash},
		"one that says another thing of it": {[]Correction{one, liar}, one.Hash},
		"one that names another entry":      {[]Correction{one, unnamed}, one.Hash},
		"one with another block of it":      {[]Correction{one, twisted}, one.Hash},
		"two of one entry":                  {[]Correction{one, rival}, one.Hash},
		"in the other order":                {[]Correction{rival, one}, rival.Hash},
		"what follows the second of them":   {[]Correction{one, rival, after}, one.Hash},
		"and what follows the first":        {[]Correction{one, rival, after, two}, two.Hash},
		"an outcome that comes back":        {[]Correction{one, back}, back.Hash},
		"and goes again":                    {[]Correction{one, back, again}, again.Hash},
		"one of another leg":                {[]Correction{elsewhere}, first.Hash},
	} {
		if got := Newest(first, x.list); got.Hash != x.want {
			t.Errorf("%s: %s", name, got.Hash)
		}
	}
	if _, err := Correct(nil, first, store.Change{}); err == nil {
		t.Error("a correction without the gate")
	}
}

func FuzzReadCorrection(f *testing.F) {
	f.Add([]byte(goldenCorrection))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ReadCorrection(b)
		if err != nil {
			return
		}
		if again, err := c.encode(); err != nil || string(again) != string(b) {
			t.Fatal(err)
		}
	})
}
