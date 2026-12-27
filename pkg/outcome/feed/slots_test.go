package feed

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// T-278: a list may name the storage slots that a customer has named. They are kept for the legs of the payment, and never hold it up.
func TestTheSlotsThatAListNames(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	r.Serves[421614] = true
	account, one, two := common.Address{19: 7}, common.Hash{31: 1}, common.Hash{31: 2}
	slot := func(s common.Hash) string { return `{"account":"` + account.Hex() + `","slot":"` + s.Hex() + `"}` }
	list := func(entries ...string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(`{"payments":[`+strings.Join(entries, ",")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	named := func(chain uint64) map[string]map[common.Address][]common.Hash {
		t.Helper()
		all, err := r.m.NamedSlots(context.Background(), chain, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]map[common.Address][]common.Hash{}
		for _, x := range all {
			out[x.TxHash[2:]] = x.Want
		}
		return out
	}
	is := func(name string, chain uint64, want map[string]map[common.Address][]common.Hash) {
		t.Helper()
		if got := named(chain); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	type wants = map[string]map[common.Address][]common.Hash

	a, b, none := r.p.add(t, 84532, 421614), r.p.add(t, 84532), r.p.add(t, 84532)
	list(`{"tx":"`+a+`","slots":{"84532":[`+slot(one)+`,`+slot(two)+`,`+slot(one)+`],"421614":[`+slot(two)+`]}}`, `{"tx":"`+b+`","slots":{"84532":[`+slot(two)+`],"5":[`+slot(one)+`]}}`,
		`{"tx":"`+none+`","slots":null}`)
	r.rounds(t, 1, time.Minute)
	base := wants{a: {account: {one, two}}, b: {account: {two}}}
	is("two chains", 84532, base)
	is("the other one", 421614, wants{a: {account: {two}}})

	// The leg ends at its time, so nobody looks for it for ever.
	if all, err := r.m.NamedSlots(context.Background(), 84532, 1<<62); err != nil || len(all) != 0 {
		t.Errorf("legs whose window is over: %v %v", all, err)
	}

	// The first word stands, also after a start.
	list(`{"tx":"` + b + `","slots":{"84532":[` + slot(one) + `]}}`)
	r.rounds(t, 1, time.Minute)
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 1, time.Minute)
	is("another word later", 84532, base)

	// What is wrong is said once, and the payment is taken.
	for name, slots := range map[string]string{"another form": `"all"`, "no chain": `{"base":[` + slot(one) + `]}`, "a short slot": `{"84532":[{"account":"` + account.Hex() + `","slot":"0x01"}]}`,
		"no slot": `{"84532":[]}`, "too many": `{"84532":[` + strings.Repeat(slot(one)+",", mostSlots) + slot(two) + `]}`} {
		x, before := r.p.add(t, 84532), r.said("are not taken")
		list(`{"tx":"` + x + `","slots":` + slots + `}`)
		r.rounds(t, 3, time.Minute)
		if _, ok := named(84532)[x]; ok || !r.done[x] || r.said("are not taken") != before+1 {
			t.Errorf("%s: %v, taken %v, said %d times", name, ok, r.done[x], r.said("are not taken")-before)
		}
	}

	// Only a call has slots.
	control := r.p.of(t, 2, 84532)
	list(`{"tx":"` + control + `","slots":{"84532":[` + slot(one) + `]}}`)
	r.rounds(t, 1, time.Minute)
	if _, ok := named(84532)[control]; ok || !r.done[control] {
		t.Errorf("a change of control: named %v, taken %v", ok, r.done[control])
	}

	// A payment that Accumulate has not executed yet, and a store that fails once: the slots are kept when they can be.
	late := r.p.add(t, 84532)
	r.fails[late] = errors.New("not there yet")
	list(`{"tx":"` + late + `","slots":{"84532":[` + slot(two) + `]}}`)
	r.rounds(t, 1, 2*time.Minute)
	delete(r.fails, late)
	s := &failsOnce{Store: r.m}
	r.Feed.Store = s
	if err := r.round(context.Background()); err == nil || !strings.Contains(err.Error(), "no names now") {
		t.Errorf("the store has failed, and nobody says so: %v", err)
	}
	if _, ok := named(84532)[late]; ok {
		t.Error("the store did not fail")
	}
	r.rounds(t, 1, time.Minute)
	if _, ok := named(84532)[late]; !ok {
		t.Error("the slots of a payment that came later are lost")
	}
}

type failsOnce struct {
	store.Store
	failed bool
}

func (s *failsOnce) NameSlots(ctx context.Context, k store.Key, until uint64, want map[common.Address][]common.Hash) error {
	if !s.failed {
		s.failed = true
		return errors.New("no names now")
	}
	return s.Store.NameSlots(ctx, k, until, want)
}

// T-278: what one list says wrongly another one may say rightly, now or later, and one chain that is wrong takes nothing from the others.
func TestTheSlotsOfSeveralLists(t *testing.T) {
	dir := t.TempDir()
	r := newRig(List{Name: "a", From: filepath.Join(dir, "a.json")}, List{Name: "b", From: filepath.Join(dir, "b.json")})
	r.Serves[421614] = true
	account, one, two := common.Address{19: 7}, common.Hash{31: 1}, common.Hash{31: 2}
	slot := func(s common.Hash) string { return `[{"account":"` + account.Hex() + `","slot":"` + s.Hex() + `"}]` }
	is := func(name, tx string, base, arb []common.Hash) {
		t.Helper()
		for chain, want := range map[uint64][]common.Hash{84532: base, 421614: arb} {
			all, err := r.m.NamedSlots(context.Background(), chain, 0)
			if err != nil {
				t.Fatal(err)
			}
			var got []common.Hash
			for _, x := range all {
				if x.TxHash == "0x"+tx {
					got = x.Want[account]
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, chain %d: %v, want %v", name, chain, got, want)
			}
		}
	}
	const wrong = `[{"account":"0x01","slot":"0x01"}]`
	for name, x := range map[string]struct {
		a, b, laterA string
		base, arb    []common.Hash
		first        bool // it is so after the first round
	}{
		"the first is wrong, the second right":    {`{"84532":` + wrong + `}`, `{"84532":` + slot(two) + `}`, "", []common.Hash{two}, nil, true},
		"the first has another form altogether":   {`7`, `{"84532":` + slot(two) + `}`, "", []common.Hash{two}, nil, true},
		"both are right, and the first counts":    {`{"84532":` + slot(one) + `}`, `{"84532":` + slot(two) + `}`, "", []common.Hash{one}, nil, true},
		"each has one chain right":                {`{"84532":` + slot(one) + `,"421614":[]}`, `{"84532":` + wrong + `,"421614":` + slot(two) + `}`, "", []common.Hash{one}, []common.Hash{two}, true},
		"an empty chain that nobody serves":       {`{"5":[],"84532":` + slot(one) + `}`, ``, "", []common.Hash{one}, nil, true},
		"it is mended later":                      {`{"84532":` + wrong + `}`, ``, `{"84532":` + slot(one) + `}`, []common.Hash{one}, nil, false},
		"a chain comes later, and the first word": {`{"84532":` + slot(one) + `}`, ``, `{"84532":` + slot(two) + `,"421614":` + slot(two) + `}`, []common.Hash{one}, []common.Hash{two}, false},
	} {
		tx := r.p.add(t, 84532, 421614)
		write := func(list, slots string) {
			t.Helper()
			entry := `{"tx":"` + tx + `"}`
			if slots != "" {
				entry = `{"tx":"` + tx + `","slots":` + slots + `}`
			}
			if err := os.WriteFile(filepath.Join(dir, list+".json"), []byte(`{"payments":[`+entry+`]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("a", x.a)
		write("b", x.b)
		r.rounds(t, 1, time.Minute)
		if !r.done[tx] {
			t.Fatalf("%s: the payment is held up", name)
		}
		if x.first {
			is(name, tx, x.base, x.arb)
		}
		if x.laterA != "" {
			write("a", x.laterA)
		}
		r.rounds(t, 2, time.Minute)
		is(name+", later", tx, x.base, x.arb)
	}
}

// reads counts how the legs are read.
type reads struct {
	store.Store
	all, some, legs int
}

func (s *reads) All(ctx context.Context) ([]store.Leg, error) { s.all++; return s.Store.All(ctx) }

func (s *reads) LegsOf(ctx context.Context, txs []string) ([]store.Leg, error) {
	out, err := s.Store.LegsOf(ctx, txs)
	s.some, s.legs = s.some+1, s.legs+len(out)
	return out, err
}

// A payment that waits for signatures has no leg, so nothing is read for its slots, and never the whole table. Once they are kept nothing is read either.
func TestTheSlotsCostFewReads(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	for range 5 {

		other := r.p.add(t, 84532)
		if err := os.WriteFile(file, []byte(`{"payments":[{"tx":"`+other+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		r.rounds(t, 1, time.Minute)
	}
	s := &reads{Store: r.m}
	r.Feed.Store = s
	tx := r.p.add(t, 84532)
	r.fails[tx] = accumulate.ErrPending
	// This is the very form of the gateway's answer (GET /internal/v1/kernel/payments, api-gateway cf7d413): entries without slots have no such field.
	if err := os.WriteFile(file, []byte(`{"payments":[{"tx":"`+r.p.add(t, 84532)+`"},{"tx":"`+tx+`","slots":{"84532":[{"account":"0x00000000000000000000000000000000000000Ab","slot":"0x`+strings.Repeat("0", 63)+`1"}]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.rounds(t, 20, time.Minute)
	if s.all != 0 || s.some != 0 {
		t.Errorf("it waits for signatures, and the legs are read %d times whole and %d times in part", s.all, s.some)
	}
	delete(r.fails, tx)
	r.rounds(t, 20, time.Minute)
	if named, err := r.m.NamedSlots(context.Background(), 84532, 0); err != nil || len(named) != 1 || named[0].TxHash != "0x"+tx || !reflect.DeepEqual(named[0].Want, map[common.Address][]common.Hash{{19: 0xab}: {{31: 1}}}) {
		t.Errorf("%+v %v", named, err)
	}
	if s.all != 0 || s.some != 1 || s.legs != 1 {
		t.Errorf("the legs are read %d times whole and %d times in part, %d legs", s.all, s.some, s.legs)
	}
}

// twoKernels gives each leg twice, as those of two kernels, and fails once to keep the slots of the second.
type twoKernels struct {
	store.Store
	failed bool
	named  map[string]bool
}

func (s *twoKernels) LegsOf(ctx context.Context, txs []string) ([]store.Leg, error) {
	out, err := s.Store.LegsOf(ctx, txs)
	for _, l := range out {
		l.Kernel = "0x" + strings.Repeat("22", 20)
		out = append(out, l)
	}
	return out, err
}

func (s *twoKernels) NameSlots(_ context.Context, k store.Key, _ uint64, _ map[common.Address][]common.Hash) error {
	if second := k.Kernel == "0x"+strings.Repeat("22", 20); second && !s.failed {
		s.failed = true
		return errors.New("no names now")
	}
	s.named[k.Kernel] = true
	return nil
}

// A payment has two legs on one chain, and the store fails at the second: the first does not count for both.
func TestTheSlotsOfTwoLegsOnOneChain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	s := &twoKernels{Store: r.m, named: map[string]bool{}}
	r.Feed.Store = s
	tx := r.p.add(t, 84532)
	if err := os.WriteFile(file, []byte(`{"payments":[{"tx":"`+tx+`","slots":{"84532":[{"account":"0x`+strings.Repeat("07", 20)+`","slot":"0x`+strings.Repeat("00", 32)+`"}]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_ = r.round(context.Background())
		r.now = r.now.Add(time.Minute)
	}
	if !s.failed || len(s.named) != 2 {
		t.Errorf("slots are kept for %v", s.named)
	}
}

// noLegOn cannot keep the legs of one chain for a while.
type noLegOn struct {
	store.Store
	chain uint64
}

func (s *noLegOn) AddLeg(ctx context.Context, l store.Leg) error {
	if l.ChainID == s.chain {
		return errors.New("no legs now")
	}
	return s.Store.AddLeg(ctx, l)
}

// One leg of a payment is kept later than the other: the slots of the first are kept at once, and those of the second when it is there.
func TestTheSlotsOfALegThatComesLater(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	r.Serves[421614] = true
	s := &noLegOn{r.m, 421614}
	r.Feed.Store = s
	tx := r.p.add(t, 84532, 421614)
	slots := `[{"account":"0x` + strings.Repeat("07", 20) + `","slot":"0x` + strings.Repeat("00", 32) + `"}]`
	if err := os.WriteFile(file, []byte(`{"payments":[{"tx":"`+tx+`","slots":{"84532":`+slots+`,"421614":`+slots+`}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range [][2]int{{1, 0}, {1, 0}, {1, 1}} {
		if i == 2 {
			s.chain = 0
		}
		for range 3 {
			_ = r.round(context.Background())
			r.now = r.now.Add(time.Minute)
		}
		for j, chain := range []uint64{84532, 421614} {
			if named, err := r.m.NamedSlots(context.Background(), chain, 0); err != nil || len(named) != want[j] {
				t.Errorf("%d, chain %d: %d legs have slots, want %d (%v)", i, chain, len(named), want[j], err)
			}
		}
	}
}
