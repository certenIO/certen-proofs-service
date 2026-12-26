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
