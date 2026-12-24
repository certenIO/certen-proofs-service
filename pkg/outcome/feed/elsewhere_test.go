package feed

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// The shapes of the three live payments with a Midnight leg (1757eece; de5843c2 and 5795fb27), each beside one that is like it but for the chain.
// A Midnight leg makes no row, no alarm and no second question, whatever became of the leg before it: that is for the worker, who gets it as ever.
func TestPaymentsWithAMidnightLeg(t *testing.T) {
	const night, near = 6436001, 6436003
	for name, x := range map[string]struct {
		chains []int64
		own    []int  // the legs that are taken
		other  []int  // those named as served elsewhere
		alarm  string // of the leg that nobody serves
	}{
		"Midnight only":                       {[]int64{night}, nil, []int{0}, ""},
		"EVM, then Midnight":                  {[]int64{84532, night}, []int{0}, []int{1}, ""},
		"Midnight, then EVM":                  {[]int64{night, 84532}, []int{1}, []int{0}, ""},
		"nearly Midnight only":                {[]int64{near}, nil, nil, "its leg 0 is on chain 6436003, which the config does not have"},
		"EVM, then nearly Midnight":           {[]int64{84532, near}, []int{0}, nil, "its leg 1 is on chain 6436003, which the config does not have"},
		"EVM, Midnight, and one of nobody":    {[]int64{84532, night, 1}, []int{0}, []int{1}, "its leg 2 is on chain 1, which the config does not have"},
		"Midnight, beside an EVM of nobody's": {[]int64{night, 421614}, nil, []int{0}, "its leg 1 is on chain 421614, which the config does not have"},
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "l.json")
			r := newRig(List{Name: "file", From: file})
			tx := r.p.add(t, x.chains...)
			write(t, file, tx)
			r.rounds(t, 40, time.Hour)
			all, err := r.m.All(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var own []int
			for _, l := range all {
				if l.ChainID != 84532 || l.TxHash != "0x"+tx {
					t.Errorf("a row of another leg: %+v", l.Key)
				}
				own = append(own, l.Index)
			}
			other := []store.Elsewhere{}
			for _, i := range x.other {
				other = append(other, store.Elsewhere{Tx: tx, Leg: i, ChainID: night, By: MidnightWriter})
			}
			if !slices.Equal(own, x.own) || !reflect.DeepEqual(r.Others(), other) {
				t.Errorf("taken %v, elsewhere %+v", own, r.Others())
			}
			alarms, err := r.m.Alarms(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if x.alarm == "" {
				if len(alarms) != 0 || r.said("ALARM") != 0 || r.asked[tx] != 1 {
					t.Errorf("asked %d times, %v\n%v", r.asked[tx], alarms, r.log)
				}
			} else if len(alarms) != 1 || alarms[0].Subject != "payment "+tx || r.said("ALARM payment "+tx+": cannot_be_taken: "+x.alarm) == 0 {
				t.Errorf("%v\n%v", alarms, r.log)
			}
			// After a start the report has the same again.
			r.Feed = r.feed(r.Lists...)
			if r.Others() != nil {
				t.Error("known before the store is read")
			}
			if r.rounds(t, 1, time.Hour); !reflect.DeepEqual(r.Others(), other) {
				t.Errorf("after a start: %+v", r.Others())
			}
		})
	}
}

// A payment was refused, and somebody called, because the config had no word of Midnight. With the word in it, and nothing done by hand, the next
// start takes it and the alarm is over: where the EVM leg had been taken already, where there is none, and where no list names the payment any more. Until
// then a start ends no alarm, whatever the lists name.
func TestRefusedEarlier(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	served := r.elsewhere
	r.Elsewhere, r.elsewhere = nil, nil
	only, both, ended, nobody := r.p.add(t, 6436001), r.p.add(t, 84532, 6436001), r.p.add(t, 6436001), r.p.add(t, 84532, 1)
	write(t, file, only, both, ended, nobody)
	alarmed := func() (out []string) {
		t.Helper()
		alarms, err := r.m.Alarms(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range alarms {
			out = append(out, strings.TrimPrefix(a.Subject, "payment "))
		}
		slices.Sort(out)
		return out
	}
	r.rounds(t, 30, time.Hour)
	want := []string{only, both, ended, nobody}
	if slices.Sort(want); !slices.Equal(alarmed(), want) || r.legs(t) != 2 {
		t.Fatalf("%d legs, %v", r.legs(t), alarmed())
	}
	write(t, file, only, both, nobody)
	r.Feed = r.feed(r.Lists...) // a start with the old config changes nothing
	r.rounds(t, 1, time.Minute)
	if !slices.Equal(alarmed(), want) {
		t.Fatalf("the old config: %v", alarmed())
	}
	r.elsewhere = served
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 1, time.Minute)
	if got := alarmed(); !slices.Equal(got, []string{nobody}) || r.legs(t) != 2 || !r.done[only] || !r.done[both] || r.done[nobody] || !r.done[ended] || len(r.Others()) != 3 {
		t.Fatalf("%d legs, %v, elsewhere %v", r.legs(t), got, r.Others())
	}
}

// killed is a store that is gone at its nth write, before the write or after it.
type killed struct {
	store.Store
	left  int
	after bool
}

var errKilled = errors.New("killed")

func (k *killed) write(do func() error) error {
	if k.left--; k.left > 0 {
		return do()
	}
	if k.left == 0 && k.after {
		_ = do()
	}
	return errKilled
}

func (k *killed) AddLeg(c context.Context, l store.Leg) error {
	return k.write(func() error { return k.Store.AddLeg(c, l) })
}

func (k *killed) TroubleOver(c context.Context, s string, but ...string) error {
	return k.write(func() error { return k.Store.TroubleOver(c, s, but...) })
}

func (k *killed) Trouble(c context.Context, s, kind string, now time.Time, d time.Duration) (raise bool, err error) {
	err = k.write(func() (err error) { raise, err = k.Store.Trouble(c, s, kind, now, d); return err })
	return raise, err
}

// The feed is killed at each of its writes in turn, with alarms of the old config in the store, and started again, or the store alone is away for that
// moment and the same feed goes on. Each EVM leg is there once and as
// it was read, each Midnight leg is named once, and only the payment that nobody serves is in trouble.
func TestKilledAtAnyWrite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	for _, x := range []struct{ after, goesOn bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		for n := 1; ; n++ {
			r := newRig(List{Name: "file", From: file})
			served := r.elsewhere
			r.Elsewhere, r.elsewhere = nil, nil
			txs := []string{r.p.add(t, 6436001), r.p.add(t, 84532, 6436001), r.p.add(t, 6436001, 84532), r.p.add(t, 84532, 1)}
			write(t, file, txs[:2]...)
			r.rounds(t, 30, time.Hour)
			write(t, file, txs...)
			r.elsewhere = served
			r.Feed = r.feed(r.Lists...)
			k := &killed{r.m, n, x.after}
			r.Feed.Store = k
			err := r.round(context.Background())
			if k.left > 0 {
				if err != nil || n != 8 { // seven writes: three legs, and what each payment ends or begins
					t.Fatalf("%d writes, %v", n-1, err)
				}
				break
			}
			if !errors.Is(err, errKilled) {
				t.Fatalf("killed at write %d: %v", n, err)
			}
			if r.Feed.Store = r.m; !x.goesOn {
				r.Feed = r.feed(r.Lists...)
			}
			r.rounds(t, 2, time.Minute)
			all, err := r.m.All(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]int{}
			for _, l := range all {
				got[fmt.Sprint(l.TxHash[2:], " ", l.Index, " ", l.ChainID)]++
				if !reflect.DeepEqual(l.Record, r.p[l.TxHash[2:]]) || l.Operators != 2 {
					t.Errorf("killed at write %d: %+v", n, l)
				}
			}
			alarms, err := r.m.Alarms(context.Background())
			if err != nil || !reflect.DeepEqual(got, map[string]int{txs[1] + " 0 84532": 1, txs[2] + " 1 84532": 1, txs[3] + " 0 84532": 1}) || len(r.Others()) != 3 || len(alarms) != 0 {
				t.Fatalf("killed at write %d: %v, elsewhere %v, alarms %v, %v", n, got, r.Others(), alarms, err)
			}
			if r.rounds(t, 30, time.Hour); r.said("ALARM payment "+txs[3]) == 0 {
				t.Fatalf("killed at write %d: nobody hears of the chain that nobody serves", n)
			}
		}
	}
}

// The list of chains served elsewhere is wrong in every way that would hide a payment, and right in one.
func TestCheckOthers(t *testing.T) {
	night := Other{6436001, MidnightWriter}
	for name, x := range map[string]struct {
		others []Other
		own    []uint64
		want   string
	}{
		"nothing":              {nil, []uint64{84532}, ""},
		"Midnight":             {[]Other{night, {6436099, MidnightWriter}}, []uint64{84532}, ""},
		"no writer":            {[]Other{{ChainID: 6436001}}, nil, "no such writer"},
		"an unknown writer":    {[]Other{{6436001, "midnight-attestor-Writer"}}, nil, "no such writer"},
		"no chain":             {[]Other{{By: MidnightWriter}}, nil, "does not serve a chain 0"},
		"a chain beside it":    {[]Other{{6436003, MidnightWriter}}, nil, "does not serve a chain 6436003"},
		"an EVM chain":         {[]Other{{421614, MidnightWriter}}, nil, "does not serve a chain 421614"},
		"one of this worker":   {[]Other{night}, []uint64{84532, 6436001}, "stands in chains as well"},
		"the same chain twice": {[]Other{night, night}, nil, "twice"},
	} {
		if err := CheckOthers(x.others, x.own); (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The feed gives the worker the EVM leg of a mixed payment under its own place in the transaction, which is the place that its entry names.
func TestTheLegKeepsItsPlace(t *testing.T) {
	r := newRig()
	tx := r.p.add(t, 6436001, 84532)
	in, err := accumulate.Open(r.p[tx].Transaction)
	if err != nil {
		t.Fatal(err)
	}
	legs, _, err := r.served(in, 2, r.p[tx])
	if err != nil || len(legs) != 1 || legs[0].Index != 1 || legs[0].Key != worker.Key(in.Legs[1], in.TxHash) || in.Legs[1].ChainID.Cmp(big.NewInt(84532)) != 0 {
		t.Fatalf("%+v, %v", legs, err)
	}
}
