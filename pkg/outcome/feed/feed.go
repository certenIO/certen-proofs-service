// Package feed puts payments that others name into the worker's store. A list says only which transactions to look at: what their legs are is read
// from Accumulate, so a wrong name costs a question and decides nothing. A payment that a list leaves out is named by another one, or raises an alarm.
package feed

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// List is a file or an http(s) address that answers {"payments": [{"tx": "64 hex digits"}]}; other fields are not read.
type List struct {
	Name string `json:"name"`
	From string `json:"from"`
	// Gateway stands in place of From: the list is the one of the config's gateway.
	Gateway bool `json:"gateway"`
	// Complete says that this list names every payment that Accumulate has executed. Then one that only another list names is a fault of this one, or of whoever made the payment pass it by.
	Complete bool `json:"complete"`
}

const (
	maxList  = 32 << 20
	perRound = 20               // transactions read from Accumulate in one round
	first    = time.Minute      // the wait after a transaction could not be read, doubled each time
	longest  = 6 * time.Hour    //
	signing  = 10 * time.Minute // the wait where it still needs signatures
	silent   = 15 * time.Minute // a list that does not answer for so long raises an alarm
	unread   = 24 * time.Hour   // so does a transaction that cannot be read
	missing  = 24 * time.Hour   // and one that a complete list does not name
)

// Feed is one feeder.
type Feed struct {
	Lists  []List
	Need   int             // how many operators' Accumulate nodes must give the same transaction
	Serves map[uint64]bool // the chains of the worker
	Store  store.Store
	// Gateway asks the gateway for its list. Only a list of it needs this.
	Gateway func(context.Context) (*http.Response, error)
	Read    func(ctx context.Context, txHash [32]byte) (accumulate.Record, int, error)
	Log     func(string, ...any)
	Now     func() time.Time

	done  map[string]bool // transactions whose legs are all in the store
	again map[string]*wait

	absent map[string]bool // whether a complete list leaves a payment out; nothing: not looked at since the start
}

type wait struct {
	until time.Time
	tried int
	// pending: Accumulate has it, and it waits for signatures. So it is no payment yet, and nothing is wrong.
	pending bool
}

// Check says what is wrong with the lists. gateway: the config has one.
func Check(lists []List, gateway bool) error {
	seen := map[string]bool{}
	for _, l := range lists {
		switch {
		case l.Name == "" || (l.From == "") != l.Gateway || seen[l.Name]:
			return errors.New("each list needs a name of its own, and where it is from: `from` or `gateway`, not both")
		case l.Gateway && !gateway:
			return fmt.Errorf("the list %s is of the gateway, and the config has none", l.Name)
		case l.Gateway && l.Complete:
			return fmt.Errorf("the list %s is of the gateway, which names only its own payments, and not those that have ended: it is not complete", l.Name)
		}
		seen[l.Name] = true
	}
	return nil
}

// Run feeds until ctx ends.
func (f *Feed) Run(ctx context.Context, every time.Duration) {
	for ctx.Err() == nil {
		if err := f.round(ctx); err != nil && ctx.Err() == nil {
			f.Log("the lists of payments: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// round reads the lists and takes in what is new. The error is of the store.
func (f *Feed) round(ctx context.Context) error {
	if f.done == nil {
		if err := f.remember(ctx); err != nil {
			return err
		}
	}
	named, answered := map[string][]string{}, map[string]bool{}
	var order []string
	for _, l := range f.Lists {
		txs, err := f.get(ctx, l)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if err := f.trouble(ctx, "the list "+l.Name, "no_answer", silent, err.Error()); err != nil {
				return err
			}
			continue
		}
		if err := f.Store.TroubleOver(ctx, "the list "+l.Name); err != nil {
			return err
		}
		answered[l.Name] = true
		for _, tx := range txs {
			if named[tx] == nil {
				order = append(order, tx)
			}
			if !slices.Contains(named[tx], l.Name) {
				named[tx] = append(named[tx], l.Name)
			}
		}
	}
	// New ones come first and then who has waited longest, so that many that cannot be read keep no other out.
	due := slices.DeleteFunc(slices.Clone(order), func(tx string) bool {
		w := f.again[tx]
		return f.done[tx] || w != nil && f.Now().Before(w.until)
	})
	slices.SortStableFunc(due, func(a, b string) int { return f.since(a).Compare(f.since(b)) })
	for _, tx := range due[:min(len(due), perRound)] {
		if err := f.take(ctx, tx); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	for _, tx := range order {
		w := f.again[tx]
		for _, l := range f.Lists {
			subject := "payment " + tx + " in the list " + l.Name
			if !l.Complete || !answered[l.Name] {
				continue
			}
			if slices.Contains(named[tx], l.Name) || w != nil && w.pending {
				if out, known := f.absent[subject]; out || !known { // the trouble may be from before the start
					f.absent[subject] = false
					if err := f.Store.TroubleOver(ctx, subject); err != nil {
						return err
					}
				}
				continue
			}
			f.absent[subject] = true
			if err := f.trouble(ctx, subject, "not_named", missing, "only named by "+strings.Join(named[tx], ", ")); err != nil {
				return err
			}
		}
	}
	for tx := range f.again { // a name that all lists have dropped
		if named[tx] == nil && len(answered) == len(f.Lists) {
			delete(f.again, tx)
			if err := f.Store.TroubleOver(ctx, "payment "+tx); err != nil {
				return err
			}
		}
	}
	return nil
}

// since is when a transaction could first be read again; the zero time for one that was never read.
func (f *Feed) since(tx string) time.Time {
	if w := f.again[tx]; w != nil {
		return w.until
	}
	return time.Time{}
}

// take reads one transaction and puts its legs into the store.
func (f *Feed) take(ctx context.Context, tx string) error {
	hash, _ := hex.DecodeString(tx)
	legs, elsewhere, err := f.legs(ctx, [32]byte(hash))
	if ctx.Err() != nil {
		return nil
	}
	for _, l := range elsewhere {
		f.Log("payment %s: leg %d on chain %d: %s: evidence by the Midnight writer, module mn", tx, l.Index, l.ChainID, ServedElsewhere)
	}
	for _, l := range legs {
		if err := f.Store.AddLeg(ctx, l); err != nil {
			return err
		}
	}
	if err != nil {
		w := f.again[tx]
		if w == nil {
			w = &wait{}
			f.again[tx] = w
		}
		if w.pending = errors.Is(err, accumulate.ErrPending); w.pending {
			w.until, w.tried = f.Now().Add(signing), 0
			return f.Store.TroubleOver(ctx, "payment "+tx)
		}
		w.until = f.Now().Add(min(first<<min(w.tried, 10), longest))
		w.tried++
		return f.trouble(ctx, "payment "+tx, "cannot_be_taken", unread, err.Error())
	}
	f.done[tx] = true
	delete(f.again, tx)
	f.Log("payment %s: %d legs taken", tx, len(legs))
	return f.Store.TroubleOver(ctx, "payment "+tx)
}

// legs are those of a transaction, read from Accumulate. With an error there may be some as well: a leg that nothing can be said of keeps no other out.
func (f *Feed) legs(ctx context.Context, hash [32]byte) (legs, elsewhere []store.Leg, err error) {
	defer func() {
		if x := recover(); x != nil { // anybody can write a transaction; none may end the program
			err = fmt.Errorf("its bytes are read wrongly by this program: %v", x)
		}
	}()
	record, operators, err := f.Read(ctx, hash)
	if err != nil {
		return nil, nil, err
	}
	if operators < f.Need {
		return nil, nil, fmt.Errorf("the Accumulate nodes of %d operators gave it, and the config wants %d", operators, f.Need)
	}
	in, err := accumulate.Open(record.Transaction)
	if err != nil {
		return nil, nil, err
	}
	return f.served(in, operators, record)
}

// ServedElsewhere is the state of a leg on a Midnight network that the config does not have: its evidence is the Midnight writer's, an entry
// certen-exec-result/1 with module mn (DESIGN_SPEC of the Midnight attestor, 9 W3 and 15.4), and this worker takes no leg of it, writes nothing of
// it and has no trouble with it. It is told once for each time the payment is read.
const ServedElsewhere = "served_elsewhere"

// midnight are the ids that CERTEN reserves for the Midnight networks: mainnet, Preview, Preprod and the local network (SDK packages/verify
// src/midnight-leg.ts MIDNIGHT_CHAIN_IDS, as the validators and the gateway name them).
var midnight = map[uint64]bool{6436000: true, 6436001: true, 6436002: true, 6436099: true}

// served are the legs of an intent that this worker takes, and those that are served elsewhere. An error names the legs that are neither.
func (f *Feed) served(in accumulate.Intent, operators int, record accumulate.Record) (out, elsewhere []store.Leg, err error) {
	for i, g := range in.Legs {
		if g.ChainID.IsUint64() && !f.Serves[g.ChainID.Uint64()] && midnight[g.ChainID.Uint64()] {
			elsewhere = append(elsewhere, store.Leg{Key: worker.Key(g, in.TxHash), Index: i, Operators: operators, Record: record})
			continue
		}
		if !g.ChainID.IsUint64() || !f.Serves[g.ChainID.Uint64()] {
			err = errors.Join(err, fmt.Errorf("its leg %d is on chain %s, which the config does not have", i, g.ChainID))
			continue
		}
		if g.NotAfter > status.MaxNumber {
			err = errors.Join(err, fmt.Errorf("the window of its leg %d ends at %d: no status of it can be told", i, g.NotAfter))
			continue
		}
		out = append(out, store.Leg{Key: worker.Key(g, in.TxHash), Index: i, Operators: operators, Record: record})
	}
	return out, elsewhere, err
}

// remember finds the transactions whose legs are all in the store, so that a start does not read every payment again.
func (f *Feed) remember(ctx context.Context) error {
	all, err := f.Store.All(ctx)
	if err != nil {
		return err
	}
	there, one := map[store.Key]bool{}, map[string]store.Leg{}
	for _, l := range all {
		there[l.Key] = l.Operators >= f.Need // else the config wanted fewer when it was taken
		one[strings.TrimPrefix(l.TxHash, "0x")] = l
	}
	f.done, f.again, f.absent = map[string]bool{}, map[string]*wait{}, map[string]bool{}
	for tx, l := range one {
		in, err := accumulate.Open(l.Record.Transaction)
		if err != nil {
			continue // it is read again
		}
		legs, _, err := f.served(in, l.Operators, l.Record)
		f.done[tx] = err == nil && !slices.ContainsFunc(legs, func(l store.Leg) bool { return !there[l.Key] })
	}
	return nil
}

func (f *Feed) trouble(ctx context.Context, subject, kind string, limit time.Duration, detail string) error {
	if raise, err := f.Store.Trouble(ctx, subject, kind, f.Now(), limit); err != nil {
		return err
	} else if raise {
		f.Log("ALARM %s: %s: %s", subject, kind, detail)
	}
	return nil
}

// get reads a list. One entry that is no transaction hash makes it no list: a list that is half understood would look like one that names less.
func (f *Feed) get(ctx context.Context, l List) ([]string, error) {
	var body io.ReadCloser
	if l.Gateway || strings.HasPrefix(l.From, "http://") || strings.HasPrefix(l.From, "https://") {
		ctx, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		ask := f.Gateway
		if !l.Gateway {
			q, err := http.NewRequestWithContext(ctx, http.MethodGet, l.From, nil)
			if err != nil {
				return nil, errors.New("its address cannot be used")
			}
			ask = func(context.Context) (*http.Response, error) { return http.DefaultClient.Do(q) }
		}
		a, err := ask(ctx)
		if err != nil {
			return nil, errors.New("no answer") // the error names the address, which may hold a key
		}
		if a.StatusCode != http.StatusOK {
			a.Body.Close()
			return nil, fmt.Errorf("HTTP %d", a.StatusCode)
		}
		body = a.Body
	} else {
		x, err := os.Open(l.From)
		if err != nil {
			return nil, err
		}
		body = x
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, maxList+1))
	if err != nil || len(raw) > maxList {
		return nil, errors.New("it ends early, or is too long")
	}
	var list struct {
		Payments *[]struct {
			Tx string `json:"tx"`
		} `json:"payments"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || list.Payments == nil {
		return nil, errors.New(`it is not {"payments": [...]}`)
	}
	var out []string
	for _, p := range *list.Payments {
		tx := strings.ToLower(strings.TrimPrefix(p.Tx, "0x"))
		if b, err := hex.DecodeString(tx); err != nil || len(b) != 32 {
			return nil, errors.New("one of its entries is no transaction hash")
		}
		out = append(out, tx)
	}
	return out, nil
}
