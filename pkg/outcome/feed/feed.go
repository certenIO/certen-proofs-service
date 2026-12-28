// Package feed puts payments that others name into the worker's store. A list says only which transactions to look at: what their legs are is read
// from Accumulate, so a wrong name costs a question and decides nothing. A payment that a list leaves out is named by another one, or raises an alarm.
package feed

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// List is a file or an http(s) address that answers {"payments": [{"tx": "64 hex digits"}]}; other fields are not read, but for one that may be there: "slots", the storage slots that
// the customer has named for the payment, by chain: {"84532": [{"account": "0x..", "slot": "0x.."}]} (T-278). They are proven while the payment's block is new, for later nobody can.
// The value that he expects does not belong there. A list without them, or one that names them wrongly, is a list all the same.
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
	keep     = 6 * time.Hour    // so long after a start no payment in trouble is forgotten
)

// Feed is one feeder.
type Feed struct {
	Lists  []List
	Need   int             // how many operators' Accumulate nodes must give the same transaction
	Serves map[uint64]bool // the chains of the worker
	// Elsewhere names the writer that serves a chain in place of this worker (Writers).
	Elsewhere map[uint64]string
	Store     store.Store
	// Gateway asks the gateway for its list. Only a list of it needs this.
	Gateway func(context.Context) (*http.Response, error)
	Read    func(ctx context.Context, txHash [32]byte) (accumulate.Record, int, error)
	Log     func(string, ...any)
	// Before are the legs that another writer served, as the report of the last run named them. Their payments are read again, named by a list or not.
	Before []store.Elsewhere
	Now    func() time.Time

	done  map[string]bool // transactions whose legs are all in the store
	slots map[string]*slots
	again map[string]*wait

	wrong map[string]bool // the lists that do not answer, and the payments that a complete list leaves out: what has a trouble in the store

	mu    sync.Mutex
	other map[string][]store.Elsewhere // by transaction, the legs that another writer serves; nil: the store has not been read yet
}

// slots is how far the named storage slots of a payment are.
type slots struct {
	kept map[uint64]bool // the chains for which they are in the store, or on which it has no leg that has any
	said string          // what was wrong with them, when it was told last
}

type wait struct {
	until time.Time
	tried int
	// pending: Accumulate has it, and it waits for signatures. So it is no payment yet, and nothing is wrong.
	pending bool
	// read: it is a payment, whatever the lists say now. alarmed: somebody was called for it. Either way it is asked about until it is taken.
	read, alarmed bool
	// kept: it was in trouble at a start, and the store does not say whether it had been read. Until then it is asked about.
	kept time.Time
}

func (w *wait) stays() bool { return w.read || w.alarmed }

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

// Other is a chain whose legs another writer of CERTEN serves, by the writer's name.
type Other struct {
	ChainID uint64 `json:"chainId"`
	By      string `json:"by"`
}

// MidnightWriter writes the outcome of every leg on a Midnight network: an entry certen-exec-result/1 with module mn, on the word of the attestors
// (DESIGN_SPEC of the Midnight attestor, 9 W3 and 15.4). Of a leg that was never handed to it the relayer tells the gateway how it ended.
const MidnightWriter = "midnight-attestor-writer"

// Writers are the other writers that there are, each with the chains that it can serve. Any other chain cannot be put into the config as served
// elsewhere: its payments would lose their alarm, and nobody would write their outcome. The four are the ids that CERTEN reserves for Midnight:
// mainnet, Preview, Preprod and the local network (SDK packages/verify src/midnight-leg.ts MIDNIGHT_CHAIN_IDS).
var Writers = map[string][]uint64{MidnightWriter: {6436000, 6436001, 6436002, 6436099}}

// CheckOthers says what is wrong with the chains that are served elsewhere. own are those of this worker.
func CheckOthers(others []Other, own []uint64) error {
	seen := map[uint64]bool{}
	for _, o := range others {
		ids, known := Writers[o.By]
		switch {
		case !known:
			return fmt.Errorf("servedElsewhere: chain %d is served by %q, and there is no such writer", o.ChainID, o.By)
		case !slices.Contains(ids, o.ChainID):
			return fmt.Errorf("servedElsewhere: %s does not serve a chain %d", o.By, o.ChainID)
		case slices.Contains(own, o.ChainID):
			return fmt.Errorf("servedElsewhere: chain %d stands in chains as well, and one fact has one writer", o.ChainID)
		case seen[o.ChainID]:
			return fmt.Errorf("servedElsewhere: chain %d stands there twice", o.ChainID)
		}
		seen[o.ChainID] = true
	}
	return nil
}

// Others are the legs that another writer serves, as far as the payments have been read. Until the store has been read they are those of Before, and nil
// when there are none. It may be called while the feed runs.
func (f *Feed) Others() []store.Elsewhere {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.other == nil {
		return f.Before
	}
	out := []store.Elsewhere{}
	for _, legs := range f.other {
		out = append(out, legs...)
	}
	slices.SortFunc(out, func(a, b store.Elsewhere) int { return cmp.Or(strings.Compare(a.Tx, b.Tx), a.Leg-b.Leg) })
	return out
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

// round reads the lists and takes in what is new. The error is of the store, the first one: a write that fails keeps no other payment waiting.
func (f *Feed) round(ctx context.Context) (bad error) {
	note := func(err error) {
		if bad == nil {
			bad = err
		}
	}
	if f.done == nil {
		if err := f.remember(ctx); err != nil {
			return err
		}
	}
	named, answered, slots := map[string][]string{}, map[string]bool{}, map[string][]json.RawMessage{}
	var order []string
	for _, l := range f.Lists {
		txs, err := f.get(ctx, l)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			f.wrong["the list "+l.Name] = true
			_, err = f.trouble(ctx, "the list "+l.Name, "no_answer", silent, err.Error())
			note(err)
			continue
		}
		note(f.over(ctx, "the list "+l.Name))
		answered[l.Name] = true
		for _, p := range txs {
			tx := p.Tx
			if len(p.Slots) > 0 && string(p.Slots) != "null" {
				slots[tx] = append(slots[tx], p.Slots)
			}
			if named[tx] == nil {
				order = append(order, tx)
			}
			if !slices.Contains(named[tx], l.Name) {
				named[tx] = append(named[tx], l.Name)
			}
		}
	}
	due := slices.Clone(order)
	for tx := range f.again { // what no list names, or no list that answers
		if named[tx] == nil {
			due = append(due, tx)
		}
	}
	slices.Sort(due[len(order):])
	// New ones come first and then who has waited longest, so that many that cannot be read keep no other out.
	due = slices.DeleteFunc(due, func(tx string) bool {
		w := f.again[tx]
		return f.done[tx] || w != nil && f.Now().Before(w.until)
	})
	slices.SortStableFunc(due, func(a, b string) int { return f.since(a).Compare(f.since(b)) })
	for _, tx := range due[:min(len(due), perRound)] {
		if err := f.take(ctx, tx); err != nil {
			note(err)
			if f.again[tx] == nil {
				f.again[tx] = &wait{}
			}
			f.again[tx].until = f.Now().Add(first) // it is no fault of the payment, so the wait does not grow
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	if len(slots) > 0 {
		note(f.name(ctx, slots))
	}
	for _, tx := range order {
		w := f.again[tx]
		for _, l := range f.Lists {
			subject := "payment " + tx + " in the list " + l.Name
			if !l.Complete || !answered[l.Name] {
				continue
			}
			if slices.Contains(named[tx], l.Name) || w != nil && w.pending {
				note(f.over(ctx, subject))
				continue
			}
			f.wrong[subject] = true
			_, err := f.trouble(ctx, subject, "not_named", missing, "only named by "+strings.Join(named[tx], ", "))
			note(err)
		}
	}
	// A name that all lists have dropped is forgotten when it was asked about, was never seen to be a payment, and nobody was called for it. Any other
	// one stays: a list that is shorter than it should be would else end an alarm that nobody has answered.
	for tx, w := range f.again {
		if named[tx] != nil || len(answered) < len(f.Lists) || w.stays() || f.Now().Before(w.kept) || w.tried == 0 && !w.pending {
			continue
		}
		if err := f.Store.TroubleOver(ctx, "payment "+tx); err != nil {
			note(err)
			continue
		}
		delete(f.again, tx)
	}
	return bad
}

// mostSlots is how many slots of one chain are taken: as many as the gateway lets a customer name, and as one question to this worker may hold (package serve).
const mostSlots = 16

// name keeps the slots that were named for payments whose legs are in the store. named are what the lists say of each, in the order of the lists. Whatever is wrong with them holds up no
// payment: then they are proven later, if a node still can. For each chain it is the first list that names them rightly which counts, in this round or in a later one.
func (f *Feed) name(ctx context.Context, named map[string][]json.RawMessage) (bad error) {
	if f.slots == nil {
		f.slots = map[string]*slots{}
	}
	due := map[string]map[uint64]map[common.Address][]common.Hash{}
	var txs []string
	for tx, lists := range named {
		s := f.slots[tx]
		if s == nil {
			s = &slots{kept: map[uint64]bool{}}
			f.slots[tx] = s
		}
		want := map[uint64]map[common.Address][]common.Hash{}
		var wrong error
		for _, raw := range lists {
			good, err := slotsOf(raw)
			wrong = errors.Join(wrong, err)
			for id, x := range good {
				if !s.kept[id] && want[id] == nil {
					want[id] = x
				}
			}
		}
		if wrong != nil && s.said != wrong.Error() {
			s.said = wrong.Error()
			f.Log("payment %s: storage slots that a list names are not taken: %v", tx, wrong)
		}
		// Before it is taken, or a part of it, it has no leg here: so a payment that waits for signatures costs no question to the store.
		if w := f.again[tx]; len(want) > 0 && (f.done[tx] || w != nil && w.read) {
			due[tx], txs = want, append(txs, "0x"+tx)
		}
	}
	if len(due) == 0 {
		return nil
	}
	legs, err := f.Store.LegsOf(ctx, txs)
	if err != nil {
		return err
	}
	failed, there := map[string]bool{}, map[string][]uint64{}
	for _, l := range legs {
		tx := strings.TrimPrefix(l.TxHash, "0x")
		want := due[tx][l.ChainID]
		if l.Kind != 1 || want == nil {
			continue
		}
		in, err := accumulate.Open(l.Record.Transaction)
		if err != nil || l.Index >= len(in.Legs) {
			continue // the round of its chain says so
		}
		if err := f.Store.NameSlots(ctx, l.Key, in.Legs[l.Index].NotAfter, want); err != nil {
			bad, failed[tx] = errors.Join(bad, err), true
			continue
		}
		there[tx] = append(there[tx], l.ChainID)
	}
	for tx, want := range due {
		if failed[tx] {
			continue // again in the next round, also for those that are kept: that changes nothing
		}
		for _, id := range there[tx] {
			f.slots[tx].kept[id] = true
		}
		for id := range want {
			if f.done[tx] {
				f.slots[tx].kept[id] = true // all its legs are there, and none is on this chain, or none that has slots
			}
		}
	}
	return bad
}

var anAccount, aSlot = regexp.MustCompile("^0x[0-9a-fA-F]{40}$"), regexp.MustCompile("^0x[0-9a-fA-F]{64}$")

// slotsOf reads what one list names. The error tells of the chains that are left out, and nothing is wrong with the others for that.
func slotsOf(raw json.RawMessage) (map[uint64]map[common.Address][]common.Hash, error) {
	var by map[string]json.RawMessage
	if err := json.Unmarshal(raw, &by); err != nil {
		return nil, errors.New("they have another form")
	}
	out := map[uint64]map[common.Address][]common.Hash{}
	var wrong error
	for _, chain := range slices.Sorted(maps.Keys(by)) {
		one, err := slotsOn(by[chain])
		id, bad := strconv.ParseUint(chain, 10, 63)
		if bad != nil {
			err = errors.New("it is no chain")
		}
		if err != nil {
			wrong = errors.Join(wrong, fmt.Errorf("on the chain %.20q: %w", chain, err))
			continue
		}
		out[id] = one
	}
	return out, wrong
}

func slotsOn(raw json.RawMessage) (map[common.Address][]common.Hash, error) {
	var list []struct{ Account, Slot string }
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("they have another form")
	}
	if len(list) == 0 || len(list) > mostSlots {
		return nil, fmt.Errorf("%d slots", len(list))
	}
	out := map[common.Address][]common.Hash{}
	for _, x := range list {
		if !anAccount.MatchString(x.Account) || !aSlot.MatchString(x.Slot) {
			return nil, errors.New("one of them is no account and slot")
		}
		a, s := common.HexToAddress(x.Account), common.HexToHash(x.Slot)
		if !slices.Contains(out[a], s) {
			out[a] = append(out[a], s)
		}
	}
	return out, nil
}

// over ends the trouble of a list, when it has one.
func (f *Feed) over(ctx context.Context, subject string) error {
	if !f.wrong[subject] {
		return nil
	}
	if err := f.Store.TroubleOver(ctx, subject); err != nil {
		return err
	}
	delete(f.wrong, subject)
	return nil
}

// since is when a transaction could first be read again; the zero time for one that was never read.
func (f *Feed) since(tx string) time.Time {
	if w := f.again[tx]; w != nil {
		return w.until
	}
	return time.Time{}
}

// take reads one transaction and puts its legs into the store. An alarm of a payment ends here and nowhere else.
func (f *Feed) take(ctx context.Context, tx string) error {
	hash, _ := hex.DecodeString(tx)
	legs, elsewhere, read, err := f.legs(ctx, [32]byte(hash))
	if ctx.Err() != nil {
		return nil
	}
	if read {
		f.mu.Lock()
		if delete(f.other, tx); len(elsewhere) > 0 {
			f.other[tx] = elsewhere
		}
		f.mu.Unlock()
	}
	for _, l := range elsewhere {
		f.Log("payment %s: leg %d on chain %d: %s by %s", l.Tx, l.Leg, l.ChainID, ServedElsewhere, l.By)
	}
	for _, l := range legs {
		if err := f.Store.AddLeg(ctx, l); err != nil {
			if f.again[tx] == nil {
				f.again[tx] = &wait{}
			}
			f.again[tx].read = true
			return err
		}
	}
	if err != nil {
		w := f.again[tx]
		if w == nil {
			w = &wait{}
			f.again[tx] = w
		}
		w.read = w.read || read
		if w.pending = errors.Is(err, accumulate.ErrPending); w.pending {
			w.until, w.tried = f.Now().Add(signing), 0
			if w.stays() { // it was executed before, or somebody waits for an answer: a node that is behind ends no alarm
				return nil
			}
			return f.Store.TroubleOver(ctx, "payment "+tx)
		}
		w.until = f.Now().Add(min(first<<min(w.tried, 10), longest))
		w.tried++
		raised, err := f.trouble(ctx, "payment "+tx, refused, unread, err.Error())
		w.alarmed = w.alarmed || raised
		return err
	}
	if err := f.Store.TroubleOver(ctx, "payment "+tx); err != nil {
		return err // it is taken again, or its trouble would stay until the next start
	}
	f.done[tx] = true
	delete(f.again, tx)
	f.Log("payment %s: %d legs taken", tx, len(legs))
	return nil
}

// legs are those of a transaction, read from Accumulate. read: enough operators gave it, and it is an intent. With an error there may be some as well: a leg that nothing can be said of keeps no other out.
func (f *Feed) legs(ctx context.Context, hash [32]byte) (legs []store.Leg, elsewhere []store.Elsewhere, read bool, err error) {
	defer func() {
		if x := recover(); x != nil { // anybody can write a transaction; none may end the program
			err = fmt.Errorf("its bytes are read wrongly by this program: %v", x)
		}
	}()
	record, operators, err := f.Read(ctx, hash)
	if err != nil {
		return nil, nil, false, err
	}
	if operators < f.Need {
		return nil, nil, false, fmt.Errorf("the Accumulate nodes of %d operators gave it, and the config wants %d", operators, f.Need)
	}
	in, err := accumulate.Open(record.Transaction)
	if err != nil {
		return nil, nil, false, err
	}
	legs, elsewhere, err = f.served(in, operators, record)
	return legs, elsewhere, true, err
}

// ServedElsewhere is the state of a leg on a chain that the config gives to another writer. This worker takes no leg of it, judges and writes nothing
// of it and has no trouble with it. It is told each time the payment is read, and stands in the report.
const ServedElsewhere = "served_elsewhere"

// refused is the trouble of a payment that cannot be read, or not taken whole.
const refused = "cannot_be_taken"

// served are the legs of an intent that this worker takes, and those that are served elsewhere. An error names the legs that are neither.
func (f *Feed) served(in accumulate.Intent, operators int, record accumulate.Record) (out []store.Leg, elsewhere []store.Elsewhere, err error) {
	for i, g := range in.Legs {
		if by := f.Elsewhere[g.ChainID.Uint64()]; by != "" && g.ChainID.IsUint64() && !f.Serves[g.ChainID.Uint64()] {
			elsewhere = append(elsewhere, store.Elsewhere{Tx: hex.EncodeToString(in.TxHash[:]), Leg: i, ChainID: g.ChainID.Uint64(), By: by})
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

// unfinished is the refusal of an intent by the config of now, or nil when each leg that it refuses has finished evidence: a chain that is taken out
// of the config needs nobody for what is over.
func (f *Feed) unfinished(ctx context.Context, in accumulate.Intent, legs []store.Leg, elsewhere []store.Elsewhere, refusal error) (error, error) {
	for i, g := range in.Legs {
		if slices.ContainsFunc(legs, func(l store.Leg) bool { return l.Index == i }) || slices.ContainsFunc(elsewhere, func(l store.Elsewhere) bool { return l.Leg == i }) {
			continue
		}
		if !g.ChainID.IsUint64() {
			return refusal, nil
		}
		s, err := f.Store.State(ctx, worker.Key(g, in.TxHash))
		if errors.Is(err, store.ErrAbsent) {
			return refusal, nil
		}
		if err != nil {
			return nil, err
		}
		switch s.Phase {
		case store.Built, store.Verified, "writing", "written":
		default:
			return refusal, nil
		}
	}
	return nil, nil
}

// remember finds the transactions whose legs are all in the store, so that a start does not read every payment again. A payment that is in
// trouble is read again all the same, named by a list or not, and so is one that the config of now refuses, and one of Before without a row. It writes
// nothing: a trouble ends when its payment is taken.
func (f *Feed) remember(ctx context.Context) (bad error) {
	all, err := f.Store.All(ctx)
	if err != nil {
		return err
	}
	there, one := map[store.Key]bool{}, map[string]store.Leg{}
	for _, l := range all {
		there[l.Key] = l.Operators >= f.Need // else the config wanted fewer when it was taken
		one[strings.TrimPrefix(l.TxHash, "0x")] = l
	}
	done, wrong, again, other := map[string]bool{}, map[string]bool{}, map[string]*wait{}, map[string][]store.Elsewhere{}
	for tx, l := range one {
		in, err := accumulate.Open(l.Record.Transaction)
		if err != nil {
			again[tx] = &wait{read: true}
			continue
		}
		legs, elsewhere, err := f.served(in, l.Operators, l.Record)
		if len(elsewhere) > 0 {
			other[tx] = elsewhere
		}
		if err != nil {
			if err, bad = f.unfinished(ctx, in, legs, elsewhere, err); bad != nil {
				return bad
			}
		}
		// A row says that it is a payment. So one with a leg that has none, or that the config refuses, is asked about until it is taken.
		if done[tx] = err == nil && !slices.ContainsFunc(legs, func(l store.Leg) bool { return !there[l.Key] }); !done[tx] {
			again[tx] = &wait{read: true}
		}
	}
	for _, e := range f.Before {
		if _, row := one[e.Tx]; !row {
			other[e.Tx], again[e.Tx] = append(other[e.Tx], e), &wait{read: true}
		}
	}
	troubles, err := f.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	for _, x := range troubles {
		if x.Kind != refused { // of a list, or of the worker, whose subjects are none of these
			wrong[x.Subject] = true
			continue
		}
		tx := strings.TrimPrefix(x.Subject, "payment ")
		if again[tx] == nil {
			again[tx] = &wait{read: done[tx], kept: f.Now().Add(keep)}
		}
		again[tx].alarmed, done[tx] = x.Raised, false
	}
	f.done, f.again, f.wrong = done, again, wrong
	f.mu.Lock()
	f.other = other
	f.mu.Unlock()
	return nil
}

func (f *Feed) trouble(ctx context.Context, subject, kind string, limit time.Duration, detail string) (raised bool, err error) {
	if raised, err = f.Store.Trouble(ctx, subject, kind, f.Now(), limit); raised && err == nil {
		f.Log("ALARM %s: %s: %s", subject, kind, detail)
	}
	return raised, err
}

// payment is an entry of a list.
type payment struct {
	Tx    string          `json:"tx"`
	Slots json.RawMessage `json:"slots"`
}

// get reads a list. One entry that is no transaction hash makes it no list: a list that is half understood would look like one that names less.
func (f *Feed) get(ctx context.Context, l List) ([]payment, error) {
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
		Payments *[]payment `json:"payments"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || list.Payments == nil {
		return nil, errors.New(`it is not {"payments": [...]}`)
	}
	var out []payment
	for _, p := range *list.Payments {
		tx := strings.ToLower(strings.TrimPrefix(p.Tx, "0x"))
		if b, err := hex.DecodeString(tx); err != nil || len(b) != 32 {
			return nil, errors.New("one of its entries is no transaction hash")
		}
		out = append(out, payment{tx, p.Slots})
	}
	return out, nil
}
