package served

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// patience: a node gets no more than this for all of one reading.
const patience = 2 * time.Minute

// Config is `servedList` of the config.
type Config struct {
	Account string `json:"account"`
	File    string `json:"file"` // what was read is kept there, so that it stays in force while Accumulate is silent, also after a start
	// Accepted are payments that a person has looked at: they are written down although no version of the list has their verifier. Such a payment comes about when the
	// gateway and the relayer kept an old version for more than an hour, since their nodes were silent or did not agree.
	Accepted []Accepted `json:"accepted"`
}

// Accepted is one payment from one kernel account, and why it is right. One transaction can pay from two kernel accounts on one chain, so the account is named too.
// The worker reads its config when it starts.
type Accepted struct {
	ChainID uint64 `json:"chainId"`
	Kernel  string `json:"kernel"` // the address of the kernel account on that chain
	TxHash  string `json:"txHash"` // of the transaction on Accumulate, not of the one on the chain
	Why     string `json:"why"`
}

// Accepts gives the reason of a person who let this payment through.
func (c Config) Accepts(chainID uint64, kernel, txHash string) (why string, ok bool) {
	for _, x := range c.Accepted {
		if x.ChainID == chainID && strings.EqualFold(x.Kernel, kernel) && x.TxHash == strings.TrimPrefix(strings.ToLower(txHash), "0x") {
			return x.Why, true
		}
	}
	return "", false
}

// Check refuses a config that names no list.
func (c Config) Check() error {
	if !Account(c.Account) || c.File == "" {
		return errors.New("servedList wants an account, acc://.. in small letters, and a file in which what was read is kept")
	}
	for _, x := range c.Accepted {
		k, err := hex.DecodeString(strings.TrimPrefix(x.Kernel, "0x"))
		if err != nil || len(k) != 20 || !strings.HasPrefix(x.Kernel, "0x") {
			return errors.New("servedList.accepted wants of each payment the kernel account, 0x and 40 hex digits")
		}
		if h, err := hex.DecodeString(x.TxHash); err != nil || len(h) != 32 || x.TxHash != strings.ToLower(x.TxHash) || x.ChainID == 0 || strings.TrimSpace(x.Why) == "" {
			return errors.New("servedList.accepted wants of each payment chainId, kernel, txHash (of the transaction on Accumulate) in 64 small hex digits, and why it is right")
		}
	}
	return nil
}

// Void is an entry that changes nothing.
type Void struct {
	Tx   string `json:"tx"`
	Why  string `json:"why"`
	Seen int64  `json:"seen"`
}

type state struct {
	Account  string `json:"account"`
	Next     uint64 `json:"next"`
	Versions List   `json:"versions"`
	Void     []Void `json:"void"`
}

// Reader keeps the list while the worker runs. What it cannot read changes nothing: the versions read before stay.
type Reader struct {
	Config
	Nodes []accumulate.Node
	Need  int // so many operators must show the same entry, and the same time of its block
	Log   func(string, ...any)

	mu   sync.Mutex
	is   state
	fail error // of the last reading
}

// New reads what was kept, and nothing else.
func New(c Config, nodes []accumulate.Node, need int, log func(string, ...any)) *Reader {
	r := &Reader{Config: c, Nodes: nodes, Need: need, Log: log, is: state{Account: c.Account}}
	raw, err := os.ReadFile(c.File)
	if errors.Is(err, os.ErrNotExist) {
		return r
	}
	var old state
	if err == nil {
		err = json.Unmarshal(raw, &old)
	}
	if err == nil && (old.Account != c.Account || old.Next < uint64(len(old.Versions)+len(old.Void))) {
		err = errors.New("it is of another account or shape")
	}
	var versions List
	for _, v := range old.Versions {
		if err == nil {
			versions, err = versions.Add(c.Account, []byte(v.Raw), v.At, v.Tx)
			if err == nil && (versions[len(versions)-1].SHA256 != v.SHA256 || versions[len(versions)-1].Begins != v.Begins) {
				err = errors.New("a version in it is not what it was")
			}
		}
	}
	if err != nil {
		log("ERROR the kept served list %s cannot be used and is read anew from Accumulate: %v", c.File, err)
		return r
	}
	old.Versions = versions
	r.is = old
	return r
}

// List is what was read so far, Voids the entries that change nothing, and the error why the last reading brought nothing.
func (r *Reader) List() (List, []Void, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.is.Versions, r.is.Void, r.fail
}

// Look reads what is new.
func (r *Reader) Look(ctx context.Context) {
	ctx, stop := context.WithTimeout(ctx, patience)
	defer stop()
	is, err := r.read(ctx, r.is)
	if is.Next != r.is.Next { // also when a later entry could not be read
		err = errors.Join(err, r.keep(is))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.is, r.fail = is, err
}

func (r *Reader) read(ctx context.Context, is state) (state, error) {
	type shown struct {
		node accumulate.Node
		list []accumulate.Written
	}
	var all []shown
	var errs []error
	for _, n := range r.Nodes {
		list, err := n.Shown(ctx, r.Account, is.Next)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			continue
		}
		all = append(all, shown{n, list})
	}
	answered := map[string]bool{}
	for _, x := range all {
		answered[x.node.Operator] = true
	}
	if len(answered) < r.Need {
		return is, errors.Join(append(errs, fmt.Errorf("the nodes of %d operators answered, and %d are wanted", len(answered), r.Need))...)
	}
	for i := 0; ; i++ {
		by, more := map[[32]byte][]shown{}, false
		for _, x := range all {
			if i < len(x.list) {
				by[x.list[i].Hash], more = append(by[x.list[i].Hash], x), true
			}
		}
		if !more {
			return is, nil
		}
		of := func(x shown) string { return x.node.Operator }
		hash, them, found := agreed(by, r.Need, of)
		if found == 0 {
			return is, fmt.Errorf("fewer than %d operators show the same entry %d", r.Need, is.Next)
		}
		if found > 1 {
			return is, fmt.Errorf("the operators show %d different entries %d, and each from as many operators as are wanted", found, is.Next)
		}
		entry := them[0].list[i]
		for _, x := range them { // what one node says that it cannot be opened, another may open: its hash then shows that it is right
			if x.list[i].Unread == "" {
				entry = x.list[i]
				break
			}
		}
		if entry.Entry && entry.Unread != "" {
			tx := hex.EncodeToString(hash[:])
			is.Void = append(is.Void[:len(is.Void):len(is.Void)], Void{tx, entry.Unread, time.Now().Unix()})
			r.Log("ALERT the served list: the entry %s changes nothing: %s", tx, entry.Unread)
		} else if entry.Data != nil {
			if !strings.EqualFold(entry.Principal, r.Account) {
				return is, fmt.Errorf("entry %d is of another account", is.Next)
			}
			var raw []byte
			if len(entry.Data) == 1 {
				raw = entry.Data[0]
			}
			tx := hex.EncodeToString(hash[:])
			if _, err := is.Versions.Add(r.Account, raw, 0, tx); err != nil {
				is.Void = append(is.Void[:len(is.Void):len(is.Void)], Void{tx, err.Error(), time.Now().Unix()})
				r.Log("ALERT the served list: the entry %s changes nothing: %v", tx, err)
			} else {
				times := map[int64][]shown{}
				for _, x := range them {
					at, err := x.node.Executed(ctx, r.Account, hash)
					if err != nil {
						errs = append(errs, fmt.Errorf("%s: %w", x.node.Operator, err))
						continue
					}
					times[at.Unix()] = append(times[at.Unix()], x)
				}
				at, _, found := agreed(times, r.Need, of)
				if found == 0 {
					return is, errors.Join(append(errs, fmt.Errorf("fewer than %d operators give the same time for entry %s", r.Need, tx))...)
				}
				if found > 1 {
					return is, errors.Join(append(errs, fmt.Errorf("the operators give %d different times for entry %s, and each from as many operators as are wanted", found, tx))...)
				}
				if is.Versions, err = is.Versions.Add(r.Account, raw, uint64(at), tx); err != nil {
					return is, err
				}
				v := is.Versions[len(is.Versions)-1]
				r.Log("the served list: version %d is on Accumulate (%s), in force from %s", v.Number, tx, time.Unix(int64(v.Begins), 0).UTC().Format(time.RFC3339))
			}
		}
		is.Next++
	}
}

// agreed gives what so many operators say, and of how many answers that holds: more than one is no answer.
func agreed[K comparable, T any](by map[K][]T, need int, of func(T) string) (k K, them []T, found int) {
	for x, xs := range by {
		if operators(xs, of) >= need {
			k, them, found = x, xs, found+1
		}
	}
	return k, them, found
}

// operators counts whose nodes these are: two nodes of one party are one.
func operators[T any](all []T, of func(T) string) int {
	seen := map[string]bool{}
	for _, x := range all {
		seen[of(x)] = true
	}
	return len(seen)
}

func (r *Reader) keep(is state) error {
	raw, err := json.MarshalIndent(is, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.File), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(r.File), filepath.Base(r.File)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // it is gone when all went well
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), r.File)
}
