package accwrite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Config is the writer's part of the worker's config. Without it nothing is written.
type Config struct {
	Account string `json:"account"` // the data account of the entries
	Page    string `json:"page"`    // the key page that signs, in the book that is the account's one authority
	KeyFile string `json:"keyFile"` // the seed of the key, 64 hex digits, readable by its owner only
	// FormerKeys are hashes of keys that the writer had before, OtherKeys those of all other keys that stand in the book. A key in the book that is in
	// neither list ends the start: somebody could write, and nobody here knows him.
	FormerKeys []string `json:"formerKeys"`
	OtherKeys  []string `json:"otherKeys"`
	// Pinned are transactions of the account whose header has 64 bytes, at which a person has looked: see accumulate.Node.Main.
	Pinned []string `json:"pinned"`
	// Chains are those whose legs get an entry. Every other chain is closed.
	Chains []uint64 `json:"chains"`
	// OneOperatorNetwork is the name of a test network that one operator runs, as its nodes say it (node-info: Kermit calls itself "DevNet"). There two
	// nodes of that operator do for what elsewhere needs two operators; and one does when the config names one only, for Kermit shows no second one to
	// the public. A config with two nodes needs both. "": nowhere. It is never taken for the main network.
	OneOperatorNetwork string `json:"oneOperatorNetwork"`
	// Corrections allows entries of the format certen-exec-correction/1, which say that another outcome of a written leg holds now. Entries are for ever, and
	// readers must know the format, so it is the owner who switches it on. Missing: off. Then the alarm corrected_outcome calls a person all the same, and the
	// store and the gateway know the outcome that holds.
	Corrections bool `json:"corrections"`
}

// check looks at the form only.
func (c Config) check() error {
	i := strings.LastIndex(c.Page, "/")
	if !strings.HasPrefix(c.Account, "acc://") || !strings.HasPrefix(c.Page, "acc://") || i <= len("acc://") || c.KeyFile == "" {
		return errors.New("the writer needs an account, a key page (both acc://...) and a key file")
	}
	for _, h := range slices.Concat(c.FormerKeys, c.OtherKeys, c.Pinned) {
		if b, err := hex.DecodeString(h); err != nil || len(b) != 32 || h != strings.ToLower(h) {
			return errors.New("the writer: a key or a transaction that is not named by 64 small hex digits")
		}
	}
	if strings.Contains(strings.ToLower(c.OneOperatorNetwork), "main") {
		return errors.New("the writer: oneOperatorNetwork is for test networks, and never for the main network")
	}
	for i, x := range c.Chains {
		if x == 0 || slices.Contains(c.Chains[:i], x) {
			return errors.New("the writer: a chain that stands twice, or is 0")
		}
	}
	return nil
}

func (c Config) book() string { return c.Page[:strings.LastIndex(c.Page, "/")] }

// loadKey reads the seed. On Windows the mode bits say nothing, and are not looked at: the service runs on Linux.
func loadKey(path string) (ed25519.PrivateKey, error) {
	i, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("the writer's key file cannot be read")
	}
	if err := private(i.Mode()); err != nil && runtime.GOOS != "windows" {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("the writer's key file cannot be read")
	}
	seed, err := hex.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the writer's key file does not hold a seed of 64 hex digits") // nothing of its content is said
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func private(m fs.FileMode) error {
	if !m.IsRegular() || m.Perm()&0o077 != 0 {
		return errors.New("the writer's key file must be a file that only its owner can read")
	}
	return nil
}

// page is what the nodes agree on about the key page.
type page struct {
	version, last uint64 // last: when the key was used the last time
	credits       uint64 // the smaller balance, in hundredths
}

// rules looks at the account's authority, its book and the key page, on every node. An error of errRules is about the account; another one means that
// it cannot be known now.
var errRules = errors.New("the account is not the writer's alone")

func (w *Writer) rules(ctx context.Context) (p page, err error) {
	if err := w.oneOperator(ctx); err != nil {
		return page{}, err
	}
	seen, answers := map[string]bool{}, 0
	var errs []error
	for i, n := range w.Nodes {
		x, err := w.rulesOn(ctx, n)
		if errors.Is(err, errRules) {
			return page{}, fmt.Errorf("%s: %w", n.Operator, err)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			continue
		}
		if answers++; answers == 1 {
			p = x
		}
		if x.version != p.version {
			return page{}, errors.New("the nodes show two versions of the key page")
		}
		p.last, p.credits = max(p.last, x.last), min(p.credits, x.credits)
		seen[w.witness(i)] = true
	}
	if len(seen) < w.need() {
		return page{}, errors.Join(append(errs, fmt.Errorf("the nodes of two %s must say who may write to the account", w.witnesses()))...)
	}
	return p, nil
}

// need is how many witnesses must say the same.
func (w *Writer) need() int {
	if w.OneOperatorNetwork != "" && len(w.Nodes) == 1 {
		return 1
	}
	return 2
}

// witness is who speaks through a node: its operator, or on a network of one operator the node itself.
func (w *Writer) witness(i int) string {
	if w.OneOperatorNetwork != "" {
		return fmt.Sprint(i)
	}
	return w.Nodes[i].Operator
}

func (w *Writer) witnesses() string {
	if w.OneOperatorNetwork != "" {
		return "machines"
	}
	return "operators"
}

// oneOperator holds the setting against what the nodes say: every one that answers is of just that network, enough answer, and no two are the same.
func (w *Writer) oneOperator(ctx context.Context) error {
	if w.OneOperatorNetwork == "" {
		return nil
	}
	var errs []error
	peers := map[string]bool{}
	for _, n := range w.Nodes {
		i, err := n.Info(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			continue
		}
		if i.Network != w.OneOperatorNetwork {
			return fmt.Errorf("%w: a node of %s is of the network %.40q, and oneOperatorNetwork is %q", errRules, n.Operator, i.Network, w.OneOperatorNetwork)
		}
		if i.Peer == "" || peers[i.Peer] {
			return fmt.Errorf("%w: two addresses lead to one node, or a node does not say which it is", errRules)
		}
		peers[i.Peer] = true
	}
	if len(peers) < w.need() {
		return errors.Join(append(errs, fmt.Errorf("nodes of the network's operator that must answer: %d", w.need()))...)
	}
	return nil
}

// given is whether two witnesses have given the leg. On a network of one operator the store cannot say so, for it counts operators: there every node is
// asked for the transaction again, and enough of them must give just what the store has. against is why they have not given it, and empty when they have. A node that does
// not answer has said nothing against the leg: when it depends on such a one that is an error, and it is the nodes' trouble and not the leg's (unread). A node that says
// it has no such transaction has answered.
func (w *Writer) given(ctx context.Context, l store.Leg) (against string, err error) {
	if l.Operators >= 2 || w.OneOperatorNetwork == "" {
		if l.Operators < 2 {
			return "the nodes of two operators have not given it", nil
		}
		return "", nil
	}
	hash, err := hex.DecodeString(strings.TrimPrefix(l.TxHash, "0x"))
	if err != nil || len(hash) != 32 {
		return "its hash is none", nil
	}
	same, silent, no := 0, []error{}, []error{}
	for _, n := range w.Nodes {
		r, err := w.Read(ctx, n, [32]byte(hash))
		if err != nil {
			if accumulate.Said(err) {
				no = append(no, fmt.Errorf("a node of %s says: %w", n.Operator, err))
			} else {
				silent = append(silent, fmt.Errorf("%s: %w", n.Operator, err))
			}
			continue
		}
		if !bytes.Equal(r.Transaction, l.Record.Transaction) || r.Block != l.Record.Block || r.Time != l.Record.Time {
			return "a node of " + n.Operator + " gives it with other facts", nil
		}
		same++
	}
	switch {
	case same >= w.need():
		return "", nil
	case same+len(silent) >= w.need(): // the silent ones may have it
		return "", errors.Join(append(silent, no...)...)
	}
	return errors.Join(append(no, fmt.Errorf("%d of the %d nodes that are needed give it", same, w.need()))...).Error(), nil
}

// silence is the subject of the one alarm for nodes that do not give the transactions of legs.
const silence = "the transactions of legs at the Accumulate nodes"

// unread notes a leg of which the nodes did not say whether they have it. It waits, and nothing is held against it.
func (w *Writer) unread(l store.Leg, err error) {
	if w.mute = append(w.mute, l.Key); len(w.mute) == 1 {
		w.muteWhy = err
	}
}

// heard ends a pass over the legs: one trouble for all that could not be read, however many they are, and its end when all could.
func (w *Writer) heard(ctx context.Context) error {
	if len(w.mute) == 0 {
		delete(w.said, silence)
		return w.Store.TroubleOver(ctx, silence)
	}
	detail := fmt.Sprintf("they do not answer, so whether two witnesses give a leg is not known, and %d wait, the first is %s: %v", len(w.mute), subject(w.mute[0]), w.muteWhy)
	w.once(silence, detail)
	return w.trouble(ctx, silence, noAnswer, detail)
}

func (w *Writer) rulesOn(ctx context.Context, n accumulate.Node) (p page, err error) {
	wrong := func(format string, args ...any) (page, error) {
		return page{}, fmt.Errorf("%w: %s", errRules, fmt.Sprintf(format, args...))
	}
	a, err := n.Account(ctx, w.Account)
	if err != nil {
		return p, err
	}
	if a.Type != "dataAccount" {
		return wrong("%s is a %.40q", w.Account, a.Type)
	}
	for at := w.Account; len(a.Authorities) == 0; { // it has those of the identity above
		i := strings.LastIndex(at, "/")
		if i <= len("acc://") {
			return wrong("nobody is its authority")
		}
		if at = at[:i]; true {
			if a, err = n.Account(ctx, at); err != nil {
				return p, err
			}
		}
	}
	book := w.book()
	if len(a.Authorities) != 1 || a.Authorities[0].Disabled || !strings.EqualFold(a.Authorities[0].URL, book) {
		return wrong("its authority is not %s alone", book)
	}
	b, err := n.Account(ctx, book)
	if err != nil {
		return p, err
	}
	if b.Type != "keyBook" || len(b.Authorities) != 1 || b.Authorities[0].Disabled || !strings.EqualFold(b.Authorities[0].URL, book) || b.PageCount == 0 || b.PageCount > 100 {
		return wrong("%s is not a key book that only itself can change", book)
	}
	mine := hex.EncodeToString(w.own[:])
	found := false
	for i := uint64(1); i <= b.PageCount; i++ {
		name := fmt.Sprintf("%s/%d", book, i)
		x, err := n.Account(ctx, name)
		if err != nil {
			return p, err
		}
		for _, k := range x.Keys {
			if k.Delegate != "" {
				return wrong("%s has a delegate", name)
			}
			if !w.known[k.PublicKeyHash] {
				return wrong("%s has the key %.64q, which the config does not name", name, k.PublicKeyHash)
			}
			if k.PublicKeyHash == mine && strings.EqualFold(name, w.Page) {
				found, p = true, page{x.Version, k.LastUsedOn, x.CreditBalance}
			}
		}
		if strings.EqualFold(name, w.Page) && (x.AcceptThreshold > 1 || x.ResponseThreshold > 1 || x.BlockThreshold > 0 || bytes.Contains(x.TransactionBlacklist, []byte("writeData"))) {
			return wrong("one signature of %s is not enough for an entry", w.Page)
		}
	}
	if !found {
		return wrong("the writer's key is not on %s", w.Page)
	}
	return p, nil
}

// whose says who wrote an entry.
type whose int

const (
	unknown whose = iota // the node shows no signature that began it, or one by a key of our book that nobody has named
	ours
	foreign
)

func (w *Writer) whose(x accumulate.Written) whose {
	out := unknown
	if x.Shown {
		out = foreign
	}
	for _, s := range x.Signatures {
		i := strings.LastIndex(s.Signer, "/")
		if i < 0 || !strings.EqualFold(s.Signer[:i], w.book()) {
			continue
		}
		if w.known[hex.EncodeToString(s.KeyHash[:])] {
			return ours
		}
		out = unknown
	}
	return out
}

func hashOf(key ed25519.PrivateKey) [32]byte { return sha256.Sum256(key.Public().(ed25519.PublicKey)) }

func unix(t time.Time) uint64 { return uint64(max(t.Unix(), 0)) }
