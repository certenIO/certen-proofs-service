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
	seen, answers := map[string]bool{}, 0
	var errs []error
	for _, n := range w.Nodes {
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
		seen[n.Operator] = true
	}
	if len(seen) < 2 {
		return page{}, errors.Join(append(errs, errors.New("the nodes of two operators must say who may write to the account"))...)
	}
	return p, nil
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
