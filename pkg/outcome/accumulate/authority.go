package accumulate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Refusals of KeyOn. Each is Accumulate's answer, and not a failure to ask.
var (
	ErrNoSuchPage    = errors.New("Accumulate has no such identity or key page")
	ErrNotAuthority  = errors.New("the page's book does not govern the identity")
	ErrKeyNotOnPage  = errors.New("the key is not on the key page")
	errOlderThanSeen = errors.New("the node shows an older version of the key page than one seen before")
)

// Refused says that Accumulate answered, and that the key does not stand for the identity.
func Refused(err error) bool {
	return errors.Is(err, ErrNoSuchPage) || errors.Is(err, ErrNotAuthority) || errors.Is(err, ErrKeyNotOnPage)
}

// KeyOn gives the version of a key page of the identity's own book that holds the key now, when the nodes of two operators say so, and refuses when a node
// says otherwise. With fewer it is not known, which is no refusal. The book must be an authority of the identity itself: an identity may hold other books,
// whose keys do not speak for all of it. A node that knows only an older version than seen is behind and has no say. keyHash is the SHA-256 of an Ed25519
// key, in hex.
func KeyOn(ctx context.Context, nodes []Node, identity, page, keyHash string, seen uint64) (version uint64, err error) {
	return KeyOnNetwork(ctx, nodes, "", identity, page, keyHash, seen)
}

// KeyOnNetwork is KeyOn on a test network that one operator runs, by the name that its nodes give (Kermit: "DevNet"). There two machines of the operator do for
// two operators, and one does when nodes has one only, as for the writer of the entries (accwrite.Config). network "" is KeyOn.
func KeyOnNetwork(ctx context.Context, nodes []Node, network, identity, page, keyHash string, seen uint64) (version uint64, err error) {
	if strings.Contains(strings.ToLower(network), "main") {
		return 0, errors.New("the main network is not one that one operator runs")
	}
	need := 2
	if network != "" && len(nodes) == 1 {
		need = 1
	}
	of := map[string]uint64{} // by who says it
	errs := []error{fmt.Errorf("too few Accumulate nodes say whether the key is on the page: %d must", need)}
	for _, n := range nodes {
		who := n.Operator
		if network != "" {
			i, err := n.Info(ctx)
			if err == nil && (i.Network != network || i.Peer == "") {
				err = fmt.Errorf("it is of the network %.40q, and not a named node of %q", i.Network, network)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
				continue
			}
			who = i.Peer
		}
		v, err := n.keyOn(ctx, identity, page, keyHash, seen)
		switch {
		case Refused(err):
			return 0, err
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
		default:
			of[who] = max(of[who], v)
		}
	}
	if len(of) < need {
		return 0, errors.Join(errs...)
	}
	// The newest version that enough of them know, so that one alone cannot name one that makes all others look behind.
	versions := slices.Sorted(maps.Values(of))
	return versions[len(versions)-need], nil
}

func (n Node) keyOn(ctx context.Context, identity, page, keyHash string, seen uint64) (uint64, error) {
	var p struct {
		Account struct {
			Type, URL, KeyBook string
			Version            uint64
			Keys               []struct{ PublicKeyHash string }
		}
	}
	var id struct {
		Account struct {
			Type, URL   string
			Authorities []struct {
				URL      string
				Disabled bool
			}
		}
	}
	ask := func(scope string, out any) error {
		err := n.query(ctx, scope, map[string]any{"queryType": "default"}, out)
		if errors.Is(err, ErrNotOnMainChain) { // the API's word for "not found"
			return ErrNoSuchPage
		}
		return err
	}
	if err := ask(page, &p); err != nil {
		return 0, err
	}
	if err := ask(identity, &id); err != nil {
		return 0, err
	}
	if !strings.EqualFold(p.Account.URL, page) || !strings.EqualFold(id.Account.URL, identity) {
		return 0, errors.New("the node gives another account than asked for")
	}
	if p.Account.Type != "keyPage" || id.Account.Type != "identity" {
		return 0, ErrNoSuchPage
	}
	if p.Account.Version == 0 {
		return 0, errors.New("the node gives a key page without a version")
	}
	if p.Account.Version < seen {
		return 0, errOlderThanSeen
	}
	governs := false
	for _, a := range id.Account.Authorities {
		governs = governs || strings.EqualFold(a.URL, p.Account.KeyBook) && !a.Disabled
	}
	if !governs || !strings.HasPrefix(strings.ToLower(p.Account.KeyBook), strings.ToLower(identity)+"/") {
		return 0, ErrNotAuthority
	}
	for _, k := range p.Account.Keys {
		if strings.EqualFold(k.PublicKeyHash, keyHash) {
			return p.Account.Version, nil
		}
	}
	return 0, ErrKeyNotOnPage
}
